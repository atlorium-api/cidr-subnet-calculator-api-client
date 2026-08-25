"""
Клиент CIDR API Atlorium — калькулятор подсетей, планирование адресации сети.

Запуск (работает сразу, без регистрации — на демо-ключе):
    pip install -r requirements.txt
    python main.py
    python main.py 172.16.0.0/12 16 172.16.48.7

Боевой ключ: получить на https://atlorium.com и положить в переменную окружения
ATLORIUM_API_KEY. Код при этом не меняется.
"""

import os
import sys
import time
from dataclasses import dataclass

import requests

# Публичный демо-ключ. У большинства сервисов Atlorium он отдаёт моки, но CIDR
# считается ЛОКАЛЬНО, без внешних источников — мокать тут нечего. Поэтому демо-ключ
# возвращает НАСТОЯЩИЙ расчёт: арифметика подсетей подлинная, а не выдуманная.
SANDBOX_KEY = "ak_sandbox_demo_mockdata_v1"

API_KEY = os.environ.get("ATLORIUM_API_KEY", SANDBOX_KEY)
BASE_URL = os.environ.get("ATLORIUM_BASE_URL", "https://atlorium.com")

TIMEOUT = 30

# Лимит сервиса щедрый, но 429 всё равно возможен,
# если с того же адреса работает кто-то ещё.
RETRY_DELAY = 20
MAX_RETRIES = 1

# Потолок ожидания. Исчерпав ЧАСОВОЙ лимит, сервер честно отвечает Retry-After на
# десятки минут — и клиент, слепо доверяющий заголовку, «зависнет» на всё это время
# (а в CI просто съест бюджет джоба). Дольше потолка не ждём: сообщаем, что квота
# исчерпана, и выходим.
MAX_RETRY_DELAY = 120


class AtloriumError(RuntimeError):
    """Ошибка API. Код HTTP разложен в человекочитаемую причину."""

    REASONS = {
        400: "Некорректный IP-адрес, CIDR или маска",
        401: "API-ключ отсутствует, просрочен или недействителен",
        402: "Недостаточно кредитов на балансе — пополните на https://atlorium.com",
        404: "Маршрут не найден: у /api/cidr нет корневого маршрута, "
             "вызывайте /calculate, /subnets, /check или /supernet",
        429: "Превышен лимит запросов — повторите позже",
        500: "Внутренняя ошибка при вычислении CIDR",
        503: "Сервис временно недоступен "
             "(за сбой на своей стороне мы не списываем деньги)",
    }

    def __init__(self, status: int, body: str):
        reason = self.REASONS.get(status, "Неизвестная ошибка")
        super().__init__(f"HTTP {status}: {reason}. Ответ сервера: {body[:200]}")
        self.status = status


# ── Разбор числовых полей ─────────────────────────────────────────────────────
# ГЛАВНАЯ ЛОВУШКА ЭТОГО API. Счётчики (totalHosts, usableHosts, totalSubnets,
# hostCount) приходят СТРОКАМИ, уже отформатированными для человека — с русским
# разделителем разрядов, а это НЕРАЗРЫВНЫЙ ПРОБЕЛ U+00A0:
#
#     "hostCount": "4 094"
#
# Наивный int("4 094") падает с ValueError, а parseInt в JS молча вернёт 4.
# Поэтому перед разбором чистим строку от неразрывных, обычных и узких пробелов,
# а заодно от запятых.
#
# Почему счётчики вообще строки, а не числа: для IPv6 их значения не помещаются ни
# в один целочисленный тип (у /0 это 2**128 адресов). Строка — единственный формат,
# который не теряет точность.

# U+00A0 — неразрывный пробел (именно им сервер разделяет разряды), U+202F — узкий
# неразрывный, U+2009 — тонкий; плюс обычный пробел и запятая.
# Мусор, который надо выкинуть перед разбором: U+00A0 — неразрывный пробел (именно
# им сервер разделяет разряды), U+202F — узкий неразрывный, U+2009 — тонкий,
# 0x20 — обычный пробел, 0x2C — запятая. Коды, а не литералы: символы невидимые.
_JUNK = dict.fromkeys([0x00A0, 0x202F, 0x2009, 0x20, 0x2C], None)


def parse_count(raw: object) -> int:
    """Строковый счётчик API → число. -1, если разобрать не удалось."""
    if isinstance(raw, int):
        return raw
    if not isinstance(raw, str):
        return -1
    cleaned = str(raw).translate(_JUNK)
    return int(cleaned) if cleaned.isdigit() else -1


def fmt_count(value: int) -> str:
    """Число → «4 094». Обычные пробелы, а не U+00A0: чтобы вывод копировался."""
    return f"{value:,}".replace(",", " ") if value >= 0 else "?"


# ── Клиент ────────────────────────────────────────────────────────────────────


def _get(path: str, params: dict) -> dict:
    for attempt in range(MAX_RETRIES + 1):
        response = requests.get(
            f"{BASE_URL}{path}",
            params=params,
            headers={
                "Authorization": f"Bearer {API_KEY}",
                "Accept": "application/json",
            },
            timeout=TIMEOUT,
        )

        # 429 — не поломка, а реальный лимит продукта. Ждём и повторяем один раз.
        if response.status_code == 429 and attempt < MAX_RETRIES:
            delay = retry_after(response)
            if delay == 0:
                raise AtloriumError(429, "лимит запросов по IP исчерпан, повторите позже")
            print(f"  ... лимит запросов, пауза {delay} с", file=sys.stderr)
            time.sleep(delay)
            continue

        if not response.ok:
            raise AtloriumError(response.status_code, response.text)
        return response.json()

    raise AtloriumError(429, "лимит запросов не отпустил после повтора")


def retry_after(response: requests.Response) -> int:
    """Сколько ждать после 429. Значения выше потолка не берём на веру — вернём 0."""
    try:
        seconds = int(response.headers.get("Retry-After", ""))
    except ValueError:
        seconds = 0

    if seconds <= 0:
        return RETRY_DELAY
    return seconds if seconds <= MAX_RETRY_DELAY else 0


def calculate(ip: str, mask: int) -> dict:
    """Все параметры блока: сеть, broadcast, маска, wildcard, диапазон, хосты."""
    return _get("/api/Cidr/calculate", {"ip": ip, "mask": mask})


def split_subnets(cidr: str, new_mask: int) -> dict:
    """Разбить сеть на подсети новой маски. Сервер отдаёт максимум 128 штук."""
    return _get("/api/Cidr/subnets", {"cidr": cidr, "newMask": new_mask})


def check_ip(cidr: str, ip: str) -> dict:
    """Входит ли IP в диапазон CIDR. Основа проверки ACL/whitelist из кода."""
    return _get("/api/Cidr/check", {"cidr": cidr, "ip": ip})


# ── Применение данных: план адресации сети ────────────────────────────────────
# Список подсетей сам по себе — просто JSON. Ценность появляется, когда подсети
# разложены по ролям инфраструктуры, а доступ к управляющему сегменту проверен.

# Роли, на которые режется сеть. Первые подсети получают роль, остальные — резерв.
ROLES = [
    ("prod", "продакшн"),
    ("staging", "предпродакшн"),
    ("dmz", "публичные сервисы"),
    ("mgmt", "управление: SSH, мониторинг"),
]

# Сколько строк таблицы печатать. Сервер отдаёт до 128 подсетей — вываливать их
# все в консоль бессмысленно.
MAX_ROWS = 16


@dataclass
class Plan:
    cidr: str
    new_mask: int
    total_subnets: int
    subnets: list[dict]
    truncated: bool
    # Роль → подсеть, которая под неё отведена.
    assigned: dict[str, dict]
    capacity: int


def plan_subnets(cidr: str, new_mask: int) -> Plan:
    """Разбить сеть на подсети и разложить первые из них по ролям инфраструктуры."""
    breakdown = split_subnets(cidr, new_mask)

    if not breakdown.get("success"):
        raise AtloriumError(400, breakdown.get("error") or "расчёт не выполнен")

    subnets = breakdown.get("subnets") or []

    # Ёмкость плана: сумма пригодных хостов по всем показанным подсетям.
    # Именно здесь наивный разбор строк дал бы 4 * 16 = 64 вместо 65 504.
    capacity = sum(max(parse_count(s.get("hostCount")), 0) for s in subnets)

    assigned = {role: subnets[i] for i, (role, _) in enumerate(ROLES) if i < len(subnets)}

    return Plan(
        cidr=breakdown.get("originalCidr", cidr),
        new_mask=parse_count(breakdown.get("newMask")),
        total_subnets=parse_count(breakdown.get("totalSubnets")),
        subnets=subnets,
        truncated=bool(breakdown.get("isTruncated")),
        assigned=assigned,
        capacity=capacity,
    )


def role_of(index: int) -> str:
    """Подпись роли для строки таблицы."""
    if index < len(ROLES):
        name, description = ROLES[index]
        return f"{name:<8}— {description}"
    return "(резерв)"


def print_plan(plan: Plan) -> None:
    print(f"План адресации: {plan.cidr} → /{plan.new_mask}")
    print(f"Всего подсетей: {fmt_count(plan.total_subnets)}, показано: {len(plan.subnets)}")
    if plan.truncated:
        print("Сервер вернул не все подсети: их больше 128 (isTruncated = true).")
    print()

    print(f"  {'#':<4}{'CIDR':<16}{'ДИАПАЗОН ХОСТОВ':<28}{'ХОСТОВ':>7}  РОЛЬ")
    for index, subnet in enumerate(plan.subnets[:MAX_ROWS]):
        span = f"{subnet['firstUsableIp']} – {subnet['lastUsableIp']}"
        hosts = fmt_count(parse_count(subnet.get("hostCount")))
        print(f"  {subnet['index']:<4}{subnet['cidrNotation']:<16}{span:<28}{hosts:>7}  {role_of(index)}")

    hidden = len(plan.subnets) - MAX_ROWS
    if hidden > 0:
        print(f"  ... ещё {hidden} подсетей не показано")

    print()
    print(f"Ролей распределено: {len(plan.assigned)}, "
          f"в резерве: {max(len(plan.subnets) - len(plan.assigned), 0)}. "
          f"Суммарно пригодных адресов: {fmt_count(plan.capacity)}.")


def main() -> int:
    if API_KEY == SANDBOX_KEY:
        print("Демо-ключ: расчёт НАСТОЯЩИЙ — CIDR считается локально, моков здесь нет.\n")

    cidr = sys.argv[1] if len(sys.argv) > 1 else "10.0.0.0/16"
    new_mask = int(sys.argv[2]) if len(sys.argv) > 2 else 20
    # IP офиса, который должен попасть в управляющий сегмент (whitelist).
    office_ip = sys.argv[3] if len(sys.argv) > 3 else "10.0.48.7"

    try:
        plan = plan_subnets(cidr, new_mask)
        print_plan(plan)

        mgmt = plan.assigned.get("mgmt")
        if mgmt is None:
            print("\nПодсети под управляющий сегмент не хватило — проверка доступа пропущена.")
            return 0

        # Прикладная ценность: проверка ACL/whitelist прямо из кода.
        # Впустить ли IP офиса в управляющий сегмент, где живут SSH и мониторинг.
        verdict = check_ip(mgmt["cidrNotation"], office_ip)
    except AtloriumError as error:
        print(f"Ошибка: {error}", file=sys.stderr)
        return 1

    print()
    print("Проверка доступа в управляющий сегмент (whitelist)")
    print(f"  IP {office_ip} против подсети mgmt {mgmt['cidrNotation']}")
    print(f"  {verdict.get('details')}")
    print()

    if verdict.get("isInRange"):
        print(f"ДОСТУП РАЗРЕШЁН: {office_ip} входит в mgmt-подсеть {mgmt['cidrNotation']}.")
        return 0

    print(f"ДОСТУП ЗАПРЕЩЁН: {office_ip} не входит в mgmt-подсеть {mgmt['cidrNotation']}.")
    return 3


if __name__ == "__main__":
    raise SystemExit(main())
