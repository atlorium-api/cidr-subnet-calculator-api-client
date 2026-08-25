<?php

/**
 * Клиент CIDR API Atlorium — калькулятор подсетей, планирование адресации сети.
 *
 * Запуск (работает сразу, без регистрации — на демо-ключе):
 *   php main.php
 *   php main.php 172.16.0.0/12 16 172.16.48.7
 *
 * Боевой ключ: получить на https://atlorium.com и положить в переменную окружения
 * ATLORIUM_API_KEY. Код при этом не меняется.
 */

declare(strict_types=1);

/**
 * Публичный демо-ключ. У большинства сервисов Atlorium он отдаёт моки, но CIDR
 * считается ЛОКАЛЬНО, без внешних источников — мокать тут нечего. Поэтому демо-ключ
 * возвращает НАСТОЯЩИЙ расчёт: арифметика подсетей подлинная, а не выдуманная.
 */
const SANDBOX_KEY = 'ak_sandbox_demo_mockdata_v1';

const TIMEOUT = 30;

/**
 * Лимит сервиса щедрый, но 429 всё равно возможен,
 * если с того же адреса работает кто-то ещё.
 */
const RETRY_DELAY = 20;
const MAX_RETRIES = 1;

/**
 * Потолок ожидания. Исчерпав ЧАСОВОЙ лимит, сервер честно отвечает Retry-After на
 * десятки минут — и клиент, слепо доверяющий заголовку, «зависнет» на всё это время
 * (а в CI просто съест бюджет джоба). Дольше потолка не ждём.
 */
const MAX_RETRY_DELAY = 120;

/** Сколько строк таблицы печатать: сервер отдаёт до 128 подсетей. */
const MAX_ROWS = 16;

/** Ошибка API: HTTP-код разложен в человекочитаемую причину. */
final class AtloriumError extends RuntimeException
{
    private const REASONS = [
        400 => 'Некорректный IP-адрес, CIDR или маска',
        401 => 'API-ключ отсутствует, просрочен или недействителен',
        402 => 'Недостаточно кредитов на балансе — пополните на https://atlorium.com',
        404 => 'Маршрут не найден: у /api/cidr нет корневого маршрута, '
             . 'вызывайте /calculate, /subnets, /check или /supernet',
        429 => 'Превышен лимит запросов — повторите позже',
        500 => 'Внутренняя ошибка при вычислении CIDR',
        503 => 'Сервис временно недоступен (за сбой на своей стороне мы не списываем деньги)',
    ];

    public function __construct(public readonly int $status, string $body)
    {
        $reason = self::REASONS[$status] ?? 'Неизвестная ошибка';
        parent::__construct(sprintf(
            'HTTP %d: %s. Ответ сервера: %s',
            $status,
            $reason,
            mb_substr($body, 0, 200)
        ));
    }
}

// ── Разбор числовых полей ─────────────────────────────────────────────────────
// ГЛАВНАЯ ЛОВУШКА ЭТОГО API. Счётчики (totalHosts, usableHosts, totalSubnets,
// hostCount) приходят СТРОКАМИ, уже отформатированными для человека — с русским
// разделителем разрядов, а это НЕРАЗРЫВНЫЙ ПРОБЕЛ U+00A0:
//
//     "hostCount": "4<U+00A0>094"
//
// Наивный (int) "4 094" молча вернёт 4 — и вы недосчитаетесь тысячи хостов, ничего
// не заметив. Поэтому перед разбором строку надо почистить.
//
// Почему счётчики вообще строки, а не числа: для IPv6 их значения не помещаются ни
// в один целочисленный тип (у /0 это 2**128 адресов). Строка не теряет точность.

/**
 * Мусор, который выкидываем перед разбором. Escape-последовательности, а не сами
 * символы: U+00A0 (неразрывный пробел — именно им сервер разделяет разряды),
 * U+202F (узкий неразрывный), U+2009 (тонкий), обычный пробел и запятая — глазом
 * первые три в коде не отличить друг от друга.
 */
const JUNK = ["\u{00A0}", "\u{202F}", "\u{2009}", ' ', ','];

/** Строковый счётчик API → число. -1, если разобрать не удалось. */
function parseCount(mixed $raw): int
{
    if (is_int($raw)) {
        return $raw;
    }
    if (!is_string($raw)) {
        return -1;
    }

    $cleaned = str_replace(JUNK, '', $raw);

    return ctype_digit($cleaned) ? (int) $cleaned : -1;
}

/** Число → «4 094». Обычные пробелы, а не U+00A0: чтобы вывод копировался. */
function formatCount(int $value): string
{
    return $value >= 0 ? number_format($value, 0, ',', ' ') : '?';
}

// ── Клиент ────────────────────────────────────────────────────────────────────

final class CidrClient
{
    private string $apiKey;
    private string $baseUrl;

    public function __construct(?string $apiKey = null, ?string $baseUrl = null)
    {
        $this->apiKey = $apiKey ?? (getenv('ATLORIUM_API_KEY') ?: SANDBOX_KEY);
        $this->baseUrl = $baseUrl ?? (getenv('ATLORIUM_BASE_URL') ?: 'https://atlorium.com');
    }

    public function isSandbox(): bool
    {
        return $this->apiKey === SANDBOX_KEY;
    }

    /**
     * Сколько ждать после 429. Значения выше потолка не берём на веру — вернём 0,
     * чтобы вызывающий сдался, а не спал десятки минут.
     */
    private function retryAfter(string $headers): int
    {
        if (preg_match('/^Retry-After:\s*(\d+)/mi', $headers, $matches) !== 1) {
            return RETRY_DELAY;
        }

        $seconds = (int) $matches[1];
        if ($seconds <= 0) {
            return RETRY_DELAY;
        }

        return $seconds <= MAX_RETRY_DELAY ? $seconds : 0;
    }

    /**
     * @param array<string, string|int> $params
     * @return array<string, mixed>
     */
    private function get(string $path, array $params): array
    {
        $url = $this->baseUrl . $path . '?' . http_build_query($params);

        for ($attempt = 0; $attempt <= MAX_RETRIES; $attempt++) {
            $curl = curl_init($url);
            curl_setopt_array($curl, [
                CURLOPT_RETURNTRANSFER => true,
                CURLOPT_HEADER => true,
                CURLOPT_TIMEOUT => TIMEOUT,
                CURLOPT_HTTPHEADER => [
                    'Authorization: Bearer ' . $this->apiKey,
                    'Accept: application/json',
                ],
            ]);

            $raw = curl_exec($curl);
            if ($raw === false) {
                $error = curl_error($curl);
                curl_close($curl);
                throw new RuntimeException("Сетевая ошибка: {$error}");
            }

            $status = (int) curl_getinfo($curl, CURLINFO_RESPONSE_CODE);
            $headerSize = (int) curl_getinfo($curl, CURLINFO_HEADER_SIZE);
            curl_close($curl);

            $raw = (string) $raw;
            $headers = substr($raw, 0, $headerSize);
            $body = substr($raw, $headerSize);

            // 429 — не поломка, а реальный лимит продукта. Ждём и повторяем один раз.
            if ($status === 429 && $attempt < MAX_RETRIES) {
                $delay = $this->retryAfter($headers);
                if ($delay === 0) {
                    throw new AtloriumError(429, 'лимит запросов по IP исчерпан, повторите позже');
                }
                fwrite(STDERR, "  ... лимит запросов, пауза {$delay} с\n");
                sleep($delay);
                continue;
            }

            if ($status !== 200) {
                throw new AtloriumError($status, $body);
            }

            return json_decode($body, true, 512, JSON_THROW_ON_ERROR);
        }

        throw new AtloriumError(429, 'лимит запросов не отпустил после повтора');
    }

    /**
     * Все параметры блока: сеть, broadcast, маска, wildcard, диапазон, хосты.
     *
     * @return array<string, mixed>
     */
    public function calculate(string $ip, int $mask): array
    {
        return $this->get('/api/Cidr/calculate', ['ip' => $ip, 'mask' => $mask]);
    }

    /**
     * Разбить сеть на подсети новой маски. Сервер отдаёт максимум 128 штук.
     *
     * @return array<string, mixed>
     */
    public function splitSubnets(string $cidr, int $newMask): array
    {
        return $this->get('/api/Cidr/subnets', ['cidr' => $cidr, 'newMask' => $newMask]);
    }

    /**
     * Входит ли IP в диапазон CIDR. Основа проверки ACL/whitelist из кода.
     *
     * @return array<string, mixed>
     */
    public function checkIp(string $cidr, string $ip): array
    {
        return $this->get('/api/Cidr/check', ['cidr' => $cidr, 'ip' => $ip]);
    }
}

// ── Применение данных: план адресации сети ────────────────────────────────────
// Список подсетей сам по себе — просто JSON. Ценность появляется, когда подсети
// разложены по ролям инфраструктуры, а доступ к управляющему сегменту проверен.

/** Роли, на которые режется сеть. Первые подсети получают роль, остальные — резерв. */
const ROLES = [
    ['prod', 'продакшн'],
    ['staging', 'предпродакшн'],
    ['dmz', 'публичные сервисы'],
    ['mgmt', 'управление: SSH, мониторинг'],
];

/**
 * Разбить сеть на подсети и разложить первые из них по ролям инфраструктуры.
 *
 * @return array{
 *     cidr: string, newMask: int, totalSubnets: int, truncated: bool,
 *     subnets: list<array<string, mixed>>, assigned: array<string, array<string, mixed>>,
 *     capacity: int
 * }
 */
function planSubnets(CidrClient $client, string $cidr, int $newMask): array
{
    $breakdown = $client->splitSubnets($cidr, $newMask);

    if (!($breakdown['success'] ?? false)) {
        throw new AtloriumError(400, (string) ($breakdown['error'] ?? 'расчёт не выполнен'));
    }

    $subnets = $breakdown['subnets'] ?? [];

    // Ёмкость плана: сумма пригодных хостов по всем показанным подсетям.
    // Именно здесь наивное приведение (int) дало бы 4 * 16 = 64 вместо 65 504.
    $capacity = 0;
    foreach ($subnets as $subnet) {
        $hosts = parseCount($subnet['hostCount'] ?? null);
        if ($hosts > 0) {
            $capacity += $hosts;
        }
    }

    $assigned = [];
    foreach (ROLES as $index => [$role, $_description]) {
        if (isset($subnets[$index])) {
            $assigned[$role] = $subnets[$index];
        }
    }

    return [
        'cidr' => (string) ($breakdown['originalCidr'] ?? $cidr),
        'newMask' => parseCount($breakdown['newMask'] ?? null),
        'totalSubnets' => parseCount($breakdown['totalSubnets'] ?? null),
        'truncated' => (bool) ($breakdown['isTruncated'] ?? false),
        'subnets' => $subnets,
        'assigned' => $assigned,
        'capacity' => $capacity,
    ];
}

/** Подпись роли для строки таблицы. */
function roleOf(int $index): string
{
    if (!isset(ROLES[$index])) {
        return '(резерв)';
    }

    [$name, $description] = ROLES[$index];

    return sprintf('%-8s— %s', $name, $description);
}

/**
 * Выравнивание по ширине с учётом кириллицы: printf в PHP считает БАЙТЫ, а не
 * символы, поэтому «ДИАПАЗОН ХОСТОВ» разъехалось бы. Дополняем строку сами.
 */
function pad(string $text, int $width, bool $left = false): string
{
    $gap = max($width - mb_strlen($text), 0);

    return $left ? str_repeat(' ', $gap) . $text : $text . str_repeat(' ', $gap);
}

/** @param array<string, mixed> $plan */
function printPlan(array $plan): void
{
    echo "План адресации: {$plan['cidr']} → /{$plan['newMask']}\n";
    echo 'Всего подсетей: ' . formatCount($plan['totalSubnets'])
        . ', показано: ' . count($plan['subnets']) . "\n";
    if ($plan['truncated']) {
        echo "Сервер вернул не все подсети: их больше 128 (isTruncated = true).\n";
    }
    echo "\n";

    echo '  ' . pad('#', 4) . pad('CIDR', 16) . pad('ДИАПАЗОН ХОСТОВ', 28)
        . pad('ХОСТОВ', 7, true) . "  РОЛЬ\n";

    foreach (array_slice($plan['subnets'], 0, MAX_ROWS) as $index => $subnet) {
        $span = $subnet['firstUsableIp'] . ' – ' . $subnet['lastUsableIp'];
        $hosts = formatCount(parseCount($subnet['hostCount'] ?? null));

        echo '  ' . pad((string) $subnet['index'], 4)
            . pad((string) $subnet['cidrNotation'], 16)
            . pad($span, 28)
            . pad($hosts, 7, true)
            . '  ' . roleOf($index) . "\n";
    }

    $hidden = count($plan['subnets']) - MAX_ROWS;
    if ($hidden > 0) {
        echo "  ... ещё {$hidden} подсетей не показано\n";
    }

    $reserve = max(count($plan['subnets']) - count($plan['assigned']), 0);

    echo "\n";
    echo 'Ролей распределено: ' . count($plan['assigned'])
        . ", в резерве: {$reserve}. "
        . 'Суммарно пригодных адресов: ' . formatCount($plan['capacity']) . ".\n";
}

// ── Демонстрация ─────────────────────────────────────────────────────────────

$client = new CidrClient();

if ($client->isSandbox()) {
    echo "Демо-ключ: расчёт НАСТОЯЩИЙ — CIDR считается локально, моков здесь нет.\n\n";
}

$cidr = $argv[1] ?? '10.0.0.0/16';
$newMask = isset($argv[2]) ? (int) $argv[2] : 20;
// IP офиса, который должен попасть в управляющий сегмент (whitelist).
$officeIp = $argv[3] ?? '10.0.48.7';

try {
    $plan = planSubnets($client, $cidr, $newMask);
    printPlan($plan);

    $mgmt = $plan['assigned']['mgmt'] ?? null;
    if ($mgmt === null) {
        echo "\nПодсети под управляющий сегмент не хватило — проверка доступа пропущена.\n";
        exit(0);
    }

    // Прикладная ценность: проверка ACL/whitelist прямо из кода.
    // Впустить ли IP офиса в управляющий сегмент, где живут SSH и мониторинг.
    $verdict = $client->checkIp((string) $mgmt['cidrNotation'], $officeIp);
} catch (AtloriumError $error) {
    fwrite(STDERR, "Ошибка: {$error->getMessage()}\n");
    exit(1);
}

$mgmtCidr = (string) $mgmt['cidrNotation'];

echo "\n";
echo "Проверка доступа в управляющий сегмент (whitelist)\n";
echo "  IP {$officeIp} против подсети mgmt {$mgmtCidr}\n";
echo '  ' . $verdict['details'] . "\n";
echo "\n";

if ($verdict['isInRange'] ?? false) {
    echo "ДОСТУП РАЗРЕШЁН: {$officeIp} входит в mgmt-подсеть {$mgmtCidr}.\n";
    exit(0);
}

echo "ДОСТУП ЗАПРЕЩЁН: {$officeIp} не входит в mgmt-подсеть {$mgmtCidr}.\n";
exit(3);
