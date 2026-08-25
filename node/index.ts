/**
 * Клиент CIDR API Atlorium — калькулятор подсетей, планирование адресации сети.
 *
 * Запуск (работает сразу, без регистрации — на демо-ключе):
 *   npm install
 *   npm start
 *   npm start -- 172.16.0.0/12 16 172.16.48.7
 *
 * Боевой ключ: получить на https://atlorium.com и положить в переменную окружения
 * ATLORIUM_API_KEY. Код при этом не меняется.
 */

/**
 * Публичный демо-ключ. У большинства сервисов Atlorium он отдаёт моки, но CIDR
 * считается ЛОКАЛЬНО, без внешних источников — мокать тут нечего. Поэтому демо-ключ
 * возвращает НАСТОЯЩИЙ расчёт: арифметика подсетей подлинная, а не выдуманная.
 */
const SANDBOX_KEY = 'ak_sandbox_demo_mockdata_v1';

const API_KEY = process.env.ATLORIUM_API_KEY ?? SANDBOX_KEY;
const BASE_URL = process.env.ATLORIUM_BASE_URL ?? 'https://atlorium.com';

const TIMEOUT_MS = 30_000;

// Лимит сервиса щедрый, но 429 всё равно возможен,
// если с того же адреса работает кто-то ещё.
const RETRY_DELAY = 20;
const MAX_RETRIES = 1;

// Потолок ожидания. Исчерпав ЧАСОВОЙ лимит, сервер честно отвечает Retry-After на
// десятки минут — и клиент, слепо доверяющий заголовку, «зависнет» на всё это время
// (а в CI просто съест бюджет джоба). Дольше потолка не ждём.
const MAX_RETRY_DELAY = 120;

// ── Модель ответа ────────────────────────────────────────────────────────────
// Обратите внимание на типы счётчиков: это string, а не number. Так отвечает API.

/** Одна подсеть в разбиении. */
export interface SubnetInfo {
  index: number;
  networkAddress: string;
  broadcastAddress: string;
  firstUsableIp: string;
  lastUsableIp: string;
  /** Строка с разделителем разрядов: "4 094" (U+00A0). Разбирать через parseCount. */
  hostCount: string;
  cidrNotation: string;
}

/** Результат GET /api/Cidr/subnets. */
export interface SubnetBreakdown {
  originalCidr: string;
  newMask: number;
  /** Строка: подсетей может быть астрономически много (IPv6). */
  totalSubnets: string;
  displayedCount: number;
  isTruncated: boolean;
  subnets: SubnetInfo[];
  success: boolean;
  error: string | null;
}

/** Результат GET /api/Cidr/check. */
export interface IpRangeCheck {
  cidr: string;
  ipAddress: string;
  isInRange: boolean;
  details: string;
  success: boolean;
  error: string | null;
}

/** Результат GET /api/Cidr/calculate. */
export interface CidrCalculation {
  ipAddress: string;
  mask: number;
  ipVersion: number;
  networkAddress: string;
  broadcastAddress: string;
  netmask: string;
  wildcardMask: string;
  firstUsableIp: string;
  lastUsableIp: string;
  totalHosts: string;
  usableHosts: string;
  cidrNotation: string;
  binaryRepresentation: string;
  hexRepresentation: string;
  binaryMask: string;
  success: boolean;
  error: string | null;
}

const ERROR_REASONS: Record<number, string> = {
  400: 'Некорректный IP-адрес, CIDR или маска',
  401: 'API-ключ отсутствует, просрочен или недействителен',
  402: 'Недостаточно кредитов на балансе — пополните на https://atlorium.com',
  404: 'Маршрут не найден: у /api/cidr нет корневого маршрута, вызывайте /calculate, /subnets, /check или /supernet',
  429: 'Превышен лимит запросов — повторите позже',
  500: 'Внутренняя ошибка при вычислении CIDR',
  503: 'Сервис временно недоступен (за сбой на своей стороне мы не списываем деньги)',
};

/** Ошибка API: HTTP-код разложен в человекочитаемую причину. */
export class AtloriumError extends Error {
  constructor(readonly status: number, body: string) {
    const reason = ERROR_REASONS[status] ?? 'Неизвестная ошибка';
    super(`HTTP ${status}: ${reason}. Ответ сервера: ${body.slice(0, 200)}`);
    this.name = 'AtloriumError';
  }
}

// ── Разбор числовых полей ─────────────────────────────────────────────────────
// ГЛАВНАЯ ЛОВУШКА ЭТОГО API. Счётчики (totalHosts, usableHosts, totalSubnets,
// hostCount) приходят СТРОКАМИ, уже отформатированными для человека — с русским
// разделителем разрядов, а это НЕРАЗРЫВНЫЙ ПРОБЕЛ U+00A0:
//
//     "hostCount": "4 094"
//
// parseInt("4 094") молча вернёт 4 — и вы недосчитаетесь тысячи хостов, ничего
// не заметив. Number("4 094") вернёт NaN. Поэтому перед разбором строку надо
// почистить: убрать неразрывный (U+00A0), узкий неразрывный (U+202F), тонкий
// (U+2009) и обычный пробелы, а заодно запятые.
//
// Почему счётчики вообще строки, а не числа: для IPv6 их значения не помещаются ни
// в один целочисленный тип (у /0 это 2**128 адресов). Строка не теряет точность.

// Коды, а не литералы в регулярке: символы невидимые, глазом их в коде не отличить.
// U+00A0 — неразрывный пробел (именно им сервер разделяет разряды), U+202F — узкий
// неразрывный, U+2009 — тонкий, 0x20 — обычный пробел, 0x2C — запятая.
const JUNK_CODES = new Set([0x00a0, 0x202f, 0x2009, 0x20, 0x2c]);

/** Строковый счётчик API → число. -1, если разобрать не удалось. */
export function parseCount(raw: string | number | null | undefined): number {
  if (typeof raw === 'number') return raw;
  if (typeof raw !== 'string') return -1;

  let cleaned = '';
  for (const char of raw) {
    if (!JUNK_CODES.has(char.charCodeAt(0))) cleaned += char;
  }

  if (!/^[0-9]+$/.test(cleaned)) return -1;
  return Number(cleaned);
}

/** Число → «4 094». Обычные пробелы, а не U+00A0: чтобы вывод копировался. */
export function formatCount(value: number): string {
  if (value < 0) return '?';
  // toLocaleString('ru-RU') подставил бы обратно U+00A0 — поэтому группируем сами.
  return String(value).replace(/\B(?=(\d{3})+(?!\d))/g, ' ');
}

// ── Клиент ────────────────────────────────────────────────────────────────────

const sleep = (seconds: number): Promise<void> =>
  new Promise((resolve) => setTimeout(resolve, seconds * 1000));

/** Сколько ждать после 429. Значения выше потолка не берём на веру — вернём 0. */
function retryAfter(response: Response): number {
  const seconds = Number(response.headers.get('Retry-After') ?? '');
  if (!Number.isFinite(seconds) || seconds <= 0) return RETRY_DELAY;
  return seconds <= MAX_RETRY_DELAY ? seconds : 0;
}

async function request<T>(path: string, params: Record<string, string>): Promise<T> {
  const url = new URL(path, BASE_URL);
  for (const [key, value] of Object.entries(params)) {
    url.searchParams.set(key, value);
  }

  for (let attempt = 0; attempt <= MAX_RETRIES; attempt += 1) {
    const response = await fetch(url, {
      headers: {
        Authorization: `Bearer ${API_KEY}`,
        Accept: 'application/json',
      },
      signal: AbortSignal.timeout(TIMEOUT_MS),
    });

    // 429 — не поломка, а реальный лимит продукта. Ждём и повторяем один раз.
    if (response.status === 429 && attempt < MAX_RETRIES) {
      const delay = retryAfter(response);
      if (delay === 0) {
        throw new AtloriumError(429, 'лимит запросов по IP исчерпан, повторите позже');
      }
      console.error(`  ... лимит запросов, пауза ${delay} с`);
      await sleep(delay);
      continue;
    }

    if (!response.ok) {
      throw new AtloriumError(response.status, await response.text());
    }
    return (await response.json()) as T;
  }

  throw new AtloriumError(429, 'лимит запросов не отпустил после повтора');
}

/** Все параметры блока: сеть, broadcast, маска, wildcard, диапазон, хосты. */
export async function calculate(ip: string, mask: number): Promise<CidrCalculation> {
  return request<CidrCalculation>('/api/Cidr/calculate', { ip, mask: String(mask) });
}

/** Разбить сеть на подсети новой маски. Сервер отдаёт максимум 128 штук. */
export async function splitSubnets(cidr: string, newMask: number): Promise<SubnetBreakdown> {
  return request<SubnetBreakdown>('/api/Cidr/subnets', { cidr, newMask: String(newMask) });
}

/** Входит ли IP в диапазон CIDR. Основа проверки ACL/whitelist из кода. */
export async function checkIp(cidr: string, ip: string): Promise<IpRangeCheck> {
  return request<IpRangeCheck>('/api/Cidr/check', { cidr, ip });
}

// ── Применение данных: план адресации сети ────────────────────────────────────
// Список подсетей сам по себе — просто JSON. Ценность появляется, когда подсети
// разложены по ролям инфраструктуры, а доступ к управляющему сегменту проверен.

/** Роли, на которые режется сеть. Первые подсети получают роль, остальные — резерв. */
const ROLES: ReadonlyArray<readonly [string, string]> = [
  ['prod', 'продакшн'],
  ['staging', 'предпродакшн'],
  ['dmz', 'публичные сервисы'],
  ['mgmt', 'управление: SSH, мониторинг'],
];

// Сколько строк таблицы печатать. Сервер отдаёт до 128 подсетей — вываливать их
// все в консоль бессмысленно.
const MAX_ROWS = 16;

export interface Plan {
  cidr: string;
  newMask: number;
  totalSubnets: number;
  subnets: SubnetInfo[];
  truncated: boolean;
  /** Роль → подсеть, которая под неё отведена. */
  assigned: Map<string, SubnetInfo>;
  capacity: number;
}

/** Разбить сеть на подсети и разложить первые из них по ролям инфраструктуры. */
export async function planSubnets(cidr: string, newMask: number): Promise<Plan> {
  const breakdown = await splitSubnets(cidr, newMask);

  if (!breakdown.success) {
    throw new AtloriumError(400, breakdown.error ?? 'расчёт не выполнен');
  }

  const subnets = breakdown.subnets ?? [];

  // Ёмкость плана: сумма пригодных хостов по всем показанным подсетям.
  // Именно здесь наивный parseInt дал бы 4 * 16 = 64 вместо 65 504.
  const capacity = subnets.reduce((sum, s) => sum + Math.max(parseCount(s.hostCount), 0), 0);

  const assigned = new Map<string, SubnetInfo>();
  ROLES.forEach(([role], i) => {
    const subnet = subnets[i];
    if (subnet) assigned.set(role, subnet);
  });

  return {
    cidr: breakdown.originalCidr,
    newMask: parseCount(breakdown.newMask),
    totalSubnets: parseCount(breakdown.totalSubnets),
    subnets,
    truncated: breakdown.isTruncated,
    assigned,
    capacity,
  };
}

/** Подпись роли для строки таблицы. */
function roleOf(index: number): string {
  const role = ROLES[index];
  if (!role) return '(резерв)';
  return `${role[0].padEnd(8)}— ${role[1]}`;
}

function printPlan(plan: Plan): void {
  console.log(`План адресации: ${plan.cidr} → /${plan.newMask}`);
  console.log(`Всего подсетей: ${formatCount(plan.totalSubnets)}, показано: ${plan.subnets.length}`);
  if (plan.truncated) {
    console.log('Сервер вернул не все подсети: их больше 128 (isTruncated = true).');
  }
  console.log();

  console.log(`  ${'#'.padEnd(4)}${'CIDR'.padEnd(16)}${'ДИАПАЗОН ХОСТОВ'.padEnd(28)}${'ХОСТОВ'.padStart(7)}  РОЛЬ`);
  plan.subnets.slice(0, MAX_ROWS).forEach((subnet, index) => {
    const span = `${subnet.firstUsableIp} – ${subnet.lastUsableIp}`;
    const hosts = formatCount(parseCount(subnet.hostCount));
    console.log(
      `  ${String(subnet.index).padEnd(4)}${subnet.cidrNotation.padEnd(16)}` +
        `${span.padEnd(28)}${hosts.padStart(7)}  ${roleOf(index)}`,
    );
  });

  const hidden = plan.subnets.length - MAX_ROWS;
  if (hidden > 0) {
    console.log(`  ... ещё ${hidden} подсетей не показано`);
  }

  console.log();
  console.log(
    `Ролей распределено: ${plan.assigned.size}, ` +
      `в резерве: ${Math.max(plan.subnets.length - plan.assigned.size, 0)}. ` +
      `Суммарно пригодных адресов: ${formatCount(plan.capacity)}.`,
  );
}

async function main(): Promise<number> {
  if (API_KEY === SANDBOX_KEY) {
    console.log('Демо-ключ: расчёт НАСТОЯЩИЙ — CIDR считается локально, моков здесь нет.\n');
  }

  const cidr = process.argv[2] ?? '10.0.0.0/16';
  const newMask = Number(process.argv[3] ?? 20);
  // IP офиса, который должен попасть в управляющий сегмент (whitelist).
  const officeIp = process.argv[4] ?? '10.0.48.7';

  const plan = await planSubnets(cidr, newMask);
  printPlan(plan);

  const mgmt = plan.assigned.get('mgmt');
  if (!mgmt) {
    console.log('\nПодсети под управляющий сегмент не хватило — проверка доступа пропущена.');
    return 0;
  }

  // Прикладная ценность: проверка ACL/whitelist прямо из кода.
  // Впустить ли IP офиса в управляющий сегмент, где живут SSH и мониторинг.
  const verdict = await checkIp(mgmt.cidrNotation, officeIp);

  console.log();
  console.log('Проверка доступа в управляющий сегмент (whitelist)');
  console.log(`  IP ${officeIp} против подсети mgmt ${mgmt.cidrNotation}`);
  console.log(`  ${verdict.details}`);
  console.log();

  if (verdict.isInRange) {
    console.log(`ДОСТУП РАЗРЕШЁН: ${officeIp} входит в mgmt-подсеть ${mgmt.cidrNotation}.`);
    return 0;
  }

  console.log(`ДОСТУП ЗАПРЕЩЁН: ${officeIp} не входит в mgmt-подсеть ${mgmt.cidrNotation}.`);
  return 3;
}

// Запуск только когда файл выполняется напрямую, а не импортируется.
if (process.argv[1]?.includes('index')) {
  main()
    .then((code) => process.exit(code))
    .catch((error: unknown) => {
      console.error('Ошибка:', error instanceof Error ? error.message : error);
      process.exit(1);
    });
}
