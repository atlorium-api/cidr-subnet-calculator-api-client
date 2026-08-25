// Клиент CIDR API Atlorium — калькулятор подсетей, планирование адресации сети.
//
// Запуск (работает сразу, без регистрации — на демо-ключе):
//     dotnet run
//     dotnet run 172.16.0.0/12 16 172.16.48.7
//
// Боевой ключ: получить на https://atlorium.com и положить в переменную окружения
// ATLORIUM_API_KEY. Код при этом не меняется.

using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;

// Публичный демо-ключ. У большинства сервисов Atlorium он отдаёт моки, но CIDR
// считается ЛОКАЛЬНО, без внешних источников — мокать тут нечего. Поэтому демо-ключ
// возвращает НАСТОЯЩИЙ расчёт: арифметика подсетей подлинная, а не выдуманная.
const string SandboxKey = "ak_sandbox_demo_mockdata_v1";

var apiKey = Environment.GetEnvironmentVariable("ATLORIUM_API_KEY") ?? SandboxKey;
var baseUrl = Environment.GetEnvironmentVariable("ATLORIUM_BASE_URL") ?? "https://atlorium.com";

using var http = new HttpClient
{
    BaseAddress = new Uri(baseUrl),
    Timeout = TimeSpan.FromSeconds(30),
};
http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", apiKey);
http.DefaultRequestHeaders.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));

var client = new CidrClient(http);

if (apiKey == SandboxKey)
{
    Console.WriteLine("Демо-ключ: расчёт НАСТОЯЩИЙ — CIDR считается локально, моков здесь нет.\n");
}

var cidr = args.Length > 0 ? args[0] : "10.0.0.0/16";
var newMask = args.Length > 1 ? int.Parse(args[1]) : 20;
// IP офиса, который должен попасть в управляющий сегмент (whitelist).
var officeIp = args.Length > 2 ? args[2] : "10.0.48.7";

Plan plan;
IpRangeCheck verdict;
SubnetInfo mgmt;

try
{
    plan = await SubnetPlanner.PlanSubnetsAsync(client, cidr, newMask);
    SubnetPlanner.PrintPlan(plan);

    if (!plan.Assigned.TryGetValue("mgmt", out var assigned))
    {
        Console.WriteLine("\nПодсети под управляющий сегмент не хватило — проверка доступа пропущена.");
        return 0;
    }
    mgmt = assigned;

    // Прикладная ценность: проверка ACL/whitelist прямо из кода.
    // Впустить ли IP офиса в управляющий сегмент, где живут SSH и мониторинг.
    verdict = await client.CheckIpAsync(mgmt.CidrNotation, officeIp);
}
catch (AtloriumException error)
{
    Console.Error.WriteLine($"Ошибка: {error.Message}");
    return 1;
}

Console.WriteLine();
Console.WriteLine("Проверка доступа в управляющий сегмент (whitelist)");
Console.WriteLine($"  IP {officeIp} против подсети mgmt {mgmt.CidrNotation}");
Console.WriteLine($"  {verdict.Details}");
Console.WriteLine();

if (verdict.IsInRange)
{
    Console.WriteLine($"ДОСТУП РАЗРЕШЁН: {officeIp} входит в mgmt-подсеть {mgmt.CidrNotation}.");
    return 0;
}

Console.WriteLine($"ДОСТУП ЗАПРЕЩЁН: {officeIp} не входит в mgmt-подсеть {mgmt.CidrNotation}.");
return 3;

// ── Клиент ───────────────────────────────────────────────────────────────────

/// <summary>Ошибка API: HTTP-код разложен в человекочитаемую причину.</summary>
public sealed class AtloriumException(HttpStatusCode status, string body)
    : Exception($"HTTP {(int)status}: {Explain(status)}. Ответ сервера: {body[..Math.Min(200, body.Length)]}")
{
    public HttpStatusCode Status { get; } = status;

    private static string Explain(HttpStatusCode status) => (int)status switch
    {
        400 => "Некорректный IP-адрес, CIDR или маска",
        401 => "API-ключ отсутствует, просрочен или недействителен",
        402 => "Недостаточно кредитов на балансе — пополните на https://atlorium.com",
        404 => "Маршрут не найден: у /api/cidr нет корневого маршрута, "
               + "вызывайте /calculate, /subnets, /check или /supernet",
        429 => "Превышен лимит запросов — повторите позже",
        500 => "Внутренняя ошибка при вычислении CIDR",
        503 => "Сервис временно недоступен (за сбой на своей стороне мы не списываем деньги)",
        _ => "Неизвестная ошибка",
    };
}

public sealed class CidrClient(HttpClient http)
{
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web);

    // Лимит сервиса щедрый, но 429 всё равно возможен,
    // если с того же адреса работает кто-то ещё.
    private const int RetryDelay = 20;
    private const int MaxRetries = 1;

    // Потолок ожидания. Исчерпав ЧАСОВОЙ лимит, сервер честно отвечает Retry-After на
    // десятки минут — и клиент, слепо доверяющий заголовку, «зависнет» на всё это время
    // (а в CI просто съест бюджет джоба). Дольше потолка не ждём.
    private const int MaxRetryDelay = 120;

    /// <summary>Все параметры блока: сеть, broadcast, маска, wildcard, диапазон, хосты.</summary>
    public Task<CidrCalculation> CalculateAsync(string ip, int mask)
        => GetAsync<CidrCalculation>($"/api/Cidr/calculate?ip={Uri.EscapeDataString(ip)}&mask={mask}");

    /// <summary>Разбить сеть на подсети новой маски. Сервер отдаёт максимум 128 штук.</summary>
    public Task<SubnetBreakdown> SplitSubnetsAsync(string cidr, int newMask)
        => GetAsync<SubnetBreakdown>($"/api/Cidr/subnets?cidr={Uri.EscapeDataString(cidr)}&newMask={newMask}");

    /// <summary>Входит ли IP в диапазон CIDR. Основа проверки ACL/whitelist из кода.</summary>
    public Task<IpRangeCheck> CheckIpAsync(string cidr, string ip)
        => GetAsync<IpRangeCheck>($"/api/Cidr/check?cidr={Uri.EscapeDataString(cidr)}&ip={Uri.EscapeDataString(ip)}");

    private async Task<T> GetAsync<T>(string path)
    {
        for (var attempt = 0; attempt <= MaxRetries; attempt++)
        {
            using var response = await http.GetAsync(path);

            // 429 — не поломка, а реальный лимит продукта. Ждём и повторяем один раз.
            if (response.StatusCode == HttpStatusCode.TooManyRequests && attempt < MaxRetries)
            {
                var delay = RetryAfter(response);
                if (delay == 0)
                {
                    throw new AtloriumException(HttpStatusCode.TooManyRequests,
                        "лимит запросов по IP исчерпан, повторите позже");
                }

                await Console.Error.WriteLineAsync($"  ... лимит запросов, пауза {delay} с");
                await Task.Delay(TimeSpan.FromSeconds(delay));
                continue;
            }

            if (!response.IsSuccessStatusCode)
            {
                throw new AtloriumException(response.StatusCode, await response.Content.ReadAsStringAsync());
            }

            var json = await response.Content.ReadAsStringAsync();
            return JsonSerializer.Deserialize<T>(json, JsonOptions)
                   ?? throw new InvalidOperationException("Пустой ответ API.");
        }

        throw new AtloriumException(HttpStatusCode.TooManyRequests, "лимит запросов не отпустил после повтора");
    }

    /// <summary>Сколько ждать после 429. Значения выше потолка не берём на веру — вернём 0.</summary>
    private static int RetryAfter(HttpResponseMessage response)
    {
        var raw = response.Headers.TryGetValues("Retry-After", out var values)
            ? values.FirstOrDefault()
            : null;

        if (!int.TryParse(raw, out var seconds) || seconds <= 0)
        {
            return RetryDelay;
        }

        return seconds <= MaxRetryDelay ? seconds : 0;
    }
}

// ── Модель ответа ────────────────────────────────────────────────────────────
// Обратите внимание на типы счётчиков: это string, а не int. Так отвечает API.

/// <summary>Одна подсеть в разбиении.</summary>
public sealed record SubnetInfo
{
    public int Index { get; init; }
    public string NetworkAddress { get; init; } = "";
    public string BroadcastAddress { get; init; } = "";
    public string FirstUsableIp { get; init; } = "";
    public string LastUsableIp { get; init; } = "";

    /// <summary>Строка с разделителем разрядов: «4 094» (U+00A0). Разбирать через Counts.Parse.</summary>
    public string HostCount { get; init; } = "";

    public string CidrNotation { get; init; } = "";
}

/// <summary>Результат GET /api/Cidr/subnets.</summary>
public sealed record SubnetBreakdown
{
    public string OriginalCidr { get; init; } = "";
    public int NewMask { get; init; }

    /// <summary>Строка: подсетей может быть астрономически много (IPv6).</summary>
    public string TotalSubnets { get; init; } = "";

    public int DisplayedCount { get; init; }
    public bool IsTruncated { get; init; }
    public IReadOnlyList<SubnetInfo> Subnets { get; init; } = [];
    public bool Success { get; init; }
    public string? Error { get; init; }
}

/// <summary>Результат GET /api/Cidr/check.</summary>
public sealed record IpRangeCheck
{
    public string Cidr { get; init; } = "";
    public string IpAddress { get; init; } = "";
    public bool IsInRange { get; init; }
    public string Details { get; init; } = "";
    public bool Success { get; init; }
    public string? Error { get; init; }
}

/// <summary>Результат GET /api/Cidr/calculate.</summary>
public sealed record CidrCalculation
{
    public string IpAddress { get; init; } = "";
    public int Mask { get; init; }
    public int IpVersion { get; init; }
    public string NetworkAddress { get; init; } = "";
    public string BroadcastAddress { get; init; } = "";
    public string Netmask { get; init; } = "";
    public string WildcardMask { get; init; } = "";
    public string FirstUsableIp { get; init; } = "";
    public string LastUsableIp { get; init; } = "";

    /// <summary>Строка, см. Counts.Parse.</summary>
    public string TotalHosts { get; init; } = "";

    /// <summary>Строка, см. Counts.Parse.</summary>
    public string UsableHosts { get; init; } = "";

    public string CidrNotation { get; init; } = "";
    public string BinaryRepresentation { get; init; } = "";
    public string HexRepresentation { get; init; } = "";
    public string BinaryMask { get; init; } = "";
    public bool Success { get; init; }
    public string? Error { get; init; }
}

// ── Разбор числовых полей ─────────────────────────────────────────────────────
// ГЛАВНАЯ ЛОВУШКА ЭТОГО API. Счётчики (TotalHosts, UsableHosts, TotalSubnets,
// HostCount) приходят СТРОКАМИ, уже отформатированными для человека — с русским
// разделителем разрядов, а это НЕРАЗРЫВНЫЙ ПРОБЕЛ U+00A0.
//
// Наивный int.Parse("4 094") бросит FormatException. Поэтому перед разбором строку
// надо почистить.
//
// Почему счётчики вообще строки, а не числа: для IPv6 их значения не помещаются ни
// в один целочисленный тип (у /0 это 2^128 адресов). Строка не теряет точность.

public static class Counts
{
    /// <summary>
    /// Мусор, который выкидываем перед разбором. Коды, а не литералы: символы невидимые.
    /// U+00A0 — неразрывный пробел (именно им сервер разделяет разряды), U+202F — узкий
    /// неразрывный, U+2009 — тонкий, 0x20 — обычный пробел, 0x2C — запятая.
    /// </summary>
    private static readonly char[] Junk = [(char)0x00A0, (char)0x202F, (char)0x2009, (char)0x20, (char)0x2C];

    /// <summary>Строковый счётчик API → число. -1, если разобрать не удалось.</summary>
    public static long Parse(string? raw)
    {
        if (string.IsNullOrEmpty(raw))
        {
            return -1;
        }

        var cleaned = new StringBuilder(raw.Length);
        foreach (var symbol in raw)
        {
            if (Array.IndexOf(Junk, symbol) < 0)
            {
                cleaned.Append(symbol);
            }
        }

        return long.TryParse(cleaned.ToString(), out var value) ? value : -1;
    }

    /// <summary>Число → «4 094». Обычные пробелы, а не U+00A0: чтобы вывод копировался.</summary>
    public static string Format(long value)
    {
        if (value < 0)
        {
            return "?";
        }

        // ToString("N0", ru-RU) подставил бы обратно U+00A0 — поэтому группируем сами.
        var digits = value.ToString();
        var output = new StringBuilder(digits.Length + digits.Length / 3);

        for (var i = 0; i < digits.Length; i++)
        {
            if (i > 0 && (digits.Length - i) % 3 == 0)
            {
                output.Append(' ');
            }
            output.Append(digits[i]);
        }

        return output.ToString();
    }
}

// ── Применение данных: план адресации сети ────────────────────────────────────
// Список подсетей сам по себе — просто JSON. Ценность появляется, когда подсети
// разложены по ролям инфраструктуры, а доступ к управляющему сегменту проверен.

/// <summary>Роль инфраструктуры, под которую отводится подсеть.</summary>
public sealed record Role(string Name, string Description);

/// <summary>Готовый план адресации.</summary>
public sealed record Plan
{
    public string Cidr { get; init; } = "";
    public int NewMask { get; init; }
    public long TotalSubnets { get; init; }
    public IReadOnlyList<SubnetInfo> Subnets { get; init; } = [];
    public bool Truncated { get; init; }

    /// <summary>Роль → подсеть, которая под неё отведена.</summary>
    public IReadOnlyDictionary<string, SubnetInfo> Assigned { get; init; }
        = new Dictionary<string, SubnetInfo>();

    public long Capacity { get; init; }
}

public static class SubnetPlanner
{
    /// <summary>Первые подсети получают роль, остальные уходят в резерв.</summary>
    private static readonly Role[] Roles =
    [
        new("prod", "продакшн"),
        new("staging", "предпродакшн"),
        new("dmz", "публичные сервисы"),
        new("mgmt", "управление: SSH, мониторинг"),
    ];

    // Сколько строк таблицы печатать. Сервер отдаёт до 128 подсетей — вываливать их
    // все в консоль бессмысленно.
    private const int MaxRows = 16;

    /// <summary>Разбить сеть на подсети и разложить первые из них по ролям инфраструктуры.</summary>
    public static async Task<Plan> PlanSubnetsAsync(CidrClient client, string cidr, int newMask)
    {
        var breakdown = await client.SplitSubnetsAsync(cidr, newMask);

        if (!breakdown.Success)
        {
            throw new AtloriumException(HttpStatusCode.BadRequest, breakdown.Error ?? "расчёт не выполнен");
        }

        // Ёмкость плана: сумма пригодных хостов по всем показанным подсетям.
        // Именно здесь наивный int.Parse свалился бы с исключением.
        var capacity = breakdown.Subnets
            .Select(subnet => Counts.Parse(subnet.HostCount))
            .Where(hosts => hosts > 0)
            .Sum();

        var assigned = new Dictionary<string, SubnetInfo>();
        for (var i = 0; i < Roles.Length && i < breakdown.Subnets.Count; i++)
        {
            assigned[Roles[i].Name] = breakdown.Subnets[i];
        }

        return new Plan
        {
            Cidr = breakdown.OriginalCidr,
            NewMask = breakdown.NewMask,
            TotalSubnets = Counts.Parse(breakdown.TotalSubnets),
            Subnets = breakdown.Subnets,
            Truncated = breakdown.IsTruncated,
            Assigned = assigned,
            Capacity = capacity,
        };
    }

    /// <summary>Подпись роли для строки таблицы.</summary>
    private static string RoleOf(int index)
        => index >= Roles.Length
            ? "(резерв)"
            : $"{Roles[index].Name,-8}— {Roles[index].Description}";

    public static void PrintPlan(Plan plan)
    {
        Console.WriteLine($"План адресации: {plan.Cidr} → /{plan.NewMask}");
        Console.WriteLine($"Всего подсетей: {Counts.Format(plan.TotalSubnets)}, показано: {plan.Subnets.Count}");
        if (plan.Truncated)
        {
            Console.WriteLine("Сервер вернул не все подсети: их больше 128 (isTruncated = true).");
        }
        Console.WriteLine();

        Console.WriteLine($"  {"#",-4}{"CIDR",-16}{"ДИАПАЗОН ХОСТОВ",-28}{"ХОСТОВ",7}  РОЛЬ");
        for (var i = 0; i < plan.Subnets.Count && i < MaxRows; i++)
        {
            var subnet = plan.Subnets[i];
            var span = $"{subnet.FirstUsableIp} – {subnet.LastUsableIp}";
            var hosts = Counts.Format(Counts.Parse(subnet.HostCount));
            Console.WriteLine($"  {subnet.Index,-4}{subnet.CidrNotation,-16}{span,-28}{hosts,7}  {RoleOf(i)}");
        }

        var hidden = plan.Subnets.Count - MaxRows;
        if (hidden > 0)
        {
            Console.WriteLine($"  ... ещё {hidden} подсетей не показано");
        }

        Console.WriteLine();
        Console.WriteLine($"Ролей распределено: {plan.Assigned.Count}, "
                          + $"в резерве: {Math.Max(plan.Subnets.Count - plan.Assigned.Count, 0)}. "
                          + $"Суммарно пригодных адресов: {Counts.Format(plan.Capacity)}.");
    }
}
