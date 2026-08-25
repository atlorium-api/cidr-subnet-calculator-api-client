/*
 * Клиент CIDR API Atlorium — калькулятор подсетей, планирование адресации сети.
 *
 * Запуск (работает сразу, без регистрации — на демо-ключе).
 * Начиная с Java 11 файл запускается напрямую, без компиляции и без зависимостей:
 *
 *     java Main.java
 *     java Main.java 172.16.0.0/12 16 172.16.48.7
 *
 * Боевой ключ: получить на https://atlorium.com и положить в переменную окружения
 * ATLORIUM_API_KEY. Код при этом не меняется.
 */

import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public class Main {

    /**
     * Публичный демо-ключ. У большинства сервисов Atlorium он отдаёт моки, но CIDR
     * считается ЛОКАЛЬНО, без внешних источников — мокать тут нечего. Поэтому демо-ключ
     * возвращает НАСТОЯЩИЙ расчёт: арифметика подсетей подлинная, а не выдуманная.
     */
    static final String SANDBOX_KEY = "ak_sandbox_demo_mockdata_v1";

    static final String API_KEY = envOr("ATLORIUM_API_KEY", SANDBOX_KEY);
    static final String BASE_URL = envOr("ATLORIUM_BASE_URL", "https://atlorium.com");

    /**
     * Лимит сервиса щедрый, но 429 всё равно возможен,
     * если с того же адреса работает кто-то ещё.
     */
    static final int RETRY_DELAY = 20;
    static final int MAX_RETRIES = 1;

    /**
     * Потолок ожидания. Исчерпав ЧАСОВОЙ лимит, сервер честно отвечает Retry-After на
     * десятки минут — и клиент, слепо доверяющий заголовку, «зависнет» на всё это время
     * (а в CI просто съест бюджет джоба). Дольше потолка не ждём.
     */
    static final int MAX_RETRY_DELAY = 120;

    /** Сколько строк таблицы печатать: сервер отдаёт до 128 подсетей. */
    static final int MAX_ROWS = 16;

    static final HttpClient CLIENT = HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(30))
            .build();

    static String envOr(String key, String fallback) {
        String value = System.getenv(key);
        return (value == null || value.isBlank()) ? fallback : value;
    }

    /** Ошибка API: HTTP-код разложен в человекочитаемую причину. */
    static class AtloriumException extends RuntimeException {
        private static final Map<Integer, String> REASONS = Map.of(
                400, "Некорректный IP-адрес, CIDR или маска",
                401, "API-ключ отсутствует, просрочен или недействителен",
                402, "Недостаточно кредитов на балансе — пополните на https://atlorium.com",
                404, "Маршрут не найден: у /api/cidr нет корневого маршрута, "
                        + "вызывайте /calculate, /subnets, /check или /supernet",
                429, "Превышен лимит запросов — повторите позже",
                500, "Внутренняя ошибка при вычислении CIDR",
                503, "Сервис временно недоступен (за сбой на своей стороне мы не списываем деньги)");

        final int status;

        AtloriumException(int status, String body) {
            super("HTTP " + status + ": "
                    + REASONS.getOrDefault(status, "Неизвестная ошибка")
                    + ". Ответ сервера: " + body.substring(0, Math.min(200, body.length())));
            this.status = status;
        }
    }

    // ── Разбор числовых полей ────────────────────────────────────────────────
    // ГЛАВНАЯ ЛОВУШКА ЭТОГО API. Счётчики (totalHosts, usableHosts, totalSubnets,
    // hostCount) приходят СТРОКАМИ, уже отформатированными для человека — с русским
    // разделителем разрядов, а это НЕРАЗРЫВНЫЙ ПРОБЕЛ U+00A0.
    //
    // Наивный Integer.parseInt("4 094") падает с NumberFormatException.
    // Поэтому перед разбором строку надо почистить.
    //
    // Почему счётчики вообще строки, а не числа: для IPv6 их значения не помещаются
    // ни в один целочисленный тип (у /0 это 2^128 адресов). Строка не теряет точность.

    /**
     * Мусор, который выкидываем перед разбором. Коды, а не литералы: символы невидимые.
     * U+00A0 — неразрывный пробел (именно им сервер разделяет разряды), U+202F — узкий
     * неразрывный, U+2009 — тонкий, 0x20 — обычный пробел, 0x2C — запятая.
     */
    static final int[] JUNK = {0x00A0, 0x202F, 0x2009, 0x20, 0x2C};

    /** Обратный слеш (0x5C) — символ, с которого начинается JSON-escape. */
    static final char BACKSLASH = 0x5C;

    /** Строковый счётчик API → число. -1, если разобрать не удалось. */
    static long parseCount(String raw) {
        if (raw == null) {
            return -1;
        }

        StringBuilder cleaned = new StringBuilder();
        outer:
        for (char symbol : raw.toCharArray()) {
            for (int junk : JUNK) {
                if (symbol == junk) {
                    continue outer;
                }
            }
            cleaned.append(symbol);
        }

        try {
            return Long.parseLong(cleaned.toString());
        } catch (NumberFormatException error) {
            return -1;
        }
    }

    /** Число → «4 094». Обычные пробелы, а не U+00A0: чтобы вывод копировался. */
    static String formatCount(long value) {
        if (value < 0) {
            return "?";
        }

        String digits = Long.toString(value);
        StringBuilder out = new StringBuilder();
        for (int i = 0; i < digits.length(); i++) {
            if (i > 0 && (digits.length() - i) % 3 == 0) {
                out.append(' ');
            }
            out.append(digits.charAt(i));
        }
        return out.toString();
    }

    // ── Клиент ───────────────────────────────────────────────────────────────

    /** Сколько ждать после 429. Значения выше потолка не берём на веру — вернём 0. */
    static int retryAfter(HttpResponse<String> response) {
        int seconds = response.headers().firstValue("Retry-After")
                .map(raw -> {
                    try {
                        return Integer.parseInt(raw.trim());
                    } catch (NumberFormatException error) {
                        return 0;
                    }
                })
                .orElse(0);

        if (seconds <= 0) {
            return RETRY_DELAY;
        }
        return seconds <= MAX_RETRY_DELAY ? seconds : 0;
    }

    static String get(String path, String query) throws IOException, InterruptedException {
        String url = BASE_URL + path + "?" + query;

        for (int attempt = 0; attempt <= MAX_RETRIES; attempt++) {
            HttpRequest request = HttpRequest.newBuilder(URI.create(url))
                    .header("Authorization", "Bearer " + API_KEY)
                    .header("Accept", "application/json")
                    .timeout(Duration.ofSeconds(30))
                    .GET()
                    .build();

            HttpResponse<String> response = CLIENT.send(request,
                    HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));

            // 429 — не поломка, а реальный лимит продукта. Ждём и повторяем один раз.
            if (response.statusCode() == 429 && attempt < MAX_RETRIES) {
                int delay = retryAfter(response);
                if (delay == 0) {
                    throw new AtloriumException(429, "лимит запросов по IP исчерпан, повторите позже");
                }
                System.err.println("  ... лимит запросов, пауза " + delay + " с");
                Thread.sleep(delay * 1000L);
                continue;
            }

            if (response.statusCode() != 200) {
                throw new AtloriumException(response.statusCode(), response.body());
            }
            return response.body();
        }

        throw new AtloriumException(429, "лимит запросов не отпустил после повтора");
    }

    /** Разбить сеть на подсети новой маски. Сервер отдаёт максимум 128 штук. */
    static String splitSubnets(String cidr, int newMask) throws IOException, InterruptedException {
        return get("/api/Cidr/subnets",
                "cidr=" + URLEncoder.encode(cidr, StandardCharsets.UTF_8) + "&newMask=" + newMask);
    }

    /** Входит ли IP в диапазон CIDR. Основа проверки ACL/whitelist из кода. */
    static String checkIp(String cidr, String ip) throws IOException, InterruptedException {
        return get("/api/Cidr/check",
                "cidr=" + URLEncoder.encode(cidr, StandardCharsets.UTF_8)
                        + "&ip=" + URLEncoder.encode(ip, StandardCharsets.UTF_8));
    }

    /** Все параметры блока: сеть, broadcast, маска, wildcard, диапазон, хосты. */
    static String calculate(String ip, int mask) throws IOException, InterruptedException {
        return get("/api/Cidr/calculate",
                "ip=" + URLEncoder.encode(ip, StandardCharsets.UTF_8) + "&mask=" + mask);
    }

    // ── Разбор JSON ──────────────────────────────────────────────────────────
    // Пример намеренно оставлен без внешних зависимостей, чтобы запускаться одной
    // командой `java Main.java`. В рабочем проекте берите Jackson или Gson и
    // маппьте ответ в полноценную запись — эти регулярки существуют только ради
    // отсутствия pom.xml.

    static String str(String json, String field) {
        Matcher matcher = Pattern.compile("\"" + field + "\"\\s*:\\s*\"((?:[^\"\\\\]|\\\\.)*)\"").matcher(json);
        return matcher.find() ? unescape(matcher.group(1)) : null;
    }

    static boolean bool(String json, String field) {
        Matcher matcher = Pattern.compile("\"" + field + "\"\\s*:\\s*(true|false)").matcher(json);
        return matcher.find() && "true".equals(matcher.group(1));
    }

    /**
     * Число ИЛИ строка с числом: API отдаёт mask как int, а totalSubnets как string.
     * Кавычки вокруг значения поэтому необязательны.
     */
    static long num(String json, String field) {
        Matcher matcher = Pattern.compile("\"" + field + "\"\\s*:\\s*\"?([^\",}]+)\"?").matcher(json);
        return matcher.find() ? parseCount(unescape(matcher.group(1))) : -1;
    }

    /**
     * Раскрывает JSON-escape'ы. Настоящий парсер (Jackson, Gson) делает это сам —
     * а разбор регулярками отдаёт сырой текст, и про это легко забыть.
     *
     * Здесь это НЕ теория. Неразрывный пробел, которым сервер разделяет разряды
     * в счётчиках, приезжает по проводу НЕ готовым символом U+00A0, а
     * escape-последовательностью из шести ASCII-символов: обратный слеш, «u», «0»,
     * «0», «A», «0». Без раскрытия escape'а parseCount увидит эти буквальные
     * символы и честно вернёт -1 — что и происходило, пока метода не было.
     *
     * (В остальных пяти примерах этой проблемы нет: там работает настоящий
     * JSON-парсер, и до parseCount строка доходит уже с реальным U+00A0.)
     */
    static String unescape(String raw) {
        StringBuilder out = new StringBuilder(raw.length());

        for (int i = 0; i < raw.length(); i++) {
            char symbol = raw.charAt(i);

            if (symbol != BACKSLASH || i + 1 >= raw.length()) {
                out.append(symbol);
                continue;
            }

            char next = raw.charAt(i + 1);
            if (next == 'u' && i + 5 < raw.length()) {
                out.append((char) Integer.parseInt(raw.substring(i + 2, i + 6), 16));
                i += 5;
                continue;
            }

            // Классический switch, а не стрелочный: пример обязан собираться на JDK 11.
            switch (next) {
                case 'n':
                    out.append((char) 0x0A); // перевод строки
                    break;
                case 't':
                    out.append((char) 0x09); // табуляция
                    break;
                default:
                    // Кавычка, слеш, обратный слеш — представляют сами себя.
                    out.append(next);
                    break;
            }
            i++;
        }

        return out.toString();
    }

    /** Вырезает массив subnets и режет его на объекты-подсети. */
    static List<String> subnetObjects(String json) {
        List<String> objects = new ArrayList<>();

        Matcher array = Pattern.compile("\"subnets\"\\s*:\\s*\\[(.*)]", Pattern.DOTALL).matcher(json);
        if (!array.find()) {
            return objects;
        }

        Matcher object = Pattern.compile("\\{[^{}]*}").matcher(array.group(1));
        while (object.find()) {
            objects.add(object.group());
        }
        return objects;
    }

    // ── Применение данных: план адресации сети ───────────────────────────────
    // Список подсетей сам по себе — просто JSON. Ценность появляется, когда подсети
    // разложены по ролям инфраструктуры, а доступ к управляющему сегменту проверен.

    /** Роли, на которые режется сеть. Первые подсети получают роль, остальные — резерв. */
    static final String[][] ROLES = {
            {"prod", "продакшн"},
            {"staging", "предпродакшн"},
            {"dmz", "публичные сервисы"},
            {"mgmt", "управление: SSH, мониторинг"},
    };

    /** Готовый план адресации. */
    static class Plan {
        String cidr;
        long newMask;
        long totalSubnets;
        boolean truncated;
        List<String> subnets = new ArrayList<>();
        /** Роль → JSON подсети, отведённой под неё. */
        Map<String, String> assigned = new LinkedHashMap<>();
        long capacity;
    }

    /** Разбить сеть на подсети и разложить первые из них по ролям инфраструктуры. */
    static Plan planSubnets(String cidr, int newMask) throws IOException, InterruptedException {
        String json = splitSubnets(cidr, newMask);

        if (!bool(json, "success")) {
            throw new AtloriumException(400, "расчёт не выполнен: " + json);
        }

        Plan plan = new Plan();
        plan.cidr = str(json, "originalCidr");
        plan.newMask = num(json, "newMask");
        plan.totalSubnets = num(json, "totalSubnets");
        plan.truncated = bool(json, "isTruncated");
        plan.subnets = subnetObjects(json);

        // Ёмкость плана: сумма пригодных хостов по всем показанным подсетям.
        // Именно здесь наивный Integer.parseInt свалился бы с исключением.
        for (String subnet : plan.subnets) {
            long hosts = parseCount(str(subnet, "hostCount"));
            if (hosts > 0) {
                plan.capacity += hosts;
            }
        }

        for (int i = 0; i < ROLES.length && i < plan.subnets.size(); i++) {
            plan.assigned.put(ROLES[i][0], plan.subnets.get(i));
        }

        return plan;
    }

    /** Подпись роли для строки таблицы. */
    static String roleOf(int index) {
        if (index >= ROLES.length) {
            return "(резерв)";
        }
        return String.format("%-8s— %s", ROLES[index][0], ROLES[index][1]);
    }

    static void printPlan(Plan plan) {
        System.out.println("План адресации: " + plan.cidr + " → /" + plan.newMask);
        System.out.println("Всего подсетей: " + formatCount(plan.totalSubnets)
                + ", показано: " + plan.subnets.size());
        if (plan.truncated) {
            System.out.println("Сервер вернул не все подсети: их больше 128 (isTruncated = true).");
        }
        System.out.println();

        System.out.printf("  %-4s%-16s%-28s%7s  РОЛЬ%n", "#", "CIDR", "ДИАПАЗОН ХОСТОВ", "ХОСТОВ");
        for (int i = 0; i < plan.subnets.size() && i < MAX_ROWS; i++) {
            String subnet = plan.subnets.get(i);
            String span = str(subnet, "firstUsableIp") + " – " + str(subnet, "lastUsableIp");
            String hosts = formatCount(parseCount(str(subnet, "hostCount")));
            System.out.printf("  %-4d%-16s%-28s%7s  %s%n",
                    num(subnet, "index"), str(subnet, "cidrNotation"), span, hosts, roleOf(i));
        }

        int hidden = plan.subnets.size() - MAX_ROWS;
        if (hidden > 0) {
            System.out.println("  ... ещё " + hidden + " подсетей не показано");
        }

        System.out.println();
        System.out.println("Ролей распределено: " + plan.assigned.size()
                + ", в резерве: " + Math.max(plan.subnets.size() - plan.assigned.size(), 0)
                + ". Суммарно пригодных адресов: " + formatCount(plan.capacity) + ".");
    }

    public static void main(String[] args) throws Exception {
        if (API_KEY.equals(SANDBOX_KEY)) {
            System.out.println("Демо-ключ: расчёт НАСТОЯЩИЙ — CIDR считается локально, моков здесь нет.\n");
        }

        String cidr = args.length > 0 ? args[0] : "10.0.0.0/16";
        int newMask = args.length > 1 ? Integer.parseInt(args[1]) : 20;
        // IP офиса, который должен попасть в управляющий сегмент (whitelist).
        String officeIp = args.length > 2 ? args[2] : "10.0.48.7";

        Plan plan;
        String verdict;
        String mgmt;
        try {
            plan = planSubnets(cidr, newMask);
            printPlan(plan);

            mgmt = plan.assigned.get("mgmt");
            if (mgmt == null) {
                System.out.println("\nПодсети под управляющий сегмент не хватило — проверка доступа пропущена.");
                return;
            }

            // Прикладная ценность: проверка ACL/whitelist прямо из кода.
            // Впустить ли IP офиса в управляющий сегмент, где живут SSH и мониторинг.
            verdict = checkIp(str(mgmt, "cidrNotation"), officeIp);
        } catch (AtloriumException error) {
            System.err.println("Ошибка: " + error.getMessage());
            System.exit(1);
            return;
        }

        String mgmtCidr = str(mgmt, "cidrNotation");

        System.out.println();
        System.out.println("Проверка доступа в управляющий сегмент (whitelist)");
        System.out.println("  IP " + officeIp + " против подсети mgmt " + mgmtCidr);
        System.out.println("  " + str(verdict, "details"));
        System.out.println();

        if (bool(verdict, "isInRange")) {
            System.out.println("ДОСТУП РАЗРЕШЁН: " + officeIp + " входит в mgmt-подсеть " + mgmtCidr + ".");
            return;
        }

        System.out.println("ДОСТУП ЗАПРЕЩЁН: " + officeIp + " не входит в mgmt-подсеть " + mgmtCidr + ".");
        System.exit(3);
    }
}
