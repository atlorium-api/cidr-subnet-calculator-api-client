// Клиент CIDR API Atlorium — калькулятор подсетей, планирование адресации сети.
//
// Запуск (работает сразу, без регистрации — на демо-ключе):
//
//	go run .
//	go run . 172.16.0.0/12 16 172.16.48.7
//
// Боевой ключ: получить на https://atlorium.com и положить в переменную окружения
// ATLORIUM_API_KEY. Код при этом не меняется.
package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// SandboxKey — публичный демо-ключ. У большинства сервисов Atlorium он отдаёт моки,
// но CIDR считается ЛОКАЛЬНО, без внешних источников — мокать тут нечего. Поэтому
// демо-ключ возвращает НАСТОЯЩИЙ расчёт: арифметика подсетей подлинная.
const SandboxKey = "ak_sandbox_demo_mockdata_v1"

const (
	// Лимит сервиса щедрый, но 429 всё равно возможен,
	// если с того же адреса работает кто-то ещё.
	RetryDelay = 20 * time.Second
	MaxRetries = 1

	// Потолок ожидания. Исчерпав ЧАСОВОЙ лимит, сервер честно отвечает Retry-After на
	// десятки минут — и клиент, слепо доверяющий заголовку, «зависнет» на всё это
	// время (а в CI просто съест бюджет джоба). Дольше потолка не ждём.
	MaxRetryDelay = 120 * time.Second

	// Сколько строк таблицы печатать. Сервер отдаёт до 128 подсетей — вываливать их
	// все в консоль бессмысленно.
	MaxRows = 16
)

var (
	apiKey  = envOr("ATLORIUM_API_KEY", SandboxKey)
	baseURL = envOr("ATLORIUM_BASE_URL", "https://atlorium.com")
	client  = &http.Client{Timeout: 30 * time.Second}
)

func envOr(key, fallback string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return fallback
}

// ── Модель ответа ────────────────────────────────────────────────────────────
// Обратите внимание на типы счётчиков: это string, а не int. Так отвечает API.

// SubnetInfo — одна подсеть в разбиении.
type SubnetInfo struct {
	Index            int    `json:"index"`
	NetworkAddress   string `json:"networkAddress"`
	BroadcastAddress string `json:"broadcastAddress"`
	FirstUsableIP    string `json:"firstUsableIp"`
	LastUsableIP     string `json:"lastUsableIp"`
	HostCount        string `json:"hostCount"` // "4<U+00A0>094" — неразрывный пробел, см. ParseCount
	CidrNotation     string `json:"cidrNotation"`
}

// SubnetBreakdown — результат GET /api/Cidr/subnets.
type SubnetBreakdown struct {
	OriginalCidr   string       `json:"originalCidr"`
	NewMask        int          `json:"newMask"`
	TotalSubnets   string       `json:"totalSubnets"` // строка: подсетей может быть очень много
	DisplayedCount int          `json:"displayedCount"`
	IsTruncated    bool         `json:"isTruncated"`
	Subnets        []SubnetInfo `json:"subnets"`
	Success        bool         `json:"success"`
	Error          *string      `json:"error"`
}

// IPRangeCheck — результат GET /api/Cidr/check.
type IPRangeCheck struct {
	Cidr      string  `json:"cidr"`
	IPAddress string  `json:"ipAddress"`
	IsInRange bool    `json:"isInRange"`
	Details   string  `json:"details"`
	Success   bool    `json:"success"`
	Error     *string `json:"error"`
}

// CidrCalculation — результат GET /api/Cidr/calculate.
type CidrCalculation struct {
	IPAddress            string  `json:"ipAddress"`
	Mask                 int     `json:"mask"`
	IPVersion            int     `json:"ipVersion"`
	NetworkAddress       string  `json:"networkAddress"`
	BroadcastAddress     string  `json:"broadcastAddress"`
	Netmask              string  `json:"netmask"`
	WildcardMask         string  `json:"wildcardMask"`
	FirstUsableIP        string  `json:"firstUsableIp"`
	LastUsableIP         string  `json:"lastUsableIp"`
	TotalHosts           string  `json:"totalHosts"`  // строка, см. ParseCount
	UsableHosts          string  `json:"usableHosts"` // строка, см. ParseCount
	CidrNotation         string  `json:"cidrNotation"`
	BinaryRepresentation string  `json:"binaryRepresentation"`
	HexRepresentation    string  `json:"hexRepresentation"`
	BinaryMask           string  `json:"binaryMask"`
	Success              bool    `json:"success"`
	Error                *string `json:"error"`
}

// APIError раскладывает HTTP-код в человекочитаемую причину.
type APIError struct {
	Status int
	Body   string
}

func (e *APIError) Error() string {
	reasons := map[int]string{
		400: "некорректный IP-адрес, CIDR или маска",
		401: "API-ключ отсутствует, просрочен или недействителен",
		402: "недостаточно кредитов на балансе — пополните на https://atlorium.com",
		404: "маршрут не найден: у /api/cidr нет корневого маршрута, вызывайте /calculate, /subnets, /check или /supernet",
		429: "превышен лимит запросов — повторите позже",
		500: "внутренняя ошибка при вычислении CIDR",
		503: "сервис временно недоступен (за сбой на своей стороне мы не списываем деньги)",
	}
	reason, ok := reasons[e.Status]
	if !ok {
		reason = "неизвестная ошибка"
	}
	return fmt.Sprintf("HTTP %d: %s. Ответ сервера: %s", e.Status, reason, e.Body)
}

// ── Разбор числовых полей ─────────────────────────────────────────────────────
// ГЛАВНАЯ ЛОВУШКА ЭТОГО API. Счётчики (totalHosts, usableHosts, totalSubnets,
// hostCount) приходят СТРОКАМИ, уже отформатированными для человека — с русским
// разделителем разрядов, а это НЕРАЗРЫВНЫЙ ПРОБЕЛ U+00A0:
//
//	"hostCount": "4 094"
//
// Наивный strconv.Atoi("4 094") вернёт ошибку, и хост-каунт молча уедет в ноль.
// Поэтому перед разбором строку надо почистить.
//
// Почему счётчики вообще строки, а не числа: для IPv6 их значения не помещаются ни
// в один целочисленный тип (у /0 это 2^128 адресов). Строка не теряет точность.

// junkRunes — что выкидываем перед разбором. Коды, а не литералы: символы невидимые.
// U+00A0 — неразрывный пробел (именно им сервер разделяет разряды), U+202F — узкий
// неразрывный, U+2009 — тонкий, 0x20 — обычный пробел, 0x2C — запятая.
var junkRunes = []rune{0x00A0, 0x202F, 0x2009, 0x20, 0x2C}

// ParseCount превращает строковый счётчик API в число. -1, если разобрать не удалось.
func ParseCount(raw string) int64 {
	cleaned := strings.Map(func(r rune) rune {
		for _, junk := range junkRunes {
			if r == junk {
				return -1 // выкинуть символ
			}
		}
		return r
	}, raw)

	value, err := strconv.ParseInt(cleaned, 10, 64)
	if err != nil {
		return -1
	}
	return value
}

// FormatCount печатает число как «4 094» — обычными пробелами, а не U+00A0,
// чтобы вывод нормально копировался.
func FormatCount(value int64) string {
	if value < 0 {
		return "?"
	}

	digits := strconv.FormatInt(value, 10)
	var out strings.Builder
	for i, digit := range digits {
		if i > 0 && (len(digits)-i)%3 == 0 {
			out.WriteRune(' ')
		}
		out.WriteRune(digit)
	}
	return out.String()
}

// ── Клиент ────────────────────────────────────────────────────────────────────

// retryAfter сообщает, сколько ждать после 429. Значения выше потолка не берём на
// веру: возвращаем 0, чтобы вызывающий сдался, а не спал десятки минут.
func retryAfter(response *http.Response) time.Duration {
	seconds, err := strconv.Atoi(response.Header.Get("Retry-After"))
	if err != nil || seconds <= 0 {
		return RetryDelay
	}

	delay := time.Duration(seconds) * time.Second
	if delay > MaxRetryDelay {
		return 0
	}
	return delay
}

func get(path string, query url.Values, target any) error {
	endpoint := baseURL + path + "?" + query.Encode()

	for attempt := 0; attempt <= MaxRetries; attempt++ {
		request, err := http.NewRequest(http.MethodGet, endpoint, nil)
		if err != nil {
			return err
		}
		request.Header.Set("Authorization", "Bearer "+apiKey)
		request.Header.Set("Accept", "application/json")

		response, err := client.Do(request)
		if err != nil {
			return err
		}

		body, err := io.ReadAll(response.Body)
		response.Body.Close()
		if err != nil {
			return err
		}

		// 429 — не поломка, а реальный лимит продукта. Ждём и повторяем один раз.
		if response.StatusCode == http.StatusTooManyRequests && attempt < MaxRetries {
			delay := retryAfter(response)
			if delay == 0 {
				return &APIError{Status: 429, Body: "лимит запросов по IP исчерпан, повторите позже"}
			}
			fmt.Fprintf(os.Stderr, "  ... лимит запросов, пауза %s\n", delay)
			time.Sleep(delay)
			continue
		}

		if response.StatusCode != http.StatusOK {
			return &APIError{Status: response.StatusCode, Body: string(body)}
		}
		return json.Unmarshal(body, target)
	}

	return &APIError{Status: 429, Body: "лимит запросов не отпустил после повтора"}
}

// Calculate возвращает все параметры блока: сеть, broadcast, маску, wildcard,
// диапазон пригодных адресов и счётчики хостов.
func Calculate(ip string, mask int) (*CidrCalculation, error) {
	var result CidrCalculation
	query := url.Values{"ip": {ip}, "mask": {strconv.Itoa(mask)}}
	if err := get("/api/Cidr/calculate", query, &result); err != nil {
		return nil, err
	}
	return &result, nil
}

// SplitSubnets разбивает сеть на подсети новой маски. Сервер отдаёт максимум 128.
func SplitSubnets(cidr string, newMask int) (*SubnetBreakdown, error) {
	var result SubnetBreakdown
	query := url.Values{"cidr": {cidr}, "newMask": {strconv.Itoa(newMask)}}
	if err := get("/api/Cidr/subnets", query, &result); err != nil {
		return nil, err
	}
	return &result, nil
}

// CheckIP проверяет, входит ли IP в диапазон CIDR. Основа проверки ACL/whitelist.
func CheckIP(cidr, ip string) (*IPRangeCheck, error) {
	var result IPRangeCheck
	query := url.Values{"cidr": {cidr}, "ip": {ip}}
	if err := get("/api/Cidr/check", query, &result); err != nil {
		return nil, err
	}
	return &result, nil
}

// ── Применение данных: план адресации сети ────────────────────────────────────
// Список подсетей сам по себе — просто JSON. Ценность появляется, когда подсети
// разложены по ролям инфраструктуры, а доступ к управляющему сегменту проверен.

// Role — роль инфраструктуры, под которую отводится подсеть.
type Role struct {
	Name        string
	Description string
}

// Roles — первые подсети получают роль, остальные уходят в резерв.
var Roles = []Role{
	{"prod", "продакшн"},
	{"staging", "предпродакшн"},
	{"dmz", "публичные сервисы"},
	{"mgmt", "управление: SSH, мониторинг"},
}

// Plan — готовый план адресации.
type Plan struct {
	Cidr         string
	NewMask      int
	TotalSubnets int64
	Subnets      []SubnetInfo
	Truncated    bool
	Assigned     map[string]SubnetInfo // роль → отведённая под неё подсеть
	Capacity     int64
}

// PlanSubnets разбивает сеть на подсети и раскладывает первые из них по ролям.
func PlanSubnets(cidr string, newMask int) (*Plan, error) {
	breakdown, err := SplitSubnets(cidr, newMask)
	if err != nil {
		return nil, err
	}

	if !breakdown.Success {
		message := "расчёт не выполнен"
		if breakdown.Error != nil {
			message = *breakdown.Error
		}
		return nil, &APIError{Status: 400, Body: message}
	}

	// Ёмкость плана: сумма пригодных хостов по всем показанным подсетям.
	// Именно здесь наивный разбор строк дал бы 0 вместо 65 504.
	var capacity int64
	for _, subnet := range breakdown.Subnets {
		if hosts := ParseCount(subnet.HostCount); hosts > 0 {
			capacity += hosts
		}
	}

	assigned := make(map[string]SubnetInfo, len(Roles))
	for i, role := range Roles {
		if i < len(breakdown.Subnets) {
			assigned[role.Name] = breakdown.Subnets[i]
		}
	}

	return &Plan{
		Cidr:         breakdown.OriginalCidr,
		NewMask:      breakdown.NewMask,
		TotalSubnets: ParseCount(breakdown.TotalSubnets),
		Subnets:      breakdown.Subnets,
		Truncated:    breakdown.IsTruncated,
		Assigned:     assigned,
		Capacity:     capacity,
	}, nil
}

// roleOf возвращает подпись роли для строки таблицы.
func roleOf(index int) string {
	if index >= len(Roles) {
		return "(резерв)"
	}
	return fmt.Sprintf("%-8s— %s", Roles[index].Name, Roles[index].Description)
}

func printPlan(plan *Plan) {
	fmt.Printf("План адресации: %s → /%d\n", plan.Cidr, plan.NewMask)
	fmt.Printf("Всего подсетей: %s, показано: %d\n", FormatCount(plan.TotalSubnets), len(plan.Subnets))
	if plan.Truncated {
		fmt.Println("Сервер вернул не все подсети: их больше 128 (isTruncated = true).")
	}
	fmt.Println()

	fmt.Printf("  %-4s%-16s%-28s%7s  РОЛЬ\n", "#", "CIDR", "ДИАПАЗОН ХОСТОВ", "ХОСТОВ")
	for index, subnet := range plan.Subnets {
		if index >= MaxRows {
			break
		}
		span := subnet.FirstUsableIP + " – " + subnet.LastUsableIP
		hosts := FormatCount(ParseCount(subnet.HostCount))
		fmt.Printf("  %-4d%-16s%-28s%7s  %s\n",
			subnet.Index, subnet.CidrNotation, span, hosts, roleOf(index))
	}

	if hidden := len(plan.Subnets) - MaxRows; hidden > 0 {
		fmt.Printf("  ... ещё %d подсетей не показано\n", hidden)
	}

	reserve := len(plan.Subnets) - len(plan.Assigned)
	if reserve < 0 {
		reserve = 0
	}
	fmt.Println()
	fmt.Printf("Ролей распределено: %d, в резерве: %d. Суммарно пригодных адресов: %s.\n",
		len(plan.Assigned), reserve, FormatCount(plan.Capacity))
}

func main() {
	if apiKey == SandboxKey {
		fmt.Println("Демо-ключ: расчёт НАСТОЯЩИЙ — CIDR считается локально, моков здесь нет.")
		fmt.Println()
	}

	cidr := "10.0.0.0/16"
	if len(os.Args) > 1 {
		cidr = os.Args[1]
	}

	newMask := 20
	if len(os.Args) > 2 {
		parsed, err := strconv.Atoi(os.Args[2])
		if err != nil {
			fmt.Fprintln(os.Stderr, "Ошибка: новая маска должна быть числом:", os.Args[2])
			os.Exit(1)
		}
		newMask = parsed
	}

	// IP офиса, который должен попасть в управляющий сегмент (whitelist).
	officeIP := "10.0.48.7"
	if len(os.Args) > 3 {
		officeIP = os.Args[3]
	}

	plan, err := PlanSubnets(cidr, newMask)
	if err != nil {
		fmt.Fprintln(os.Stderr, "Ошибка:", err)
		os.Exit(1)
	}
	printPlan(plan)

	mgmt, ok := plan.Assigned["mgmt"]
	if !ok {
		fmt.Println("\nПодсети под управляющий сегмент не хватило — проверка доступа пропущена.")
		return
	}

	// Прикладная ценность: проверка ACL/whitelist прямо из кода.
	// Впустить ли IP офиса в управляющий сегмент, где живут SSH и мониторинг.
	verdict, err := CheckIP(mgmt.CidrNotation, officeIP)
	if err != nil {
		fmt.Fprintln(os.Stderr, "Ошибка:", err)
		os.Exit(1)
	}

	fmt.Println()
	fmt.Println("Проверка доступа в управляющий сегмент (whitelist)")
	fmt.Printf("  IP %s против подсети mgmt %s\n", officeIP, mgmt.CidrNotation)
	fmt.Printf("  %s\n", verdict.Details)
	fmt.Println()

	if verdict.IsInRange {
		fmt.Printf("ДОСТУП РАЗРЕШЁН: %s входит в mgmt-подсеть %s.\n", officeIP, mgmt.CidrNotation)
		return
	}

	fmt.Printf("ДОСТУП ЗАПРЕЩЁН: %s не входит в mgmt-подсеть %s.\n", officeIP, mgmt.CidrNotation)
	os.Exit(3)
}
