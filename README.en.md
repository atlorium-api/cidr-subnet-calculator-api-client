# CIDR Calculator API — subnet calculator, netmask and IP range checks

[Русский](README.md) · **English**

[![Live API tests](https://github.com/atlorium-api/cidr-subnet-calculator-api-client/actions/workflows/examples.yml/badge.svg)](https://github.com/atlorium-api/cidr-subnet-calculator-api-client/actions/workflows/examples.yml)
[![license](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![API](https://img.shields.io/badge/API-Swagger-brightgreen)](https://atlorium.com/cidrAPI)

Ready-to-run examples for the **CIDR calculator API** in six languages: **Python, TypeScript (Node.js), Go, Java, C#, PHP.**
A **subnet calculator** you can call from code: compute the **netmask**, **wildcard mask**, network and broadcast addresses, **split a network into subnets**, **check whether an IP falls inside a range**, and aggregate several networks into a supernet. IPv4 and IPv6.

Every example **runs out of the box — no signup, no key, no card.** A public demo key is baked in.

```bash
git clone https://github.com/atlorium-api/cidr-subnet-calculator-api-client
cd cidr-subnet-calculator-api-client/python && pip install -r requirements.txt && python main.py
```

> **On this service the demo key returns a real calculation, not a mock.** For Atlorium services that call external registries, the sandbox returns realistic but invented data. CIDR is different: it is computed **locally**, there is no upstream provider, and there is nothing to mock. The subnet arithmetic you see is genuine — check it against any other calculator. You can trust these examples as they are.

---

## What it is for

Network address planning, generating ACL and firewall rules, whitelist checks, laying out cloud VPCs and subnets, validating user input like `10.0.0.0/8`, IP-space inventory. Everything people normally do by hand on a random calculator website — as a single HTTP request from code.

The examples do not just print JSON — they **apply** it. Each ships a `planSubnets()` function that produces a real addressing plan: it splits the network into subnets of the requested mask, assigns the first ones to infrastructure roles (**prod / staging / dmz / mgmt**), then checks whether the office IP falls inside the management segment and returns a verdict — **ACCESS GRANTED / ACCESS DENIED**. That is the production use case: an ACL check straight from code, not by eyeballing a table.

## Quick start

Try the API without cloning anything:

```bash
curl -H "Authorization: Bearer ak_sandbox_demo_mockdata_v1" \
     "https://atlorium.com/api/Cidr/calculate?ip=192.168.1.0&mask=24"
```

| Language | Run | Requires |
|----------|-----|----------|
| [Python](python/) | `pip install -r requirements.txt && python main.py` | Python 3.10+ |
| [TypeScript / Node.js](node/) | `npm install && npm start` | Node.js 20+ |
| [Go](go/) | `go run .` | Go 1.22+ |
| [Java](java/) | `java Main.java` | JDK 11+ (no dependencies) |
| [C#](csharp/) | `dotnet run` | .NET 8+ |
| [PHP](php/) | `php main.php` | PHP 8.1+ |

Arguments: **network**, **new mask**, **IP to check**. Defaults are `10.0.0.0/16`, `20`, `10.0.48.7`.

```bash
python main.py 172.16.0.0/12 16 172.16.48.7
```

## Authentication

The key goes in the `Authorization` header:

```
Authorization: Bearer YOUR_KEY
```

| Key | Behaviour |
|-----|-----------|
| `ak_sandbox_demo_mockdata_v1` | **Demo key.** Public, shared by everyone. No account, no charge. On this service it returns a **real calculation** (see the note above). |
| Live key | The same calculation, on your own account: the limit is counted per key, not per shared public IP. Get one at [atlorium.com](https://atlorium.com) |

Switching to a live key requires **no code changes** — every example reads an environment variable:

```bash
export ATLORIUM_API_KEY="ak_your_live_key"
```

Sandbox responses carry the header `X-Atlorium-Sandbox: true`.

## Endpoints

Base URL: `https://atlorium.com`

> **There is no root `/api/cidr` route** — it returns `404`. Call the sub-routes. Path casing does not matter: `/api/Cidr/calculate` and `/api/cidr/calculate` behave the same.

| Method | Path | Purpose |
|--------|------|---------|
| `GET` | `/api/Cidr/calculate` | Every property of a block: network, broadcast, netmask, wildcard, usable range, host counts |
| `GET` | `/api/Cidr/subnets` | Split a network into subnets of a new mask |
| `GET` | `/api/Cidr/check` | Whether an IP falls inside a CIDR range |
| `POST` | `/api/Cidr/supernet` | Aggregate several networks/addresses into the smallest common supernet |

### `GET /api/Cidr/calculate`

| Parameter | In | Type | Description |
|-----------|----|------|-------------|
| `ip` | query | string | IPv4 or IPv6 address, e.g. `192.168.1.0` or `2001:db8::1` |
| `mask` | query | int | Prefix length: 0–32 for IPv4, 0–128 for IPv6 |

### `GET /api/Cidr/subnets`

| Parameter | In | Type | Description |
|-----------|----|------|-------------|
| `cidr` | query | string | Source network, e.g. `10.0.0.0/16` |
| `newMask` | query | int | New mask. Must be **longer** than the source mask |

The server returns **at most 128 subnets**; beyond that it sets `isTruncated: true`, while `totalSubnets` still reports the true count.

### `GET /api/Cidr/check`

| Parameter | In | Type | Description |
|-----------|----|------|-------------|
| `cidr` | query | string | The range, e.g. `10.0.0.0/8` |
| `ip` | query | string | The IP address to test |

### `POST /api/Cidr/supernet`

The body is a JSON object with a single `inputs` field — an array of strings (IPs and/or CIDRs). A bare top-level array is rejected with `400`.

```bash
curl -X POST -H "Authorization: Bearer ak_sandbox_demo_mockdata_v1" \
     -H "Content-Type: application/json" \
     -d '{"inputs":["10.0.0.0/24","10.0.1.0/24"]}' \
     "https://atlorium.com/api/Cidr/supernet"
```

The response (`SupernetResult`) carries `inputs` (the list exactly as you sent it), `parsedCount` (how many values were understood), `supernetCidr`, `networkAddress`, `broadcastAddress`, `totalHosts` (**string, U+00A0**), `warnings`, plus `success` / `error`. If `parsedCount` differs from the length of `inputs`, some values were not recognised — the reasons are listed in `warnings`.

## Response fields

> **The one thing that trips people up here.** The counters — `totalHosts`, `usableHosts`, `totalSubnets`, `hostCount` — arrive as **strings**, pre-formatted for humans, and the thousands separator is a **non-breaking space, U+00A0**: `"hostCount": "4 094"`. A naive `int.Parse` / `Integer.parseInt` throws, while JavaScript's `parseInt` **silently returns `4`** — and you quietly lose a thousand hosts. All six examples ship a `parseCount()` helper that scrubs the string first. The counters are strings by design, not by accident: for IPv6 they do not fit into any integer type (a `/0` holds 2¹²⁸ addresses). One more subtlety if you parse with regexes instead of a JSON parser: **on the wire that space travels as the escape sequence `\u00A0`**, not as a ready-made character — a real JSON parser expands it for you, a hand-rolled parser must do it itself (see `unescape()` in the [Java example](java/Main.java)).

### `CidrCalculationResult` — `/calculate`

| Field | Type | Meaning |
|-------|------|---------|
| `ipAddress` | string | The IP from the request |
| `mask` | int | Prefix length |
| `ipVersion` | int | `4` or `6` |
| `networkAddress` | string | Network address |
| `broadcastAddress` | string | Broadcast address |
| `netmask` | string | Subnet mask, e.g. `255.255.255.0` |
| `wildcardMask` | string | Wildcard (inverse) mask, e.g. `0.0.0.255` |
| `firstUsableIp` / `lastUsableIp` | string | First and last host-assignable address |
| `totalHosts` | **string** | Total addresses in the block. **Separator is U+00A0** |
| `usableHosts` | **string** | Usable addresses (network and broadcast excluded). **U+00A0** |
| `cidrNotation` | string | Normalised notation, e.g. `192.168.1.0/24` |
| `binaryRepresentation` | string | Address in binary |
| `hexRepresentation` | string | Address in hexadecimal |
| `binaryMask` | string | Mask in binary |
| `success` | bool | Whether the calculation succeeded |
| `error` | string \| null | Failure reason when `success = false` |

### `SubnetBreakdownResult` — `/subnets`

| Field | Type | Meaning |
|-------|------|---------|
| `originalCidr` | string | The source network |
| `newMask` | int | The mask it was split into |
| `totalSubnets` | **string** | How many subnets there are in total. **U+00A0** |
| `displayedCount` | int | How many actually came back in `subnets` (128 max) |
| `isTruncated` | bool | `true` when the list was cut short |
| `subnets` | array | Subnets: `index`, `networkAddress`, `broadcastAddress`, `firstUsableIp`, `lastUsableIp`, `hostCount` (**string, U+00A0**), `cidrNotation` |
| `success` / `error` | bool / string | Calculation status |

### `IpRangeCheckResult` — `/check`

| Field | Type | Meaning |
|-------|------|---------|
| `cidr` | string | The range from the request |
| `ipAddress` | string | The IP being tested |
| `isInRange` | bool | **The key field.** Whether the IP is inside the range |
| `details` | string | Human-readable explanation with the range bounds |
| `success` / `error` | bool / string | Calculation status |

## Error handling

| Code | Cause | What to do |
|------|-------|------------|
| `400` | Malformed IP, CIDR or mask | The new mask must be longer than the source; prefix 0–32 (IPv4) or 0–128 (IPv6) |
| `401` | Key missing, expired or invalid | Check the `Authorization` header |
| `402` | Insufficient credit balance | Top up at [atlorium.com](https://atlorium.com) |
| `404` | Route not found | `/api/cidr` **has no root route** — call `/calculate`, `/subnets`, `/check` or `/supernet` |
| `429` | Rate limit exceeded | Retry with backoff. **Do not blindly sleep for whatever `Retry-After` asks** — see below |
| `500` | Internal calculation error | Tell us: support@atlorium.com |
| `503` | Service temporarily unavailable | Retry later. **You are not charged for our failures** |

All six examples map these codes to human-readable causes — see the `AtloriumError` class.

On `429` specifically: once the **hourly** quota is gone, the server honestly asks you to wait tens of minutes. A client that sleeps for exactly that long hangs and burns your CI budget. So the examples enforce a **retry ceiling** (`MAX_RETRY_DELAY = 120` seconds): beyond it they stop waiting, report that the quota is exhausted, and exit.

## Pricing

**Pay-as-you-go, no subscription** — you pay per successful request. CIDR limits are generous: the service computes locally, with no expensive upstream provider behind it. Current prices: **[atlorium.com/pricing](https://atlorium.com/pricing)**

## FAQ

**Why not just use a subnet calculator website?** Because this one is callable from code. A one-off calculation is easier in a browser — but carving up 40 VPCs during provisioning, checking a whitelist in CI, or validating a `10.0.0.0/8` form field cannot be done by hand.

**Is IPv6 supported?** Yes, on every endpoint. IPv6 is precisely why host counts come back as strings: a `/0` holds 2¹²⁸ addresses, which fits in no integer type.

**Why didn't `/subnets` return all the subnets?** The server caps the list at 128 per response. The true count is always in `totalSubnets`, and the fact that it was cut is in `isTruncated`.

**Why is `usableHosts` two lower than `totalHosts`?** The network and broadcast addresses are subtracted — you cannot assign them to a host. A `/24` has 256 total and 254 usable.

**What is a wildcard mask for?** It is the inverse of the netmask (`0.0.0.255` instead of `255.255.255.0`). Cisco ACLs and some other gear expect masks in that form, so the service hands it to you ready-made.

**Does the demo key really return a real calculation?** Yes. Services with external providers return mocks in the sandbox, but CIDR is computed locally — there is nothing to substitute. This is the rare case where demo and production compute identically.

## Other Atlorium APIs

Networking rarely stops at subnets. The same account and key also give you:

- [DNS Lookup](https://github.com/atlorium-api/dns-lookup-api-client) — domain records, MX, SPF, DMARC
- [IP profile](https://github.com/atlorium-api/ip-geolocation-api-client) — geo, ASN, VPN/proxy/Tor detection
- [SSL certificate check](https://github.com/atlorium-api/ssl-certificate-check-api-client) — expiry, SAN, chain of trust
- [AML crypto screening](https://github.com/atlorium-api/aml-crypto-screening-api-client) — risk score, sanctions, PEP
- [Cron expression parser](https://github.com/atlorium-api/cron-expression-parser-api-client) — schedule validation and next run times with timezones
- [Card BIN lookup](https://github.com/atlorium-api/bin-lookup-api-client) — issuer, country and card type for checkout antifraud

Full catalogue: [atlorium.com](https://atlorium.com)

## Links

- **API reference (Swagger):** [atlorium.com/cidrAPI](https://atlorium.com/cidrAPI)
- **OpenAPI spec:** [cidr_en-US.json](https://atlorium.com/openapi/cidr_en-US.json)
- **Support:** support@atlorium.com

## License

[MIT](LICENSE)
