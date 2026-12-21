# eyesharvester-mcp

MCP-обёртка над [Exhunterx/eyesharvester](https://github.com/Exhunterx/eyesharvester) — поиск DVR/NVR/IP-камер.

## Инструменты

| tool | назначение |
|------|-----------|
| `eyesharvester_scan` | скан диапазона (CIDR / hyphen / single IP), все флаги CLI |
| `eyesharvester_single` | быстрый скан одного хоста |

## Параметры `eyesharvester_scan`

- `target` — `10.0.0.0/24` | `10.0.0.1-10.0.0.50` | `10.0.0.1-50` | `10.0.0.1`
- `timeout` (1.5), `workers` (200), `min_confidence` (possible/likely/confirmed)
- `check_creds` — тест дефолтных кредов (≤3/хост, риск лока!)
- `creds_file`, `max_cred_tries` (3), `cred_delay`, `no_vendor_first`
- `harden` — CVE/hardening отчёт, `verbose` — evidence
- `max_probes` (2M), `yes` — обойти лимит

`eyesharvester_single(host, timeout=2.0, check_creds, harden, verbose=True)` — точечная проверка.

## Установка

```bash
python3 -m venv venv && venv/bin/pip install "mcp==1.30.0"
# eyesharvester.py лежит рядом (без зависимостей, stdlib only)
```

## Регистрация в Kimi Code

`~/.kimi-code/mcp.json`:

```json
"eyesharvester-mcp": {
  "command": "<ИНСТАНС>/mcp-servers/eyesharvester-mcp/venv/bin/python",
  "args": ["<ИНСТАНС>/mcp-servers/eyesharvester-mcp/eyesharvester_mcp.py"]
}
```

Перезапусти Kimi Code — инструменты появятся в списке MCP.

## Примеры

```
eyesharvester_scan(target="192.168.1.0/24")
eyesharvester_scan(target="10.0.0.0/24", check_creds=true, harden=true, verbose=true)
eyesharvester_single(host="192.168.1.10", check_creds=true)
```

> Только для авторизованного теста. Скан чужих сетей без согласия — незаконно.
