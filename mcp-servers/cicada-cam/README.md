# CICADA-CAM

MCP-сервер (FastMCP, `mcp<2`) для тестирования IP-камер: RTSP/ONVIF.
Легитимный пентест-инструментарий: bug bounty и лабораторные стенды.

## Инструменты

| Инструмент | Что делает | Бэкенд |
|---|---|---|
| `cam_vuln_scan(target, port=80)` | Скан камер на известные CVE/RCE/слабые креды. target: IP, CIDR или диапазон | Ingram (`tools/Ingram`) |
| `cam_rtsp_brute(target, ports="554,8554")` | Discovery + брутфорс RTSP-потоков (routes + креды) | Cameradar в docker |
| `onvif_enum(host, port=80, user="admin", password="")` | GetDeviceInformation, профили с RTSP URI, capabilities | onvif-zeep |
| `onvif_discover(subnet="")` | WS-Discovery multicast probe (239.255.255.250:3702/udp), возвращает XAddrs/scopes камер | свой UDP probe |
| `cam_snapshot(rtsp_url, out_path="/tmp/cam_snap.jpg")` | Один кадр из RTSP-потока | ffmpeg |
| `cam_default_creds(host, port=80)` | ~10 типовых пар (Hikvision admin/12345, Dahua admin/admin, Axis root/pass, ...) на HTTP basic/digest по характерным endpoint'ам | requests |

## Зависимости

- `venv/` — `mcp<2`, `onvif-zeep`, `requests` + зависимости Ingram (gevent, IPy, loguru, ndjson, pwntools, pycryptodome, pyOpenSSL, colorama)
- `ffmpeg` (системный, apt) — для `cam_snapshot`
- **docker** + образ `ullaakut/cameradar:latest` — для `cam_rtsp_brute`:
  `docker pull ullaakut/cameradar:latest`
- Ingram: `git clone --depth 1 https://github.com/jorhelp/Ingram tools/Ingram`
  (уже клонирован)

## Запуск / регистрация

Запуск вручную: `venv/bin/python cicada_cam_mcp.py` (stdio).

Зарегистрирован в `/root/.kimi-code/mcp.json` под именем `cicada-cam`.
Бэкап перед правкой: `/root/.kimi-code/mcp.json.bak-cicada-cam`.

## Замечания

- Ingram пишет результаты в `results.csv` во временной out-директории `/tmp/ingram_*/out/`;
  скан запускается с `-D` (без снапшотов) и `--no-resume`.
- Cameradar запускается с `--network host --ui plain`, таймаут 300с.
- `onvif_enum`: WSDL-файлы берутся из `venv/lib/python3.13/site-packages/wsdl` (поставляются с onvif-zeep).
- `onvif_discover` требует, чтобы хост видел multicast (в docker — только с `--network host`).
- Все subprocess-вызовы без `shell=True`, с таймаутами (20–300с) и усечением вывода до ~8 КБ.
