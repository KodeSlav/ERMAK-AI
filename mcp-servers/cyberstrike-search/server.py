#!/usr/bin/env python3
"""Search-API MCP: сетевой развед по Shodan, FOFA, Quake, ZoomEye, VirusTotal и dnslog.

Реализация по рецептам проекта CyberStrikeAI (Apache-2.0, Sycun/CyberStrikeAI): те же API,
те же параметры, но код и описания на русском, ключи — из data/secrets (600), а не из тела файла.
Инструменты: shodan_search, fofa_search, quake_search, zoomeye_search,
virustotal_search, dnslog_search.
"""

from __future__ import annotations

import base64
import json
import os
import sys
import time
from pathlib import Path
from typing import Any

import requests
from mcp.server.fastmcp import FastMCP

SECRETS = Path(__file__).resolve().parent / "data" / "secrets"
TIMEOUT = 60


def key_of(name: str) -> str:
    """Ключ из data/secrets/<name>.key; пусто — сервис без ключа работать не сможет."""
    f = SECRETS / f"{name}.key"
    try:
        return f.read_text(encoding="utf-8").strip()
    except OSError:
        return ""


def need_key(name: str, service: str, where: str) -> str:
    k = key_of(name)
    if k:
        return k
    raise ValueError(
        f"нет ключа {service}: положи его в {SECRETS / (name + '.key')} (права 600) "
        f"или задай переменную окружения. Ключ берётся в личном кабинете сервиса ({where})."
    )


def out(ok: bool, **kw: Any) -> str:
    d = {"success": ok}
    d.update(kw)
    return json.dumps(d, ensure_ascii=False, indent=2)


app = FastMCP(
    "CyberStrike Search API",
    instructions=(
        "Search-API MCP: сетевой развед по картам интернета. Shodan, FOFA, Quake (360), "
        "ZoomEye — поиск хостов, портов, сервисов и уязвимостей по индексам; "
        "VirusTotal — пассивный сбор поддоменов и IP; dnslog — проверка неотражаемых уязвимостей "
        "(слепой SQLi, SSRF, XXE, инъекция команд) через временный DNS-домен."
    ),
)


@app.tool()
def shodan_search(
    query: str,
    page: int = 1,
    facets: str = "",
    minify: bool = True,
    fields: str = "",
    count_only: bool = False,
    size: int = 0,
) -> str:
    """Поиск активов в индексе Shodan.

    query — поисковый запрос Shodan (обязателен). Поддерживается синтаксис фильтров:
    product:nginx, country:DE, port:22, org:"Amazon" port:443.
    page — номер страницы (по умолчанию 1).
    facets — поля для статистики: org,os или country:20,org:10.
    minify — сокращённый ответ (по умолчанию True).
    fields — запрошенные поля: ip_str,port,org,hostnames,http.title.
    count_only — только счётчик и статистика, без списка хостов.
    size — сколько результатов (до 1000, при size>100 страницы перебираются сами).
    """
    try:
        key = need_key("shodan", "Shodan", "https://account.shodan.io/")
    except ValueError as e:
        return out(False, error=str(e))
    base = "https://api.shodan.io"
    try:
        if count_only:
            params: dict[str, Any] = {"key": key, "query": query}
            if facets:
                params["facets"] = facets
            r = requests.get(f"{base}/shodan/host/count", params=params, timeout=TIMEOUT)
        else:
            params = {"key": key, "query": query, "page": page}
            if not minify:
                params["minify"] = "false"
            if fields:
                params["fields"] = fields
                params.pop("minify", None)          # Shodan: fields и minify=true взаимоисключающи
            r = requests.get(f"{base}/shodan/host/search", params=params, timeout=TIMEOUT)
        if r.status_code != 200:
            try:
                err = r.json().get("error", r.text[:200])
            except ValueError:
                err = r.text[:200]
            return out(False, error=f"Shodan API: {err}",
                        hint="проверь ключ, синтаксис запроса и остаток квоты")
        data = r.json()
        if count_only:
            return out(True, mode="count", total=data.get("total"),
                       facets=data.get("facets"), note="режим счётчика — детали не возвращаются")
        matches = data.get("matches") or []
        if size and size > 100:
            # Shodan отдаёт максимум 100 на страницу — догоняем остаток
            page_no = 2
            while len(matches) < size and page_no < 11:
                rr = requests.get(f"{base}/shodan/host/search",
                                  params={**params, "page": page_no}, timeout=TIMEOUT)
                if rr.status_code != 200:
                    break
                more = rr.json().get("matches") or []
                if not more:
                    break
                matches.extend(more)
                page_no += 1
                time.sleep(0.5)
        if size:
            matches = matches[:size]
        slim = [{"ip": m.get("ip_str"), "port": m.get("port"), "org": m.get("org"),
                 "hostnames": m.get("hostnames"), "country": (m.get("location") or {}).get("country_name"),
                 "title": (m.get("http") or {}).get("title"), "vulns": m.get("vulns"),
                 "product": m.get("product"), "tags": m.get("tags")}
                for m in matches]
        return out(True, mode="search", total=len(slim), matches=slim, total_available=data.get("total"))
    except requests.RequestException as e:
        return out(False, error=f"сеть: {e}", hint="проверь связь или состояние Shodan API")
    except Exception as e:  # noqa: BLE001
        return out(False, error=f"сбой: {e}")


@app.tool()
def fofa_search(query: str, size: int = 20, page: int = 1, fields: str = "", full: bool = False) -> str:
    """Поиск активов в индексе FOFA.

    query — поисковый запрос FOFA (обязателен), напр. title=\"login\" или host=\"example.com\".
    size — сколько результатов на страницу (по умолчанию 20).
    page — номер страницы.
    fields — запрошенные поля через запятую: host,ip,port,title,protocol.
    full — вернуть сырой ответ целиком вместо сокращённого.
    """
    try:
        key = need_key("fofa", "FOFA", "https://fofa.info/userInfo")
    except ValueError as e:
        return out(False, error=str(e))
    try:
        body = {"key": key, "qbase64": base64.b64encode(query.encode()).decode(),
                "size": size, "page": page}
        if fields:
            body["fields"] = fields
        r = requests.post("https://fofa.info/api/v1/search/all", data=body, timeout=TIMEOUT)
        if r.status_code != 200:
            return out(False, error=f"FOFA API: HTTP {r.status_code} {r.text[:200]}")
        data = r.json()
        if data.get("error"):
            return out(False, error=f"FOFA API: {data.get('errmsg', 'ошибка')}",
                        hint="проверь ключ и синтаксис запроса")
        res = data.get("results") or []
        if full:
            return out(True, total=len(res), results=res)
        return out(True, total=len(res), results=res, size=size, page=page)
    except requests.RequestException as e:
        return out(False, error=f"сеть: {e}")
    except Exception as e:  # noqa: BLE001
        return out(False, error=f"сбой: {e}")


@app.tool()
def quake_search(query: str, size: int = 20, start: int = 0, fields: str = "", latest: bool = True) -> str:
    """Поиск активов в индексе Quake (360). Требует токен.

    query — поисковый запрос (обязателен), напр. port:22 AND country_cn:\"Китай\".
    size — размер выборки (обычно до 100).
    start — смещение для постраничного обхода.
    fields — поля через запятую, напр. ip,port,domain,service.name.
    latest — брать свежий индекс (по умолчанию True).
    """
    try:
        key = need_key("quake", "Quake", "https://quake.360.cn/user")
    except ValueError as e:
        return out(False, error=str(e))
    try:
        payload: dict[str, Any] = {"query": query, "size": size, "start": start, "latest": latest}
        if fields:
            payload["include"] = fields
        r = requests.post("https://quake.360.cn/api/v3/search/quake_service",
                          headers={"X-QuakeToken": key, "Content-Type": "application/json"},
                          json=payload, timeout=TIMEOUT)
        if r.status_code != 200:
            return out(False, error=f"Quake API: HTTP {r.status_code} {r.text[:200]}")
        data = r.json()
        if data.get("code") != 0:
            return out(False, error=f"Quake API: {data.get('message', 'ошибка')}",
                        hint="проверь токен, синтаксис и баланс")
        results = ((data.get("data") or {}).get("service")) or []
        return out(True, total=len(results), results=results)
    except requests.RequestException as e:
        return out(False, error=f"сеть: {e}")
    except Exception as e:  # noqa: BLE001
        return out(False, error=f"сбой: {e}")


@app.tool()
def zoomeye_search(query: str, page: int = 1, pagesize: int = 20, fields: str = "",
                     sub_type: str = "", facets: str = "", ignore_cache: bool = False) -> str:
    """Поиск активов в индексе ZoomEye. Требует ключ.

    query — поисковый запрос (обязателен), напр. title:\"login\".
    page — номер страницы.
    pagesize — размер выборки.
    fields — поля через запятую: ip,port,domain,title.
    sub_type — тип индекса (напр. web, host).
    facets — поля статистики.
    ignore_cache — обойти кэш индекса (по умолчанию False).
    """
    try:
        key = need_key("zoomeye", "ZoomEye", "https://www.zoomeye.ai/user")
    except ValueError as e:
        return out(False, error=str(e))
    try:
        payload: dict[str, Any] = {
            "qbase64": base64.b64encode(query.encode()).decode(),
            "page": page, "pagesize": pagesize, "ignore_cache": ignore_cache}
        if fields:
            payload["fields"] = fields
        if sub_type:
            payload["sub_type"] = sub_type
        if facets:
            payload["facets"] = facets
        r = requests.post("https://api.zoomeye.ai/domain/search",
                          headers={"API-KEY": key, "Content-Type": "application/json"},
                          json=payload, timeout=TIMEOUT)
        if r.status_code != 200:
            return out(False, error=f"ZoomEye API: HTTP {r.status_code} {r.text[:200]}")
        data = r.json()
        if data.get("code") != 60000:
            return out(False, error=f"ZoomEye API: {data.get('message', 'ошибка')}",
                        hint="проверь ключ и синтаксис запроса")
        body = data.get("data") or {}
        results = body.get("list") or []
        return out(True, total=len(results), results=results,
                   available=body.get("available"), facets=body.get("facets"))
    except requests.RequestException as e:
        return out(False, error=f"сеть: {e}")
    except Exception as e:  # noqa: BLE001
        return out(False, error=f"сбой: {e}")


@app.tool()
def virustotal_search(domain: str, limit: int = 40, include_ips: bool = True) -> str:
    """Пассивный сбор поддоменов домена через VirusTotal (DNS-история). Ключ обязателен.

    domain — домен для разведки (обязателен).
    limit — сколько поддоменов вернуть (максимум 40 за страницу, всего до 1000).
    include_ips — добавить IP, на которые эти поддомены резолвятся.
    """
    try:
        key = need_key("virustotal", "VirusTotal", "https://www.virustotal.com/")
    except ValueError as e:
        return out(False, error=str(e))
    try:
        headers = {"x-apikey": key}
        r = requests.get(f"https://www.virustotal.com/api/v3/domains/{domain}/subdomains",
                         headers=headers, params={"limit": min(limit, 40)}, timeout=TIMEOUT)
        if r.status_code == 401:
            return out(False, error="ключ VirusTotal недействителен",
                        hint="проверь ключ на virustotal.com")
        if r.status_code == 429:
            return out(False, error="превышен лимит запросов VirusTotal (4 в минуту на бесплатном тарифе)",
                        hint="подожди и повтори")
        if r.status_code == 404:
            return out(False, error=f"домен {domain} не найден")
        if r.status_code != 200:
            return out(False, error=f"VirusTotal API: HTTP {r.status_code} {r.text[:200]}")
        data = r.json().get("data") or []
        subs = [d.get("id") for d in data if d.get("id")]
        ips: list[str] = []
        if include_ips and subs:
            for sub in subs[:10]:
                try:
                    rr = requests.get(f"https://www.virustotal.com/api/v3/domains/{sub}/resolutions",
                                      headers=headers, params={"limit": 5}, timeout=TIMEOUT)
                    for res in ((rr.json().get("data") or {}).get("data") or []):
                        ip = res.get("ip_address")
                        if ip and ip not in ips:
                            ips.append(ip)
                except requests.RequestException:
                    pass
        return out(True, domain=domain, total=len(subs), subdomains=subs[:limit], ips=ips)
    except requests.RequestException as e:
        return out(False, error=f"сеть: {e}")
    except Exception as e:  # noqa: BLE001
        return out(False, error=f"сбой: {e}")


@app.tool()
def dnslog_search(operation: str, domain: str = "", wait_time: int = 0) -> str:
    """Проверка неотражаемых уязвимостей через DNSlog (слепой SQLi, SSRF, XXE, инъекция команд).

    operation — что делать: get_domain (взять временный домен) или get_records (проверить записи).
    domain — домен из get_domain (нужен для get_records).
    wait_time — сколько секунд подождать перед проверкой записей (для асинхронных срабатываний).
    """
    cookie_file = Path(os.environ.get("DNSLOG_COOKIE", str(SECRETS / "dnslog.cookie")))
    try:
        s = requests.Session()
        if cookie_file.exists():
            try:
                import http.cookiejar
                jar = http.cookiejar.MozillaCookieJar(str(cookie_file))
                jar.load(ignore_discard=True, ignore_expires=True)
                s.cookies = jar
            except Exception:  # noqa: BLE001
                pass
        if operation == "get_domain":
            r = s.get("https://dnslog.cn/newreg", timeout=TIMEOUT)
            dom = None
            for chunk in r.text.split("'"):
                if ".dnslog.cn" in chunk:
                    dom = chunk.strip()
                    break
            if not dom:
                return out(False, error="не удалось получить временный домен",
                            hint="сервис dnslog.cn может быть недоступен")
            try:
                cookie_file.parent.mkdir(parents=True, exist_ok=True)
                s.cookies.save(ignore_discard=True, ignore_expires=True)
                os.chmod(cookie_file, 0o600)
            except Exception:  # noqa: BLE001
                pass
            return out(True, message=f"временный домен: {dom}", domain=dom,
                       usage=f"подставь домен в payload: nslookup {dom} или ping {dom}",
                       note="домен живёт 24 часа")
        if operation == "get_records":
            if not domain:
                return out(False, error="для get_records нужен домен из get_domain")
            if wait_time:
                time.sleep(min(wait_time, 60))
            r = s.get(f"https://dnslog.cn/getdata/{domain}", timeout=TIMEOUT)
            records = []
            try:
                payload = r.json()
                for row in payload if isinstance(payload, list) else []:
                    if isinstance(row, list) and len(row) > 1:
                        records.append(str(row[1]))
            except ValueError:
                records = [x for x in r.text.splitlines() if x.strip()]
            if not records:
                return out(True, message=f"записей DNS для {domain} нет — цель, похоже, не сработала",
                           domain=domain, records=[])
            return out(True, message=f"найдено записей DNS: {len(records)}", domain=domain, records=records)
        return out(False, error=f"неизвестная операция {operation!r}: жду get_domain или get_records")
    except requests.RequestException as e:
        return out(False, error=f"сеть: {e}")
    except Exception as e:  # noqa: BLE001
        return out(False, error=f"сбой: {e}")


if __name__ == "__main__":
    app.run()
