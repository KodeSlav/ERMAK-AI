#!/usr/bin/env python3
"""CICADA-CAM — MCP-сервер для тестирования IP-камер (RTSP/ONVIF).

Инструменты:
  cam_vuln_scan      — Ingram: скан уязвимостей IP-камер по IP/CIDR
  cam_rtsp_brute     — Cameradar (docker): discovery + брут RTSP
  onvif_enum         — ONVIF: device info, профили, RTSP URI, capabilities
  onvif_discover     — WS-Discovery multicast probe (239.255.255.250:3702)
  cam_snapshot       — один кадр из RTSP-потока через ffmpeg
  cam_default_creds  — проверка типовых кредов на HTTP basic/digest

Только для авторизованного тестирования (bug bounty / лаборатория).
"""

import csv
import io
import os
import shutil
import socket
import subprocess
import tempfile
import uuid
from pathlib import Path

from mcp.server.fastmcp import FastMCP

BASE_DIR = Path(__file__).resolve().parent
VENV_PY = str(BASE_DIR / "venv" / "bin" / "python")
INGRAM = BASE_DIR / "tools" / "Ingram" / "run_ingram.py"
CAMERADAR_IMAGE = "ullaakut/cameradar:latest"

MAX_OUT = 8000

mcp = FastMCP("cicada-cam")


def _run(cmd: list, timeout: int) -> tuple[int, str]:
    """Запуск subprocess без shell, с таймаутом и усечением вывода."""
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        out = (p.stdout or "") + (("\n--- STDERR ---\n" + p.stderr) if p.stderr else "")
        if len(out) > MAX_OUT:
            out = out[:MAX_OUT] + f"\n... [усечено, всего {len(out)} символов]"
        return p.returncode, out
    except subprocess.TimeoutExpired:
        return -1, f"TIMEOUT: команда не завершилась за {timeout}с"
    except FileNotFoundError as e:
        return -2, f"Не найден исполняемый файл: {e}"


# ---------------------------------------------------------------- Ingram

@mcp.tool()
def cam_vuln_scan(target: str, port: int = 80) -> str:
    """Скан IP-камер на известные уязвимости через Ingram.

    target — IP, CIDR (192.168.1.0/24) или диапазон (192.168.1.1-192.168.1.50).
    Ищет CVE/RCE/слабые креды популярных вендоров (Hikvision, Dahua и др.).
    Требует tools/Ingram (git clone github.com/jorhelp/Ingram).
    """
    if not INGRAM.exists():
        return ("Ingram не установлен. Установи: cd "
                f"{BASE_DIR} && git clone --depth 1 https://github.com/jorhelp/Ingram tools/Ingram "
                f"&& venv/bin/pip install -r tools/Ingram/requirements.txt")
    work = Path(tempfile.mkdtemp(prefix=f"ingram_{uuid.uuid4().hex[:8]}_"))
    targets_file = work / "targets.txt"
    out_dir = work / "out"
    targets_file.write_text(target.strip() + "\n")
    rc, out = _run(
        [VENV_PY, str(INGRAM), "-i", str(targets_file), "-o", str(out_dir),
         "-p", str(port), "-t", "16", "-D", "--no-resume"],
        timeout=300,
    )
    results_csv = out_dir / "results.csv"
    rows = []
    if results_csv.exists():
        rows = list(csv.reader(io.StringIO(results_csv.read_text(errors="replace"))))
    head = f"[ingram] target={target} port={port} rc={rc}\n"
    if rows:
        body = "\n".join(" | ".join(r) for r in rows)
        return head + f"НАЙДЕНО УЯЗВИМЫХ: {len(rows)}\n{body}"
    return head + "Уязвимых целей не найдено.\nЛог (хвост):\n" + out[-3000:]


# ---------------------------------------------------------------- Cameradar

@mcp.tool()
def cam_rtsp_brute(target: str, ports: str = "554,8554") -> str:
    """Discovery и брутфорс RTSP-потоков через Cameradar (docker-образ ullaakut/cameradar).

    target — IP или CIDR. ports — через запятую (554,8554).
    Находит открытые RTSP и подбирает route/креды по встроенным словарям.
    """
    if not shutil.which("docker"):
        return ("docker недоступен. RTSP brute требует docker: "
                "systemctl start docker && docker pull ullaakut/cameradar:latest")
    check = subprocess.run(["docker", "image", "inspect", CAMERADAR_IMAGE],
                           capture_output=True)
    if check.returncode != 0:
        return f"Образ {CAMERADAR_IMAGE} не скачан. Выполни: docker pull {CAMERADAR_IMAGE}"
    rc, out = _run(
        ["docker", "run", "--rm", "--network", "host", CAMERADAR_IMAGE,
         "--ui", "plain", "-t", target, "-p", ports],
        timeout=300,
    )
    return f"[cameradar] target={target} ports={ports} rc={rc}\n{out}"


# ---------------------------------------------------------------- ONVIF

def _onvif_camera(host: str, port: int, user: str, password: str):
    from onvif import ONVIFCamera
    import onvif
    wsdl_dir = os.path.join(os.path.dirname(os.path.dirname(onvif.__file__)), "wsdl")
    return ONVIFCamera(host, port, user, password, wsdl_dir=wsdl_dir)


@mcp.tool()
def onvif_enum(host: str, port: int = 80, user: str = "admin", password: str = "") -> dict:
    """ONVIF-энумерация камеры: GetDeviceInformation (vendor/model/firmware),
    медиа-профили с RTSP URI стримов, capabilities.

    Нужны рабочие ONVIF-креды (часто совпадают с веб-кредами камеры).
    """
    result = {"host": host, "port": port, "ok": False}
    try:
        cam = _onvif_camera(host, port, user, password)
    except Exception as e:
        result["error"] = f"init: {e}"
        return result
    try:
        info = cam.devicemgmt.GetDeviceInformation()
        result["device"] = {
            "manufacturer": getattr(info, "Manufacturer", None),
            "model": getattr(info, "Model", None),
            "firmware": getattr(info, "FirmwareVersion", None),
            "serial": getattr(info, "SerialNumber", None),
            "hardware_id": getattr(info, "HardwareId", None),
        }
    except Exception as e:
        result["device_error"] = str(e)
    try:
        caps = cam.devicemgmt.GetCapabilities({"Category": "All"})
        result["capabilities"] = str(caps)[:3000]
    except Exception as e:
        result["capabilities_error"] = str(e)
    try:
        media = cam.create_media_service()
        profiles = media.GetProfiles()
        streams = []
        for p in profiles:
            uri = None
            try:
                su = media.GetStreamUri({
                    "StreamSetup": {"Stream": "RTP-Unicast",
                                    "Transport": {"Protocol": "RTSP"}},
                    "ProfileToken": p.token,
                })
                uri = getattr(su, "Uri", None)
            except Exception:
                pass
            streams.append({"name": getattr(p, "Name", None),
                            "token": getattr(p, "token", None),
                            "rtsp_uri": uri})
        result["profiles"] = streams
    except Exception as e:
        result["profiles_error"] = str(e)
    result["ok"] = "device" in result or "profiles" in result
    return result


# ------------------------------------------------- WS-Discovery (3702/udp)

_WSD_PROBE = """<?xml version="1.0" encoding="utf-8"?>
<e:Envelope xmlns:e="http://www.w3.org/2003/05/soap-envelope"
 xmlns:w="http://schemas.xmlsoap.org/ws/2004/08/addressing"
 xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery"
 xmlns:dn="http://www.onvif.org/ver10/network/wsdl">
 <e:Header>
  <w:MessageID>uuid:{mid}</w:MessageID>
  <w:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</w:To>
  <w:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</w:Action>
 </e:Header>
 <e:Body>
  <d:Probe><d:Types>dn:NetworkVideoTransmitter</d:Types></d:Probe>
 </e:Body>
</e:Envelope>"""


@mcp.tool()
def onvif_discover(subnet: str = "") -> dict:
    """Обнаружение ONVIF-камер через WS-Discovery: multicast Probe на
    239.255.255.250:3702/udp, сбор ProbeMatches (XAddrs, scopes).

    subnet — необязательная метка/подсказка (multicast не ограничен подсетью).
    Требует, чтобы интерфейс хоста видел multicast (не в docker без --network host).
    """
    found = []
    probe = _WSD_PROBE.format(mid=uuid.uuid4()).encode()
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 4)
        sock.settimeout(5)
        sock.sendto(probe, ("239.255.255.250", 3702))
        import re
        while True:
            try:
                data, addr = sock.recvfrom(65535)
            except socket.timeout:
                break
            text = data.decode("utf-8", errors="replace")
            xaddrs = re.findall(r"<[^>]*XAddrs>([^<]+)<", text)
            scopes = re.findall(r"<[^>]*Scopes>([^<]+)<", text)
            found.append({"from": addr[0],
                          "xaddrs": xaddrs[0].split() if xaddrs else [],
                          "scopes": (scopes[0].split()[:6] if scopes else [])})
    except Exception as e:
        return {"ok": False, "error": str(e), "devices": []}
    finally:
        try:
            sock.close()
        except Exception:
            pass
    return {"ok": True, "subnet_hint": subnet, "count": len(found), "devices": found}


# ---------------------------------------------------------------- ffmpeg

@mcp.tool()
def cam_snapshot(rtsp_url: str, out_path: str = "/tmp/cam_snap.jpg") -> dict:
    """Снять один кадр из RTSP-потока через ffmpeg (TCP transport, timeout 20с).

    rtsp_url — полный URL вида rtsp://user:pass@host:554/path.
    Возвращает путь и размер файла.
    """
    if not shutil.which("ffmpeg"):
        return {"ok": False, "error": "ffmpeg не установлен: apt install ffmpeg"}
    rc, out = _run(["ffmpeg", "-rtsp_transport", "tcp", "-i", rtsp_url,
                    "-frames:v", "1", "-y", out_path],
                   timeout=20)
    p = Path(out_path)
    if p.exists() and p.stat().st_size > 0:
        return {"ok": True, "path": str(p), "size_bytes": p.stat().st_size}
    return {"ok": False, "rc": rc, "error": out[-1500:]}


# ------------------------------------------------------- default creds

_DEFAULT_CREDS = [
    ("admin", "12345"),      # Hikvision legacy
    ("admin", "admin"),      # Dahua и многие OEM
    ("root", "pass"),        # Axis legacy
    ("admin", "123456"),
    ("admin", "password"),
    ("admin", ""),           # Dahua/Hikvision иногда без пароля
    ("root", "root"),
    ("root", "12345"),
    ("admin", "admin123"),
    ("root", "admin"),
]

_PROBE_PATHS = [
    "/ISAPI/System/deviceInfo",                    # Hikvision
    "/cgi-bin/magicBox.cgi?action=getSystemInfo",  # Dahua
    "/axis-cgi/basicdeviceinfo.cgi",               # Axis
    "/",                                           # общий
]


@mcp.tool()
def cam_default_creds(host: str, port: int = 80) -> dict:
    """Проверка типовых дефолтных кредов (~10 пар) на HTTP basic/digest
    по характерным endpoint'ам Hikvision/Dahua/Axis и корню веб-интерфейса.

    Возвращает список сработавших пар с endpoint'ом и статусом.
    """
    import requests
    from requests.auth import HTTPBasicAuth, HTTPDigestAuth
    try:
        with socket.create_connection((host, port), timeout=4):
            pass
    except OSError as e:
        return {"host": host, "port": port, "found": [],
                "note": f"порт недоступен: {e}"}
    # Baseline: путь считается защищённым только если без кредов отдаёт 401/403.
    # Иначе (напр. публичный лендинг "/" с 200 для всех) — ложное срабатывание.
    protected = {}
    for path in _PROBE_PATHS:
        url = f"http://{host}:{port}{path}"
        try:
            r = requests.get(url, timeout=4, allow_redirects=False)
        except requests.RequestException:
            continue
        protected[path] = r.status_code in (401, 403)

    hits = []
    for user, pwd in _DEFAULT_CREDS:
        if hits:
            break
        for path in _PROBE_PATHS:
            if not protected.get(path):
                continue
            url = f"http://{host}:{port}{path}"
            for auth in (HTTPDigestAuth(user, pwd), HTTPBasicAuth(user, pwd)):
                try:
                    r = requests.get(url, auth=auth, timeout=4, allow_redirects=False)
                except requests.RequestException:
                    break
                if r.status_code == 200 and len(r.content) > 0:
                    hits.append({"user": user, "password": pwd,
                                 "endpoint": path, "status": r.status_code})
                    break
            if hits:
                break
    return {"host": host, "port": port, "found": hits}


if __name__ == "__main__":
    mcp.run()
