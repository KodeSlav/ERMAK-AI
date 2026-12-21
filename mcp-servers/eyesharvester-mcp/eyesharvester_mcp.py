#!/usr/bin/env python3
"""eyesharvester-mcp — MCP-обёртка над EyeSharvester (Exhunterx/eyesharvester).

Инструмент для reconnaissance: находит DVR/NVR/IP-камеры в диапазоне,
фингерпринтит вендора, опционально проверяет дефолтные креды и CVE.

Только для авторизованного тестирования.

Инструменты:
  eyesharvester_scan  — полный скан диапазона (обёртка над CLI)
  eyesharvester_single — быстрый скан одного IP
"""

import json
import subprocess
import sys
import tempfile
from pathlib import Path

from mcp.server.fastmcp import FastMCP

BASE_DIR = Path(__file__).resolve().parent
SCRIPT = BASE_DIR / "eyesharvester.py"
VENV_PY = str(BASE_DIR / "venv" / "bin" / "python")
if not (BASE_DIR / "venv").exists():
    # fallback к системному python если venv ещё не создан
    VENV_PY = sys.executable

MAX_OUT = 12000

mcp = FastMCP("eyesharvester-mcp")


def _run_eyesharvester(args: list[str], timeout: int = 300) -> tuple[int, str, str]:
    """Запускает eyesharvester.py как subprocess, возвращает (rc, stdout, stderr)."""
    cmd = [VENV_PY, str(SCRIPT)] + args
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return p.returncode, p.stdout or "", p.stderr or ""
    except subprocess.TimeoutExpired:
        return -1, "", f"TIMEOUT: eyesharvester не завершился за {timeout}с"
    except FileNotFoundError as e:
        return -2, "", f"Не найден: {e}"


def _format_result(rc: int, stdout: str, stderr: str, json_path: str | None = None) -> str:
    parts = []
    if stderr:
        # stderr содержит прогресс/фазы — полезно
        tail = stderr[-4000:] if len(stderr) > 4000 else stderr
        parts.append(tail.strip())
    if stdout:
        if len(stdout) > MAX_OUT:
            parts.append(stdout[:MAX_OUT] + f"\n... [усечено, всего {len(stdout)} символов]")
        else:
            parts.append(stdout)
    # если есть JSON — краткая сводка по нему
    if json_path and Path(json_path).exists():
        try:
            data = json.loads(Path(json_path).read_text())
            detected = data.get("detected", [])
            parts.append(f"\n[json] {json_path}: {len(detected)} устройств")
            for d in detected[:20]:
                parts.append(f"  {d.get('ip')} {d.get('device_type')} [{d.get('confidence')}] vendor={d.get('vendor') or '?'} ports={d.get('open_ports')} creds={d.get('default_credentials') or '-'} version={d.get('version') or '-'}")
        except Exception as e:
            parts.append(f"[json parse error: {e}]")
    if rc != 0 and rc != -1:
        parts.append(f"[exit code: {rc}]")
    out = "\n".join(p for p in parts if p)
    return out[:MAX_OUT + 4000] if len(out) > MAX_OUT + 4000 else out


@mcp.tool()
def eyesharvester_scan(
    target: str,
    timeout: float = 1.5,
    workers: int = 200,
    min_confidence: str = "possible",
    check_creds: bool = False,
    creds_file: str = "",
    max_cred_tries: int = 3,
    cred_delay: float = 0.0,
    no_vendor_first: bool = False,
    harden: bool = False,
    verbose: bool = False,
    max_probes: int = 2000000,
    yes: bool = False,
) -> str:
    """Скан диапазона на DVR/NVR/IP-камеры (EyeSharvester).

    target — CIDR (10.0.0.0/24), hyphen range (10.0.0.1-10.0.0.50),
             last-octet shorthand (10.0.0.1-50) или одиночный IP.
    timeout — таймаут на коннект (сек, default 1.5).
    workers — параллелизм (default 200).
    min_confidence — possible|likely|confirmed (default possible).
    check_creds — проверить дефолтные креды (до 3 попыток/хост, риск локов!).
    creds_file — путь к wordlist user:pass (пусто = встроенный).
    max_cred_tries — лимит попыток на хост (default 3, лок-сейф).
    cred_delay — пауза между попытками кредов (сек).
    no_vendor_first — не приоритизировать бренд-дефолт.
    harden — приложить CVE/hardening отчёт по вендору.
    verbose — показать evidence (сигнатуры/заголовки).
    max_probes — гардрель на размер скана (default 2M).
    yes — обойти --max-probes ( -y ).

    Только для авторизованного тестирования.
    """
    if min_confidence not in ("possible", "likely", "confirmed"):
        return "ERR: min_confidence должен быть possible|likely|confirmed"

    # JSON во временный файл — чтобы вернуть структурированные данные
    tmp_json = None
    tmp_path = None
    try:
        tf = tempfile.NamedTemporaryFile(suffix=".json", delete=False, prefix="eyesh_")
        tmp_path = tf.name
        tf.close()
        tmp_json = tmp_path

        args = [target, "-t", str(timeout), "-w", str(workers),
                "-c", min_confidence, "--max-probes", str(max_probes),
                "-oJ", tmp_json, "--no-progress"]
        if verbose:
            args.append("-v")
        if check_creds:
            args.append("--check-creds")
        if creds_file:
            args += ["--creds-file", creds_file]
        if max_cred_tries != 3:
            args += ["--max-cred-tries", str(max_cred_tries)]
        if cred_delay:
            args += ["--cred-delay", str(cred_delay)]
        if no_vendor_first:
            args.append("--no-vendor-first")
        if harden:
            args.append("--harden")
        if yes:
            args.append("-y")

        rc, stdout, stderr = _run_eyesharvester(args, timeout=600)
        return _format_result(rc, stdout, stderr, tmp_json)
    finally:
        if tmp_path:
            try:
                Path(tmp_path).unlink(missing_ok=True)
            except Exception:
                pass


@mcp.tool()
def eyesharvester_single(
    host: str,
    timeout: float = 2.0,
    check_creds: bool = False,
    harden: bool = False,
    verbose: bool = True,
) -> str:
    """Быстрый скан одного хоста (удобный алиас для точечной проверки).

    host — одиночный IP (например 192.168.1.10).
    Остальные флаги как у eyesharvester_scan, но с дефолтами для одного хоста.
    """
    return eyesharvester_scan(
        target=host,
        timeout=timeout,
        workers=10,
        min_confidence="possible",
        check_creds=check_creds,
        harden=harden,
        verbose=verbose,
        max_probes=2000000,
        yes=False,
    )


if __name__ == "__main__":
    if not SCRIPT.exists():
        print(f"ERR: {SCRIPT} не найден", file=sys.stderr)
        sys.exit(1)
    mcp.run()
