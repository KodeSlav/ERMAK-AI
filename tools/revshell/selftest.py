#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""selftest.py - проверка живой связи revshell <-> handler по TCP 127.0.0.1."""
import os, socket, subprocess, sys, time, threading

DIR = os.path.dirname(os.path.abspath(__file__))
PY = sys.executable
PORT = 45231
HOST = "127.0.0.1"

def wait_port(port, timeout=8.0):
    end = time.time() + timeout
    while time.time() < end:
        s = socket.socket()
        s.settimeout(0.4)
        try:
            s.connect((HOST, port))
            s.close()
            return True
        except OSError:
            time.sleep(0.15)
        finally:
            try: s.close()
            except Exception: pass
    return False

def test_one_shot():
    """Режим --exec: команда выполняется, вывод прилетает оператору."""
    handler = subprocess.Popen([PY, os.path.join(DIR, "handler.py"), "-l", HOST, "-p", str(PORT),
                                "--log", "/tmp/rs_exec.log", "-c", "id; whoami; hostname"],
                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    try:
        if not wait_port(PORT):
            return False, "handler не поднялся"
        client = subprocess.run([PY, os.path.join(DIR, "revshell.py"), "-H", HOST, "-P", str(PORT),
                                 "--exec", "id; whoami; hostname; echo ERMAK-EXEC-OK"],
                                capture_output=True, timeout=30, text=True)
        time.sleep(0.8)
        handler.terminate()
        try: out = handler.communicate(timeout=5)[0]
        except Exception: out = ""
        try:
            with open("/tmp/rs_exec.log", "rb") as fh:
                data = fh.read().decode("utf-8", "replace")
        except OSError:
            data = ""
        blob = out + data
        ok = ("ERMAK-EXEC-OK" in blob) and ("uid=" in blob)
        return ok, blob[-1200:]
    finally:
        try: handler.kill()
        except Exception: pass

def test_interactive():
    """Интерактив: handler шлет команду в PTY-шелл, получаем живой вывод."""
    hport = PORT + 1
    handler = subprocess.Popen([PY, os.path.join(DIR, "handler.py"), "-l", HOST, "-p", str(hport),
                                "--log", "/tmp/rs_int.log", "-c",
                                "echo ERMAK-PTY-OK; id -un; uname -s"],
                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    try:
        if not wait_port(hport):
            return False, "handler не поднялся"
        client = subprocess.Popen([PY, os.path.join(DIR, "revshell.py"), "-H", HOST, "-p" if False else "-P", str(hport)],
                                  stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        time.sleep(2.5)
        client.terminate()
        try: out = client.communicate(timeout=5)[0]
        except Exception: out = ""
        handler.terminate()
        try: hout = handler.communicate(timeout=5)[0]
        except Exception: hout = ""
        try:
            with open("/tmp/rs_int.log", "rb") as fh:
                data = fh.read().decode("utf-8", "replace")
        except OSError:
            data = ""
        blob = hout + data
        ok = ("ERMAK-PTY-OK" in blob) and ("Linux" in blob)
        return ok, blob[-1500:]
    finally:
        try: handler.kill()
        except Exception: pass

def test_bad_host():
    """Обработка ошибок: недоступный порт -> читаемая ошибка, ненулевой код возврата."""
    r = subprocess.run([PY, os.path.join(DIR, "revshell.py"), "-H", HOST, "-P", "1",
                        "--timeout", "2", "--retries", "2", "--retry-delay", "0.3"],
                       capture_output=True, timeout=40, text=True)
    ok = (r.returncode != 0) and ("отклонено" in r.stderr or "не удалось подключиться" in r.stderr)
    return ok, ("rc=" + str(r.returncode) + " | " + r.stderr.strip()[-400:])

if __name__ == "__main__":
    results = []
    for name, fn in (("one-shot exec", test_one_shot), ("interactive PTY", test_interactive), ("error handling", test_bad_host)):
        try:
            ok, blob = fn()
        except Exception as e:
            ok, blob = False, "EXC: " + repr(e)
        results.append((name, ok, blob))
        print("=" * 60)
        print(("PASS" if ok else "FAIL"), "-", name)
        print(blob)
    print("=" * 60)
    print("ИТОГ:", "ВСЕ ТЕСТЫ ПРОЙДЕНЫ" if all(r[1] for r in results) else "ЕСТЬ ПРОВАЛЫ")
    sys.exit(0 if all(r[1] for r in results) else 1)
