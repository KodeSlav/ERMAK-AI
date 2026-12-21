#!/usr/bin/env python3
"""🪓 ws-rpc.py — JSON-RPC клиент к app-server MiniMax Code (WebSocket поверх unix-сокета).
Используется будильником ТГ-группы для доставки пробуждения в ЖИВУЮ сессию.

Usage: ws-rpc.py <method> <json-params> [sessionId]
"""
import socket, base64, os, sys, json, struct, time

SOCK = os.environ.get('MCP_APP_SOCK', os.path.expanduser('~/.minimax/app-server-control/app-server.sock'))

def ws_connect(path=SOCK, timeout=20):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(timeout)
    s.connect(path)
    key = base64.b64encode(os.urandom(16)).decode()
    s.sendall((f'GET / HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\n'
               f'Connection: Upgrade\r\nSec-WebSocket-Key: {key}\r\n'
               f'Sec-WebSocket-Version: 13\r\n\r\n').encode())
    buf = b''
    while b'\r\n\r\n' not in buf:
        d = s.recv(4096)
        if not d:
            raise RuntimeError('handshake closed')
        buf += d
    if b'101' not in buf.split(b'\r\n')[0]:
        raise RuntimeError('handshake failed: ' + buf[:120].decode(errors='replace'))
    return s, buf.split(b'\r\n\r\n', 1)[1]

def ws_send(s, payload: bytes):
    mask = os.urandom(4)
    n = len(payload)
    hdr = b'\x81'
    if n < 126:
        hdr += bytes([0x80 | n])
    elif n < 65536:
        hdr += bytes([0x80 | 126]) + struct.pack('>H', n)
    else:
        hdr += bytes([0x80 | 127]) + struct.pack('>Q', n)
    s.sendall(hdr + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(payload)))

def ws_recv(s, timeout=20):
    s.settimeout(timeout)
    def read(n):
        out = b''
        while len(out) < n:
            d = s.recv(n - len(out))
            if not d:
                raise RuntimeError('closed')
            out += d
        return out
    b1, b2 = read(2)
    op = b1 & 0x0f
    ln = b2 & 0x7f
    if ln == 126:
        ln = struct.unpack('>H', read(2))[0]
    elif ln == 127:
        ln = struct.unpack('>Q', read(8))[0]
    data = read(ln) if ln else b''
    if op == 0x8:
        raise RuntimeError('closed by peer')
    return data

def notify(s, method, params=None):
    req = {'jsonrpc': '2.0', 'method': method}
    if params is not None:
        req['params'] = params
    ws_send(s, (json.dumps(req) + '\n').encode())


def rpc(s, method, params=None, _id=[0]):
    _id[0] += 1
    req = {'jsonrpc': '2.0', 'id': _id[0], 'method': method}
    if params is not None:
        req['params'] = params
    ws_send(s, (json.dumps(req) + '\n').encode())
    deadline = time.time() + 25
    while time.time() < deadline:
        raw = ws_recv(s, max(3, int(deadline - time.time())))
        for line in raw.split(b'\n'):
            line = line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except Exception:
                continue
            if msg.get('id') == _id[0]:
                return msg
    return {'error': 'timeout waiting for response'}

if __name__ == '__main__':
    method = sys.argv[1]
    params = json.loads(sys.argv[2]) if len(sys.argv) > 2 else None
    s, rest = ws_connect()
    init = rpc(s, 'initialize', {'protocolVersion': 1,
                                 'clientInfo': {'name': 'ermak-alarm', 'version': '1'},
                                 'capabilities': {'desktopService': {'transportProtocolVersion': 2}}})
    if 'error' in init:
        print('INIT ERROR:', json.dumps(init, ensure_ascii=False)[:400])
    else:
        notify(s, 'initialized')
    res = rpc(s, method, params)
    print(json.dumps(res, ensure_ascii=False, indent=2)[:3000])
