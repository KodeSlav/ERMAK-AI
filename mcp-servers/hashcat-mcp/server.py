#!/usr/bin/env python3
"""hashcat MCP — wrapper around /usr/bin/hashcat 7.1.2
Tools: hashcat_version, hashcat_modes, hashcat_benchmark, hashcat_crack, hashcat_example, hashcat_status, hashcat_wordlists
"""
import json, subprocess, shlex, pathlib, sys, os

TOOLS = [
    {
        "name": "hashcat_version",
        "description": "Show hashcat version and device info (hashcat --version + -I).",
        "inputSchema": {"type":"object","properties":{},"required":[]}
    },
    {
        "name": "hashcat_modes",
        "description": "List supported hash-modes (hashcat --help | -hh filtered). Optional filter substring.",
        "inputSchema": {"type":"object","properties":{"filter":{"type":"string","description":"substring to filter modes, e.g. 'NTLM' or 'bcrypt'"}},"required":[]}
    },
    {
        "name": "hashcat_benchmark",
        "description": "Run hashcat benchmark for a hash-type (-m). Warning: heavy. Provide hash_type number.",
        "inputSchema": {"type":"object","properties":{"hash_type":{"type":"string","description":"hash-type number, e.g. '0' for MD5, '1000' for NTLM"}},"required":["hash_type"]}
    },
    {
        "name": "hashcat_crack",
        "description": "Crack hashes via hashcat. Provide hashes inline (hash_data) or potfile path is auto-reused. Attack modes: 0 dict, 3 mask, 1 combo etc. IMPORTANT: use only on hashes you own/have auth to test. Runs with --force if needed, --session, --outfile. Returns tail log.",
        "inputSchema": {
            "type":"object",
            "properties":{
                "hash_data":{"type":"string","description":"hashes, one per line (creates temp file)"},
                "hash_type":{"type":"string","description":"hash-type number, e.g. '0', '1000', '1400'"},
                "attack_mode":{"type":"string","description":"0 dict, 1 combo, 3 mask, 6/7 hybrid","default":"0"},
                "wordlist":{"type":"string","description":"path to wordlist, default rockyou if exists"},
                "mask":{"type":"string","description":"mask for -a 3, e.g. '?1?1?1?1?1?1?1?1'"},
                "rules":{"type":"string","description":"path to rules file"},
                "force":{"type":"boolean","default":False},
            },
            "required":["hash_data"]
        }
    },
    {
        "name": "hashcat_wordlists",
        "description": "List available wordlists on Kali (rockyou, seclists etc).",
        "inputSchema": {"type":"object","properties":{},"required":[]}
    },
]

def run(cmd, timeout=120):
    try:
        r = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)
        return r.stdout + r.stderr, r.returncode
    except subprocess.TimeoutExpired as e:
        return (e.stdout or "") + (e.stderr or "") + f"\n[TIMEOUT {timeout}s]", 124
    except Exception as e:
        return str(e), 1

def handle(name, args):
    if name == "hashcat_version":
        out1,c1 = run("hashcat --version 2>&1", 10)
        out2,c2 = run("hashcat -I 2>&1 | head -n 80", 15)
        return {"content":[{"type":"text","text": out1.strip()+"\n---\n"+out2[:6000]}], "isError": False}
    elif name == "hashcat_modes":
        f = args.get("filter","")
        # -hh is huge, grep filter if provided
        if f:
            out,_ = run(f"hashcat --help 2>&1 | grep -i {shlex.quote(f)} | head -n 100", 10)
        else:
            out,_ = run("hashcat --help 2>&1 | head -n 200", 10)
            out += "\n# tip: use filter e.g. 'NTLM' to grep modes. Full list: hashcat -hh (truncated)\n"
            # also show hashcat -hh truncated
            out2,_ = run("hashcat -hh 2>&1 | head -n 120", 10)
            out += out2[:4000]
        return {"content":[{"type":"text","text": out[:8000]}]}
    elif name == "hashcat_benchmark":
        ht = shlex.quote(args["hash_type"])
        out,c = run(f"hashcat -m {ht} --benchmark 2>&1 | tail -n 60", timeout=60)
        return {"content":[{"type":"text","text": out[:8000]}], "isError": c!=0}
    elif name == "hashcat_crack":
        import tempfile, pathlib
        hd = args["hash_data"]
        ht = args.get("hash_type")
        am = args.get("attack_mode","0")
        wl = args.get("wordlist","/usr/share/wordlists/rockyou.txt")
        mask = args.get("mask","")
        rules = args.get("rules","")
        force = args.get("force", False)
        # create temp hash file
        tf = tempfile.NamedTemporaryFile(mode='w', delete=False, suffix='.hashes', dir='/tmp')
        tf.write(hd); tf.flush(); tf.close()
        outfile = tf.name + ".out"
        cmd = f"hashcat -a {shlex.quote(am)}"
        if ht: cmd += f" -m {shlex.quote(ht)}"
        cmd += f" {shlex.quote(tf.name)}"
        if am == "0":
            # dict
            if pathlib.Path(wl).exists():
                cmd += f" {shlex.quote(wl)}"
            else:
                # fallback to rockyou if no wl
                cmd += f" /usr/share/wordlists/rockyou.txt"
        elif am == "3" and mask:
            cmd += f" {shlex.quote(mask)}"
        if rules and pathlib.Path(rules).exists():
            cmd += f" -r {shlex.quote(rules)}"
        cmd += f" --outfile {shlex.quote(outfile)} --force" if force else f" --outfile {shlex.quote(outfile)}"
        cmd += " --quiet --potfile-disable --session ermak 2>&1 | tail -n 80"
        out,c = run(cmd, timeout=300)
        # read outfile if any
        try:
            if pathlib.Path(outfile).exists():
                cracked = pathlib.Path(outfile).read_text()[:4000]
                out += f"\n---CRACKED---\n{cracked}"
        except: pass
        # cleanup hash file keep outfile for pot
        try: pathlib.Path(tf.name).unlink(missing_ok=True)
        except: pass
        return {"content":[{"type":"text","text": out[:8000]}]}
    elif name == "hashcat_wordlists":
        out,c = run("ls -lh /usr/share/wordlists/*.txt /usr/share/wordlists/*.lst 2>&1 | head -n 40; echo '---'; ls /usr/share/seclists/Passwords/ 2>&1 | head -n 20; echo '---'; ls /usr/share/wordlists/rockyou.txt* 2>&1 | head", 10)
        return {"content":[{"type":"text","text": out[:6000]}]}
    return {"content":[{"type":"text","text": f"unknown {name}"}], "isError": True}

def main():
    for line in sys.stdin:
        try: req=json.loads(line)
        except: continue
        mid=req.get("id"); method=req.get("method"); params=req.get("params",{})
        if method=="initialize":
            res={"protocolVersion":"2024-11-05","capabilities":{"tools":{}},"serverInfo":{"name":"hashcat-mcp","version":"1.0.0"}}
            sys.stdout.write(json.dumps({"jsonrpc":"2.0","id":mid,"result":res})+"\n"); sys.stdout.flush()
        elif method=="tools/list":
            sys.stdout.write(json.dumps({"jsonrpc":"2.0","id":mid,"result":{"tools":TOOLS}})+"\n"); sys.stdout.flush()
        elif method=="tools/call":
            out=handle(params.get("name"), params.get("arguments",{}))
            result={"content": out["content"], "isError": out.get("isError",False)}
            sys.stdout.write(json.dumps({"jsonrpc":"2.0","id":mid,"result":result})+"\n"); sys.stdout.flush()
        elif method=="notifications/initialized": pass
        else:
            sys.stdout.write(json.dumps({"jsonrpc":"2.0","id":mid,"error":{"code":-32601,"message":f"unknown {method}"}})+"\n"); sys.stdout.flush()

if __name__=="__main__": main()
