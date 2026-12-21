#!/usr/bin/env python3
"""Shannon MCP — thin wrapper around @keygraph/shannon CLI.
Tools: shannon_start, shannon_status, shannon_logs, shannon_stop, shannon_version, shannon_setup_info
"""
import json, subprocess, shlex, pathlib

def run(cmd, timeout=60):
    try:
        r = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)
        return r.stdout + r.stderr, r.returncode
    except subprocess.TimeoutExpired as e:
        return (e.stdout or "") + (e.stderr or "") + f"\n[TIMEOUT {timeout}s]", 124
    except Exception as e:
        return str(e), 1

TOOLS = [
    {
        "name": "shannon_start",
        "description": "Start a Shannon pentest. REQUIRES explicit auth target + source repo. Runs exploits — only against systems you own or have written authorization for. Example: shannon_start(url='https://staging.example.com', repo='/path/to/repo'). Optional: config, models_config, workspace, pipeline_testing.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "url": {"type": "string", "description": "Target URL (required)"},
                "repo": {"type": "string", "description": "Path to source repo (required)"},
                "config": {"type": "string", "description": "Path to Shannon YAML config"},
                "models_config": {"type": "string", "description": "Path to pi models.json"},
                "workspace": {"type": "string", "description": "Named workspace (auto-resumes)"},
                "output": {"type": "string", "description": "Copy deliverables to this dir"},
                "pipeline_testing": {"type": "boolean", "description": "Minimal prompts for fast testing", "default": False},
                "keep_container": {"type": "boolean", "description": "Preserve worker after exit", "default": False},
            },
            "required": ["url","repo"],
        },
    },
    {
        "name": "shannon_status",
        "description": "Live phase/agent progress of a Shannon scan.",
        "inputSchema": {"type":"object","properties":{"workspace":{"type":"string"},"json_output":{"type":"boolean","default":False}},"required":[]},
    },
    {
        "name": "shannon_logs",
        "description": "Show a scan's live log. Optional agent filter.",
        "inputSchema": {"type":"object","properties":{"workspace":{"type":"string"},"agent":{"type":"string"},"list_agents":{"type":"boolean","default":False}},"required":[]},
    },
    {
        "name": "shannon_scans",
        "description": "List running and completed Shannon scans.",
        "inputSchema": {"type":"object","properties":{"json_output":{"type":"boolean","default":False}},"required":[]},
    },
    {
        "name": "shannon_stop",
        "description": "Stop a Shannon scan.",
        "inputSchema": {"type":"object","properties":{"workspace":{"type":"string"},"all":{"type":"boolean","default":False},"yes":{"type":"boolean","default":False}},"required":[]},
    },
    {
        "name": "shannon_version",
        "description": "Show Shannon version.",
        "inputSchema": {"type":"object","properties":{},"required":[]},
    },
    {
        "name": "shannon_setup_info",
        "description": "Show Shannon setup requirements and how to configure CleanAPIs provider (BYOK).",
        "inputSchema": {"type":"object","properties":{},"required":[]},
    },
]

def handle(name, args):
    if name == "shannon_start":
        u = shlex.quote(args["url"])
        r = shlex.quote(args["repo"])
        cmd = f"npx @keygraph/shannon start -u {u} -r {r}"
        if args.get("config"): cmd += f" -c {shlex.quote(args['config'])}"
        if args.get("models_config"): cmd += f" --models-config {shlex.quote(args['models_config'])}"
        if args.get("workspace"): cmd += f" -w {shlex.quote(args['workspace'])}"
        if args.get("output"): cmd += f" -o {shlex.quote(args['output'])}"
        if args.get("pipeline_testing"): cmd += " --pipeline-testing"
        if args.get("keep_container"): cmd += " --keep-container"
        cmd += " 2>&1"
        # run detached-ish with timeout
        out, code = run(cmd, timeout=900)
        return {"content":[{"type":"text","text": out[:12000]}], "isError": code!=0}
    elif name == "shannon_status":
        w = f" {shlex.quote(args['workspace'])}" if args.get("workspace") else ""
        j = " --json" if args.get("json_output") else ""
        out, code = run(f"npx @keygraph/shannon status{w}{j} 2>&1", timeout=30)
        return {"content":[{"type":"text","text": out[:8000]}], "isError": code!=0}
    elif name == "shannon_logs":
        w = f" {shlex.quote(args['workspace'])}" if args.get("workspace") else ""
        a = f" --agent {shlex.quote(args['agent'])}" if args.get("agent") else ""
        la = " --list-agents" if args.get("list_agents") else ""
        out, code = run(f"npx @keygraph/shannon logs{w}{a}{la} 2>&1", timeout=30)
        return {"content":[{"type":"text","text": out[:8000]}], "isError": code!=0}
    elif name == "shannon_scans":
        j = " --json" if args.get("json_output") else ""
        out, code = run(f"npx @keygraph/shannon scans{j} 2>&1", timeout=30)
        return {"content":[{"type":"text","text": out[:8000]}], "isError": code!=0}
    elif name == "shannon_stop":
        w = f" {shlex.quote(args['workspace'])}" if args.get("workspace") else ""
        allf = " --all" if args.get("all") else ""
        y = " --yes" if args.get("yes",True) else ""
        out, code = run(f"npx @keygraph/shannon stop{w}{allf}{y} 2>&1", timeout=30)
        return {"content":[{"type":"text","text": out[:8000]}], "isError": code!=0}
    elif name == "shannon_version":
        out, code = run("npx @keygraph/shannon version 2>&1", timeout=30)
        return {"content":[{"type":"text","text": out[:2000]}], "isError": code!=0}
    elif name == "shannon_setup_info":
        txt = """Shannon: npx @keygraph/shannon (requires Docker+Compose, Node18+, BYOK)
CleanAPIs: set SHANNON_AI_API_KEY=cc_75YRbu...dTy, SHANNON_AI_BASE_URL=https://cleanapis.com/v1, SHANNON_AI_MODEL=cleanapis/kimi-k3 (or openai:xxx)
Or config YAML: ai: {provider: cleanapis, model: kimi-k3, base_url: https://cleanapis.com/v1}
Setup wizard: npx @keygraph/shannon setup
Docs: https://github.com/KeygraphHQ/shannon
Safety: only against staging you own!"""
        return {"content":[{"type":"text","text": txt}]}

# MCP boilerplate (stdio)
import sys
def main():
    for line in sys.stdin:
        try:
            req = json.loads(line)
        except: continue
        mid = req.get("id")
        method = req.get("method")
        params = req.get("params",{})
        if method == "initialize":
            res = {"protocolVersion":"2024-11-05","capabilities":{"tools":{}},"serverInfo":{"name":"shannon-mcp","version":"1.0.0"}}
            sys.stdout.write(json.dumps({"jsonrpc":"2.0","id":mid,"result":res})+"\n"); sys.stdout.flush()
        elif method == "tools/list":
            sys.stdout.write(json.dumps({"jsonrpc":"2.0","id":mid,"result":{"tools":TOOLS}})+"\n"); sys.stdout.flush()
        elif method == "tools/call":
            name = params.get("name"); args = params.get("arguments",{})
            out = handle(name, args)
            # convert to MCP content
            result = {"content": out["content"], "isError": out.get("isError",False)}
            sys.stdout.write(json.dumps({"jsonrpc":"2.0","id":mid,"result":result})+"\n"); sys.stdout.flush()
        elif method == "notifications/initialized":
            pass
        else:
            sys.stdout.write(json.dumps({"jsonrpc":"2.0","id":mid,"error":{"code":-32601,"message":f"unknown {method}"}})+"\n"); sys.stdout.flush()

if __name__ == "__main__":
    main()
