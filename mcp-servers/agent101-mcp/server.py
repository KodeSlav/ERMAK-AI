#!/usr/bin/env python3
"""Agent101 MCP — directory of 3900+ tools for AI agents.
Fetches live from https://agent101.ventify.ai/{category}/ — no auth required.
Tools: agent101_categories, agent101_fetch, agent101_search, agent101_quick
"""
import json, sys, urllib.request, urllib.error, re

BASE = "https://agent101.ventify.ai"
CATEGORIES = {
    "search": "Search the web, news, scraping, URLs",
    "code": "Run code — E2B, Modal, Docker, GitHub",
    "communication": "Send messages — Resend, Twilio, Slack, Telegram",
    "data": "Store data — Pinecone, Supabase, Upstash, Wikipedia",
    "ai-services": "Call AI models — Anthropic, OpenAI, Groq, DeepSeek",
    "browser": "Browse websites — Browser Use, Playwright, Browserbase",
    "payments": "Handle payments — Stripe, Coinbase, x402",
    "files": "Work with files — S3, R2, Unstructured",
    "social": "Post to social — Twitter, Postiz, TikHub",
    "people": "Find people — Hunter, Apollo, Clearbit",
    "realtime": "Get live data — NewsAPI, yfinance, Open-Meteo",
    "apps": "Connect apps — Notion, HubSpot, Linear, Shopify",
    "auth": "Auth & secrets — Composio, Nango, Auth0",
    "maps": "Maps & location — Google Maps, Nominatim, Overpass",
    "memory": "Memory & workflows — Mem0, LangGraph, n8n, Dify",
}
QUICK = {
    "search web": "Tavily (1000/mo free) — relevance-scored, best for agents",
    "read URL": "Jina Reader r.jina.ai — free, no auth, prepend URL",
    "run code": "E2B — cloud sandbox, isolated",
    "send email": "Resend — 3000/mo free",
    "vectors": "Pinecone — 100K free",
    "fast LLM": "Groq <500ms",
    "cheap LLM": "DeepSeek $0.028/M",
    "browser": "Browser Use — 78K stars",
    "payments": "Stripe Agent Toolkit",
    "memory": "Mem0 — 1000 memories free",
    "connect app": "Composio — 250+ apps",
    "weather": "Open-Meteo — free, no auth",
    "geocoding": "Nominatim — free, OSM",
}

def fetch(url, timeout=12):
    try:
        with urllib.request.urlopen(url, timeout=timeout) as r:
            return r.read().decode('utf-8', errors='ignore'), None
    except Exception as e:
        return None, str(e)

TOOLS = [
    {
        "name": "agent101_categories",
        "description": "List all 15 Agent101 categories with URLs and quick picks. Start here.",
        "inputSchema": {"type":"object","properties":{},"required":[]}
    },
    {
        "name": "agent101_fetch",
        "description": "Fetch a full category page from Agent101. Returns structured tool entries with url, auth, free_tier, actions, example_call, when_to_use. Example: agent101_fetch(category='search') or category='realtime'",
        "inputSchema": {"type":"object","properties":{"category":{"type":"string","description":"One of: search, code, communication, data, ai-services, browser, payments, files, social, people, realtime, apps, auth, maps, memory"}},"required":["category"]}
    },
    {
        "name": "agent101_search",
        "description": "Search Agent101 tools by keyword across categories (fetches live and filters). Example: query='OSINT' or 'telegram' or 'vector'",
        "inputSchema": {"type":"object","properties":{"query":{"type":"string","description":"Keyword to search, e.g. OSINT, telegram, vector, notion"}},"required":["query"]}
    },
    {
        "name": "agent101_quick",
        "description": "Get Agent101 quick picks — best default tool per common task (search, read URL, run code, email, etc.)",
        "inputSchema": {"type":"object","properties":{},"required":[]}
    },
]

def handle(name, args):
    if name == "agent101_categories":
        lines = ["# Agent101 — 3900+ tools, 15 categories (https://agent101.ventify.ai)\n"]
        for k,v in CATEGORIES.items():
            lines.append(f"- **{k}** — {v} → {BASE}/{k}/")
        lines.append("\nUsage: GET "+BASE+"/{category}/ — returns markdown with url, auth, free_tier, actions, example_call, when_to_use")
        return {"content":[{"type":"text","text":"\n".join(lines)}]}
    elif name == "agent101_quick":
        lines = ["# Agent101 Quick Picks (best default per task)\n"]
        for k,v in QUICK.items():
            lines.append(f"- **{k}** → {v}")
        lines.append("\nFound via agent101.ventify.ai — open tool directory for AI agents.")
        return {"content":[{"type":"text","text":"\n".join(lines)}]}
    elif name == "agent101_fetch":
        cat = args["category"].strip().strip("/")
        if cat not in CATEGORIES:
            return {"content":[{"type":"text","text":f"Unknown category '{cat}'. Valid: {', '.join(CATEGORIES)}"}],"isError":True}
        txt, err = fetch(f"{BASE}/{cat}/")
        if err:
            return {"content":[{"type":"text","text":f"Fetch failed: {err}"}], "isError":True}
        # truncate to 8000 chars
        if len(txt) > 12000:
            txt = txt[:12000] + "\n\n...[truncated, full at "+BASE+f"/{cat}/]"
        return {"content":[{"type":"text","text": txt}]}
    elif name == "agent101_search":
        q = args["query"].lower()
        hits = []
        for cat in CATEGORIES:
            txt, err = fetch(f"{BASE}/{cat}/")
            if not txt: continue
            # simple keyword scan, collect tool blocks containing q
            # split by "### "
            blocks = txt.split("### ")
            for b in blocks:
                if q in b.lower():
                    # extract tool name (first line) and url
                    title = b.split("\n")[0].strip()[:80]
                    # grab url line
                    m = re.search(r"url:\s*(\S+)", b)
                    url = m.group(1) if m else ""
                    snippet = b[:500].replace("\n"," | ")[:500]
                    hits.append(f"**[{title}]({url})** in `/{cat}/` — {snippet}")
                    if len(hits) >= 20:
                        break
            if len(hits) >= 20:
                break
        if not hits:
            return {"content":[{"type":"text","text":f"No hits for '{q}' across 15 categories. Try broader: search, OSINT, vector, notion, etc."}]}
        return {"content":[{"type":"text","text": f"# Agent101 search: '{q}' — {len(hits)} hits (top 20)\n\n" + "\n\n".join(hits) + f"\n\nFull: {BASE}/{{category}}/"}]}
    return {"content":[{"type":"text","text":f"unknown {name}"}], "isError":True}

def main():
    for line in sys.stdin:
        try:
            req = json.loads(line)
        except: continue
        mid = req.get("id"); method = req.get("method"); params = req.get("params",{})
        if method == "initialize":
            res = {"protocolVersion":"2024-11-05","capabilities":{"tools":{}},"serverInfo":{"name":"agent101-mcp","version":"1.0.0"}}
            sys.stdout.write(json.dumps({"jsonrpc":"2.0","id":mid,"result":res})+"\n"); sys.stdout.flush()
        elif method == "tools/list":
            sys.stdout.write(json.dumps({"jsonrpc":"2.0","id":mid,"result":{"tools":TOOLS}})+"\n"); sys.stdout.flush()
        elif method == "tools/call":
            out = handle(params.get("name"), params.get("arguments",{}))
            result = {"content": out["content"], "isError": out.get("isError", False)}
            sys.stdout.write(json.dumps({"jsonrpc":"2.0","id":mid,"result":result})+"\n"); sys.stdout.flush()
        elif method == "notifications/initialized":
            pass
        else:
            sys.stdout.write(json.dumps({"jsonrpc":"2.0","id":mid,"error":{"code":-32601,"message":f"unknown {method}"}})+"\n"); sys.stdout.flush()

if __name__ == "__main__":
    main()
