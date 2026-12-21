# XSS Scanner MCP Server

An MCP (Model Context Protocol) server for scanning URLs for XSS vulnerabilities with WAF-aware payloads.

## Features

- **WAF Detection**: Automatically detects Web Application Firewalls (Cloudflare, Akamai, AWS WAF, Imperva, Wordfence, etc.)
- **Adaptive Payloads**: Selects XSS payloads based on detected WAF for better bypass success
- **Multiple Scanning Modes**: Single URL, multiple URLs, or just WAF detection
- **Payload Resources**: Access to curated XSS payloads organized by WAF type
- **Encoding Support**: URL, HTML, Unicode, and double-URL encoding for payloads

## Installation

```bash
cd xss_scanner_mcp
uv sync
```

## Usage

### Run the MCP Server

```bash
uv run xss-scanner-mcp
```

Or:

```bash
uv run python run_server.py
```

### Claude Desktop Configuration

Add to your Claude Desktop config (`%APPDATA%\Claude\claude_desktop_config.json` on Windows or `~/Library/Application Support/Claude/claude_desktop_config.json` on macOS):

```json
{
  "mcpServers": {
    "xss-scanner": {
      "command": "uv",
      "args": [
        "--directory",
        "C:\\Important_stuf\\AI_Tools\\XSStarget_ai\\xss_scanner_mcp",
        "run",
        "xss-scanner-mcp"
      ]
    }
  }
}
```

## Available Tools

### `scan_for_xss`
Scan a URL for XSS vulnerabilities with WAF-aware payloads.

```
Arguments:
  - url: Target URL to scan
  - max_payloads: Maximum payloads to test (default: 30)
  - timeout: Request timeout in seconds (default: 10)
  - parameters: Comma-separated list of specific parameters to test
```

### `detect_waf_tool`
Detect the WAF protecting a URL without performing XSS tests.

```
Arguments:
  - url: Target URL to analyze
  - timeout: Request timeout in seconds (default: 10)
```

### `get_payloads_for_waf_tool`
Get XSS payloads optimized for bypassing a specific WAF.

```
Arguments:
  - waf_type: WAF type (cloudflare, akamai, aws, imperva, etc.)
  - max_payloads: Maximum payloads to return (default: 20)
  - encoding: Optional encoding (url, html, unicode, double_url)
```

### `scan_multiple_urls`
Scan multiple URLs for XSS vulnerabilities.

```
Arguments:
  - urls: Newline or comma-separated list of URLs
  - max_payloads_per_url: Maximum payloads per URL (default: 20)
  - timeout: Request timeout in seconds (default: 10)
```

### `test_payload`
Analyze an XSS payload and get encoded versions.

```
Arguments:
  - payload: The XSS payload to analyze
  - encode: Whether to provide encoded versions
  - encoding_type: Type of encoding (url, html, unicode, double_url, all)
```

### `list_available_wafs`
List all WAF types with available bypass payloads.

## Available Resources

- `xss://payloads/all` - All XSS payloads organized by WAF
- `xss://payloads/{waf_type}` - Payloads for a specific WAF
- `xss://waf/signatures` - WAF detection signatures
- `xss://waf/bypass-tips/{waf_type}` - Bypass tips for a specific WAF

## Supported WAFs

- Cloudflare
- Akamai
- AWS WAF
- CloudFront
- Imperva/Incapsula
- Wordfence
- Fortiguard/FortiWeb
- Sucuri
- ModSecurity
- F5 BIG-IP
- Prophaze
- Shadow Daemon

## Disclaimer

This tool is intended for authorized security testing only. Always obtain proper authorization before testing any web application for vulnerabilities.
