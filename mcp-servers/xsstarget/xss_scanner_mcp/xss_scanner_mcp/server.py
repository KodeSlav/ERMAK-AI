"""XSS Scanner MCP Server implementation."""

import asyncio
from pathlib import Path

from mcp.server.fastmcp import FastMCP

from .payloads import (
    get_all_payloads_raw,
    get_payloads_for_waf,
    load_payloads_from_file,
    WAF_PAYLOADS,
)
from .scanner import ScanResult, format_scan_result, scan_url
from .waf_detector import (
    WAFDetectionResult,
    detect_waf,
    get_waf_bypass_tips,
    WAF_SIGNATURES,
)

# Initialize the MCP server
mcp = FastMCP("xss-scanner-ai")

# Default payloads file path
DEFAULT_PAYLOADS_PATH = Path(__file__).parent.parent.parent / "XSSpayloads.txt"


# ============================================================================
# RESOURCES - Expose XSS payloads data
# ============================================================================


@mcp.resource("xss://payloads/all")
def get_all_payloads() -> str:
    """Get all XSS payloads organized by WAF type."""
    return get_all_payloads_raw(DEFAULT_PAYLOADS_PATH)


@mcp.resource("xss://payloads/{waf_type}")
def get_waf_payloads(waf_type: str) -> str:
    """Get XSS payloads specific to a WAF type."""
    loaded = load_payloads_from_file(DEFAULT_PAYLOADS_PATH)
    payloads = get_payloads_for_waf(waf_type, loaded)

    if not payloads:
        return f"No specific payloads found for WAF: {waf_type}"

    result = [f"XSS Payloads for {waf_type.upper()}:", "=" * 40, ""]
    for i, payload in enumerate(payloads, 1):
        result.append(f"{i}. {payload}")

    return "\n".join(result)


@mcp.resource("xss://waf/signatures")
def get_waf_signatures() -> str:
    """Get all WAF signatures used for detection."""
    lines = ["WAF Detection Signatures", "=" * 40, ""]

    for waf_name, signatures in WAF_SIGNATURES.items():
        lines.append(f"\n{waf_name.upper()}")
        lines.append("-" * 30)

        if signatures.get("headers"):
            lines.append("  Headers:")
            for header, values in signatures["headers"].items():
                if values and values != [""]:
                    lines.append(f"    - {header}: {', '.join(values)}")
                else:
                    lines.append(f"    - {header}: (presence)")

        if signatures.get("body_patterns"):
            lines.append("  Body Patterns:")
            for pattern in signatures["body_patterns"]:
                lines.append(f"    - {pattern}")

        if signatures.get("cookies"):
            lines.append("  Cookies:")
            for cookie in signatures["cookies"]:
                lines.append(f"    - {cookie}")

    return "\n".join(lines)


@mcp.resource("xss://waf/bypass-tips/{waf_type}")
def get_bypass_tips_resource(waf_type: str) -> str:
    """Get WAF bypass tips for a specific WAF."""
    tips = get_waf_bypass_tips(waf_type)

    lines = [f"Bypass Tips for {waf_type.upper()}", "=" * 40, ""]
    for i, tip in enumerate(tips, 1):
        lines.append(f"{i}. {tip}")

    return "\n".join(lines)


# ============================================================================
# TOOLS - XSS Scanning functionality
# ============================================================================


@mcp.tool()
async def scan_for_xss(
    url: str,
    max_payloads: int = 30,
    timeout: float = 10.0,
    parameters: str | None = None,
) -> str:
    """
    Scan a URL for XSS vulnerabilities with WAF-aware payloads.

    This tool will:
    1. Detect any WAF protecting the target
    2. Select appropriate bypass payloads based on detected WAF
    3. Test parameters for XSS reflection and potential vulnerabilities

    Args:
        url: The target URL to scan (must include http:// or https://)
        max_payloads: Maximum number of payloads to test (default: 30)
        timeout: Request timeout in seconds (default: 10)
        parameters: Comma-separated list of specific parameters to test (optional)

    Returns:
        Detailed scan results including WAF detection, vulnerabilities, and bypass tips
    """
    test_params = None
    if parameters:
        test_params = [p.strip() for p in parameters.split(",")]

    result = await scan_url(
        url=url,
        payloads_file=str(DEFAULT_PAYLOADS_PATH),
        test_parameters=test_params,
        max_payloads=max_payloads,
        timeout=timeout,
    )

    return format_scan_result(result)


@mcp.tool()
async def detect_waf_tool(url: str, timeout: float = 10.0) -> str:
    """
    Detect the Web Application Firewall (WAF) protecting a URL.

    This tool makes a request to the target and analyzes response headers,
    body content, and cookies to identify the WAF in use.

    Args:
        url: The target URL to analyze
        timeout: Request timeout in seconds (default: 10)

    Returns:
        WAF detection results with confidence level and indicators
    """
    import httpx

    headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    }

    try:
        async with httpx.AsyncClient(
            timeout=timeout, follow_redirects=True, verify=False
        ) as client:
            response = await client.get(url, headers=headers)
            cookies = dict(response.cookies)

            result = detect_waf(
                dict(response.headers),
                response.text,
                cookies,
            )

            lines = [
                f"WAF Detection Results for: {url}",
                "=" * 50,
                "",
                f"WAF Detected: {result.detected}",
            ]

            if result.detected:
                lines.extend([
                    f"WAF Name: {result.waf_name}",
                    f"Confidence: {result.confidence}",
                    "",
                    "Detection Indicators:",
                ])
                for indicator in result.indicators:
                    lines.append(f"  - {indicator}")

                lines.extend([
                    "",
                    "Recommended Bypass Techniques:",
                ])
                tips = get_waf_bypass_tips(result.waf_name or "")
                for tip in tips:
                    lines.append(f"  - {tip}")
            else:
                lines.append("No WAF detected or WAF signature not recognized.")

            return "\n".join(lines)

    except httpx.RequestError as e:
        return f"Error connecting to target: {str(e)}"
    except Exception as e:
        return f"Error during WAF detection: {str(e)}"


@mcp.tool()
def get_payloads_for_waf_tool(
    waf_type: str,
    max_payloads: int = 20,
    encoding: str | None = None,
) -> str:
    """
    Get XSS payloads optimized for bypassing a specific WAF.

    Args:
        waf_type: The WAF type (e.g., cloudflare, akamai, aws, imperva, wordfence)
        max_payloads: Maximum number of payloads to return (default: 20)
        encoding: Optional encoding to apply (url, html, unicode)

    Returns:
        List of XSS payloads suitable for the specified WAF
    """
    import urllib.parse
    import html

    loaded = load_payloads_from_file(DEFAULT_PAYLOADS_PATH)
    payloads = get_payloads_for_waf(waf_type, loaded)[:max_payloads]

    if not payloads:
        return f"No payloads found for WAF type: {waf_type}"

    # Apply encoding if requested
    if encoding:
        encoded_payloads = []
        for payload in payloads:
            if encoding.lower() == "url":
                encoded_payloads.append(urllib.parse.quote(payload))
            elif encoding.lower() == "html":
                encoded_payloads.append(html.escape(payload))
            elif encoding.lower() == "unicode":
                encoded_payloads.append(
                    "".join(f"\\u{ord(c):04x}" for c in payload)
                )
            elif encoding.lower() == "double_url":
                encoded_payloads.append(
                    urllib.parse.quote(urllib.parse.quote(payload))
                )
            else:
                encoded_payloads.append(payload)
        payloads = encoded_payloads

    lines = [
        f"XSS Payloads for {waf_type.upper()}",
        f"Encoding: {encoding or 'none'}",
        "=" * 50,
        "",
    ]

    for i, payload in enumerate(payloads, 1):
        lines.append(f"{i}. {payload}")

    lines.extend([
        "",
        "Bypass Tips:",
    ])
    tips = get_waf_bypass_tips(waf_type)
    for tip in tips:
        lines.append(f"  - {tip}")

    return "\n".join(lines)


@mcp.tool()
async def scan_multiple_urls(
    urls: str,
    max_payloads_per_url: int = 20,
    timeout: float = 10.0,
) -> str:
    """
    Scan multiple URLs for XSS vulnerabilities.

    Args:
        urls: Newline or comma-separated list of URLs to scan
        max_payloads_per_url: Maximum payloads to test per URL (default: 20)
        timeout: Request timeout in seconds (default: 10)

    Returns:
        Combined scan results for all URLs
    """
    # Parse URLs
    url_list = []
    for separator in ["\n", ","]:
        if separator in urls:
            url_list = [u.strip() for u in urls.split(separator) if u.strip()]
            break
    if not url_list:
        url_list = [urls.strip()]

    results = []
    results.append(f"Scanning {len(url_list)} URLs for XSS vulnerabilities")
    results.append("=" * 60)

    for i, url in enumerate(url_list, 1):
        results.append(f"\n[{i}/{len(url_list)}] Scanning: {url}")
        results.append("-" * 40)

        try:
            scan_result = await scan_url(
                url=url,
                payloads_file=str(DEFAULT_PAYLOADS_PATH),
                max_payloads=max_payloads_per_url,
                timeout=timeout,
            )

            # Summary for this URL
            vuln_count = len([v for v in scan_result.vulnerabilities if v.potential_xss])
            reflect_count = len(scan_result.vulnerabilities)

            results.append(f"WAF: {scan_result.waf_detection.waf_name or 'Not detected'}")
            results.append(f"Potential XSS: {vuln_count}")
            results.append(f"Reflections: {reflect_count}")

            if scan_result.vulnerabilities:
                results.append("Top findings:")
                for vuln in scan_result.vulnerabilities[:3]:
                    status = "XSS" if vuln.potential_xss else "REFLECTED"
                    results.append(
                        f"  [{status}] {vuln.parameter}: {vuln.payload[:50]}..."
                    )

        except Exception as e:
            results.append(f"Error: {str(e)}")

    return "\n".join(results)


@mcp.tool()
def test_payload(
    payload: str,
    encode: bool = False,
    encoding_type: str = "url",
) -> str:
    """
    Test and analyze an XSS payload.

    Analyzes the payload structure, identifies the attack vector,
    and provides encoded versions for testing.

    Args:
        payload: The XSS payload to analyze
        encode: Whether to provide encoded versions (default: False)
        encoding_type: Type of encoding if encode=True (url, html, unicode, double_url)

    Returns:
        Payload analysis and encoded versions
    """
    import urllib.parse
    import html
    import re

    lines = [
        "XSS Payload Analysis",
        "=" * 50,
        "",
        f"Original: {payload}",
        "",
    ]

    # Detect attack vector
    vectors = []
    if re.search(r"<script", payload, re.I):
        vectors.append("Script injection")
    if re.search(r"onerror|onload|onmouse|onclick|onfocus|onblur", payload, re.I):
        vectors.append("Event handler injection")
    if re.search(r"javascript:", payload, re.I):
        vectors.append("JavaScript protocol")
    if re.search(r"<svg|<img|<iframe|<object|<embed", payload, re.I):
        vectors.append("HTML tag injection")
    if re.search(r"alert|confirm|prompt", payload, re.I):
        vectors.append("Dialog function")
    if re.search(r"document\.|window\.", payload, re.I):
        vectors.append("DOM access")
    if re.search(r"eval|Function|setTimeout|setInterval", payload, re.I):
        vectors.append("Code execution")

    lines.append("Attack Vectors Detected:")
    for v in vectors or ["Unknown"]:
        lines.append(f"  - {v}")

    # Provide encodings
    if encode:
        lines.extend([
            "",
            f"Encoded Versions ({encoding_type}):",
        ])

        encodings = {
            "url": urllib.parse.quote(payload),
            "double_url": urllib.parse.quote(urllib.parse.quote(payload)),
            "html": html.escape(payload),
            "unicode": "".join(f"\\u{ord(c):04x}" for c in payload),
            "hex": "".join(f"\\x{ord(c):02x}" for c in payload),
        }

        if encoding_type.lower() == "all":
            for enc_name, enc_value in encodings.items():
                lines.append(f"  {enc_name}: {enc_value}")
        elif encoding_type.lower() in encodings:
            lines.append(f"  {encoding_type}: {encodings[encoding_type.lower()]}")
        else:
            lines.append(f"  Unknown encoding type: {encoding_type}")

    return "\n".join(lines)


@mcp.tool()
def list_available_wafs() -> str:
    """
    List all WAF types that have specific bypass payloads available.

    Returns:
        List of supported WAFs with payload counts
    """
    loaded = load_payloads_from_file(DEFAULT_PAYLOADS_PATH)

    lines = [
        "Available WAF-Specific Payloads",
        "=" * 50,
        "",
    ]

    for waf_name, payloads in loaded.items():
        count = len(payloads)
        if count > 0:
            lines.append(f"  {waf_name}: {count} payloads")

    lines.extend([
        "",
        "Supported WAF Detection:",
    ])
    for waf_name in WAF_SIGNATURES.keys():
        lines.append(f"  - {waf_name}")

    lines.extend([
        "",
        "Usage:",
        "  - Use 'scan_for_xss' to automatically detect WAF and use appropriate payloads",
        "  - Use 'get_payloads_for_waf_tool' to get payloads for a specific WAF",
        "  - Use 'detect_waf_tool' to only detect the WAF without scanning",
    ])

    return "\n".join(lines)


def main():
    """Run the MCP server."""
    mcp.run()


if __name__ == "__main__":
    main()
