"""XSS vulnerability scanner."""

import re
import urllib.parse
from dataclasses import dataclass, field
from enum import Enum

import httpx

from .payloads import get_payloads_for_waf, load_payloads_from_file
from .waf_detector import WAFDetectionResult, detect_waf, get_waf_bypass_tips


class InjectionPoint(Enum):
    """Types of XSS injection points."""

    URL_PARAMETER = "url_parameter"
    PATH = "path"
    FRAGMENT = "fragment"
    HEADER = "header"


@dataclass
class XSSResult:
    """Result of an XSS test."""

    url: str
    payload: str
    injection_point: str
    parameter: str | None
    reflected: bool
    potential_xss: bool
    response_code: int
    evidence: str | None = None
    context: str | None = None  # Where payload appears (attribute, script, html, etc.)


@dataclass
class ScanResult:
    """Complete scan result for a URL."""

    target_url: str
    waf_detection: WAFDetectionResult
    vulnerabilities: list[XSSResult] = field(default_factory=list)
    tested_payloads: int = 0
    errors: list[str] = field(default_factory=list)


def extract_parameters(url: str) -> dict[str, str]:
    """Extract query parameters from URL."""
    parsed = urllib.parse.urlparse(url)
    return dict(urllib.parse.parse_qsl(parsed.query))


def build_url_with_payload(
    url: str, parameter: str | None, payload: str, injection_type: InjectionPoint
) -> str:
    """Build a URL with the payload injected at the specified point."""
    parsed = urllib.parse.urlparse(url)

    if injection_type == InjectionPoint.URL_PARAMETER and parameter:
        params = dict(urllib.parse.parse_qsl(parsed.query))
        params[parameter] = payload
        new_query = urllib.parse.urlencode(params)
        return urllib.parse.urlunparse(
            (
                parsed.scheme,
                parsed.netloc,
                parsed.path,
                parsed.params,
                new_query,
                parsed.fragment,
            )
        )
    elif injection_type == InjectionPoint.PATH:
        new_path = parsed.path + "/" + urllib.parse.quote(payload)
        return urllib.parse.urlunparse(
            (
                parsed.scheme,
                parsed.netloc,
                new_path,
                parsed.params,
                parsed.query,
                parsed.fragment,
            )
        )
    elif injection_type == InjectionPoint.FRAGMENT:
        return urllib.parse.urlunparse(
            (
                parsed.scheme,
                parsed.netloc,
                parsed.path,
                parsed.params,
                parsed.query,
                payload,
            )
        )

    return url


def detect_xss_context(response_body: str, payload: str) -> str | None:
    """Detect the context where the payload is reflected."""
    # Escape special regex chars in payload for searching
    escaped_payload = re.escape(payload)

    # Check for reflection in different contexts
    patterns = {
        "html_tag": rf"<[^>]*{escaped_payload}[^>]*>",
        "html_attribute": rf'["\'][^"\']*{escaped_payload}[^"\']*["\']',
        "script_block": rf"<script[^>]*>.*?{escaped_payload}.*?</script>",
        "event_handler": rf"on\w+\s*=\s*[\"'][^\"']*{escaped_payload}",
        "href_javascript": rf"href\s*=\s*[\"']javascript:[^\"']*{escaped_payload}",
        "raw_html": escaped_payload,
    }

    for context_name, pattern in patterns.items():
        try:
            if re.search(pattern, response_body, re.IGNORECASE | re.DOTALL):
                return context_name
        except re.error:
            continue

    return None


def is_payload_reflected(response_body: str, payload: str) -> tuple[bool, str | None]:
    """Check if payload is reflected in response and extract evidence."""
    # Check for exact match
    if payload in response_body:
        # Get context around the payload
        idx = response_body.find(payload)
        start = max(0, idx - 50)
        end = min(len(response_body), idx + len(payload) + 50)
        evidence = response_body[start:end]
        return True, evidence

    # Check for URL-decoded version
    decoded = urllib.parse.unquote(payload)
    if decoded != payload and decoded in response_body:
        idx = response_body.find(decoded)
        start = max(0, idx - 50)
        end = min(len(response_body), idx + len(decoded) + 50)
        return True, response_body[start:end]

    # Check for HTML-encoded version reflected back
    html_decoded = (
        payload.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", '"')
        .replace("&#x27;", "'")
        .replace("&amp;", "&")
    )
    if html_decoded != payload and html_decoded in response_body:
        return True, f"HTML-decoded payload found"

    return False, None


def is_potential_xss(response_body: str, payload: str) -> bool:
    """
    Determine if reflected payload could lead to XSS.
    Checks if dangerous characters are not properly encoded.
    """
    # Key XSS characters that should be encoded
    dangerous_chars = ["<", ">", '"', "'", "(", ")"]

    # Check if payload with dangerous chars is reflected without encoding
    for char in dangerous_chars:
        if char in payload:
            # If the character is in payload and reflected unencoded
            if char in response_body and payload in response_body:
                return True
            # Check URL-decoded version
            decoded = urllib.parse.unquote(payload)
            if decoded in response_body and char in decoded:
                return True

    return False


async def scan_url(
    url: str,
    payloads_file: str | None = None,
    custom_payloads: list[str] | None = None,
    test_parameters: list[str] | None = None,
    max_payloads: int = 50,
    timeout: float = 10.0,
    headers: dict[str, str] | None = None,
) -> ScanResult:
    """
    Scan a URL for XSS vulnerabilities.

    Args:
        url: Target URL to scan
        payloads_file: Path to custom payloads file
        custom_payloads: List of custom payloads to use
        test_parameters: Specific parameters to test (None = test all)
        max_payloads: Maximum number of payloads to test
        timeout: Request timeout in seconds
        headers: Custom headers to include in requests

    Returns:
        ScanResult with findings
    """
    result = ScanResult(
        target_url=url,
        waf_detection=WAFDetectionResult(
            detected=False, waf_name=None, confidence="low", indicators=[]
        ),
    )

    default_headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.5",
    }
    if headers:
        default_headers.update(headers)

    async with httpx.AsyncClient(
        timeout=timeout, follow_redirects=True, verify=False
    ) as client:
        # First, make a baseline request to detect WAF
        try:
            baseline_response = await client.get(url, headers=default_headers)

            # Extract cookies from response
            cookies = dict(baseline_response.cookies)

            # Detect WAF
            result.waf_detection = detect_waf(
                dict(baseline_response.headers),
                baseline_response.text,
                cookies,
            )

        except httpx.RequestError as e:
            result.errors.append(f"Failed to connect to target: {str(e)}")
            return result

        # Load appropriate payloads
        if custom_payloads:
            payloads_to_test = custom_payloads
        else:
            loaded_payloads = load_payloads_from_file(payloads_file)
            payloads_to_test = get_payloads_for_waf(
                result.waf_detection.waf_name, loaded_payloads
            )

        # Limit payloads
        payloads_to_test = payloads_to_test[:max_payloads]

        # Get URL parameters
        params = extract_parameters(url)

        if test_parameters:
            params = {k: v for k, v in params.items() if k in test_parameters}

        # If no parameters, test path and fragment injection
        if not params:
            params = {"__path__": ""}

        # Test each parameter with each payload
        for param_name, _ in params.items():
            for payload in payloads_to_test:
                result.tested_payloads += 1

                if param_name == "__path__":
                    injection_type = InjectionPoint.PATH
                    test_url = build_url_with_payload(
                        url, None, payload, injection_type
                    )
                    param_display = "path"
                else:
                    injection_type = InjectionPoint.URL_PARAMETER
                    test_url = build_url_with_payload(
                        url, param_name, payload, injection_type
                    )
                    param_display = param_name

                try:
                    response = await client.get(test_url, headers=default_headers)

                    reflected, evidence = is_payload_reflected(response.text, payload)

                    if reflected:
                        context = detect_xss_context(response.text, payload)
                        potential = is_potential_xss(response.text, payload)

                        xss_result = XSSResult(
                            url=test_url,
                            payload=payload,
                            injection_point=injection_type.value,
                            parameter=param_display,
                            reflected=True,
                            potential_xss=potential,
                            response_code=response.status_code,
                            evidence=evidence,
                            context=context,
                        )
                        result.vulnerabilities.append(xss_result)

                except httpx.RequestError as e:
                    result.errors.append(
                        f"Request failed for payload '{payload[:30]}...': {str(e)}"
                    )
                except Exception as e:
                    result.errors.append(f"Error testing payload: {str(e)}")

    return result


def format_scan_result(result: ScanResult) -> str:
    """Format scan result as a readable string."""
    lines = [
        f"XSS Scan Results for: {result.target_url}",
        "=" * 60,
        "",
        "WAF Detection:",
        f"  Detected: {result.waf_detection.detected}",
    ]

    if result.waf_detection.detected:
        lines.extend([
            f"  WAF Name: {result.waf_detection.waf_name}",
            f"  Confidence: {result.waf_detection.confidence}",
            f"  Indicators: {', '.join(result.waf_detection.indicators)}",
            "",
            "WAF Bypass Tips:",
        ])
        tips = get_waf_bypass_tips(result.waf_detection.waf_name or "")
        for tip in tips:
            lines.append(f"    - {tip}")

    lines.extend([
        "",
        f"Payloads Tested: {result.tested_payloads}",
        f"Vulnerabilities Found: {len([v for v in result.vulnerabilities if v.potential_xss])}",
        f"Reflections Found: {len(result.vulnerabilities)}",
        "",
    ])

    if result.vulnerabilities:
        lines.append("Findings:")
        lines.append("-" * 40)

        for i, vuln in enumerate(result.vulnerabilities, 1):
            status = "POTENTIAL XSS" if vuln.potential_xss else "REFLECTED"
            lines.extend([
                f"\n[{i}] {status}",
                f"    Parameter: {vuln.parameter}",
                f"    Payload: {vuln.payload[:80]}{'...' if len(vuln.payload) > 80 else ''}",
                f"    Context: {vuln.context or 'unknown'}",
                f"    Response Code: {vuln.response_code}",
            ])
            if vuln.evidence:
                lines.append(
                    f"    Evidence: {vuln.evidence[:100]}{'...' if len(vuln.evidence) > 100 else ''}"
                )

    if result.errors:
        lines.extend([
            "",
            "Errors:",
        ])
        for error in result.errors[:10]:  # Limit errors shown
            lines.append(f"  - {error}")

    return "\n".join(lines)
