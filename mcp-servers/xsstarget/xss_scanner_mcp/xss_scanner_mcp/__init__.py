"""XSS Scanner MCP Server - Find XSS vulnerabilities with WAF-aware payloads."""

from .server import mcp, main

__all__ = ["mcp", "main"]
