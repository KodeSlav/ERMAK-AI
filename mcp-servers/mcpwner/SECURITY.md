# Security Considerations

> **Note:** This project is under construction and in beta.

MCPwner executes security tools that perform intrusive operations. Only use on systems you own or have explicit permission to test. The PoC sandbox runs arbitrary agent-authored code inside a resource-capped, unprivileged container - but it is connected to the target network by design.

Restrict MCP server access to authorized users. Review tool configurations before running scans. Follow responsible disclosure practices. Never commit credentials to configuration files - use environment variables.

## Reporting Vulnerabilities

Currently, security vulnerabilities should be reported as an issue or a pull request in this repository. The project is stil in Beta development.

<div align="center">
  <img src="https://private-user-images.githubusercontent.com/66902031/626540097-4cec23dd-259b-4173-8d80-1c399aa87b28.png?jwt=***JWT_REDACTED***" alt="nothing to see here">
</div>
