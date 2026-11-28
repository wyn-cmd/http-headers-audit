# http-headers-audit

http-headers-audit is a lightweight, pure Python CLI tool and library for auditing HTTP response headers against security best practices such as Content Security Policy (CSP), Strict Transport Security (HSTS), X-Frame-Options, and X-Content-Type-Options.

## Features

- Scans any HTTP or HTTPS URL using standard library urllib with zero external dependencies.
- Evaluates presence and configuration of essential security headers including Strict-Transport-Security, Content-Security-Policy, X-Frame-Options, X-Content-Type-Options, and X-XSS-Protection.
- Returns a structured audit report with severity scores and remediation suggestions.
- Includes a complete test suite runnable via standard unittest.

## Usage

Run the auditor directly from the command line against any target URL to verify security posture and identify missing response headers.
