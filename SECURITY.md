# Security Policy

## Scope & Responsible Use

`mcp-osint` is designed strictly for **passive, authorized open-source intelligence (OSINT)** and defensive infrastructure reconnaissance using public protocols and open metadata.

- Do not use `mcp-osint` to harass individuals, scrape private data, or bypass access controls.
- All active network probes in `web_tls_profile`, WHOIS referral chasing, and OpenPGP WKD lookups enforce strict SSRF protections against loopback, private RFC 1918, CGNAT, link-local / cloud metadata (`169.254.169.254`), and non-HTTP(S) schemes.

## Reporting a Vulnerability

If you discover a security vulnerability (such as an SSRF bypass, denial-of-service vector, or parsing flaw):

1. Please **do not** open a public GitHub issue with exploit details.
2. Report it via [GitHub Security Advisories](https://github.com/zororaka00/mcp-osint/security/advisories/new) for `zororaka00/mcp-osint`.
3. Include a minimal reproduction, affected version, and impact description.
