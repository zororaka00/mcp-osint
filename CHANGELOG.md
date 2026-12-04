# Changelog

All notable changes to `mcp-osint` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.1] - 2026-12-05

### Fixed
- Shorten the MCP Registry description to satisfy its 100-character limit and align package and server versions.

## [1.0.0] - 2026-12-01

### Changed
- Promote the initial release to 1.0.0. The nine MCP tools remain available.
- Return `unknown` for npm username searches with no maintained packages; this does not establish whether an account exists.
- Surface DNS failures in DNSBL results and partial upstream failures in MCP tool descriptions.
- Require Node.js 18.17 or newer for the HTTP dispatcher dependency.

### Fixed
- Pin guarded HTTP connections and WHOIS referrals to validated IP addresses to prevent DNS rebinding between validation and connection.
- Update the `cross-spawn` lockfile resolution to a version containing the Windows argument-escaping fixes.

## [0.1.0] - 2026-11-24

### Added
- Initial clean-room TypeScript release of `mcp-osint` as both a side-effect-free npm library (`dist/library.js`) and a zero-API-key stdio MCP server (`dist/index.js`).
- 9 passive, keyless OSINT modules and MCP tools:
  - `domain_registration` (IANA RDAP bootstrap + native TCP port-43 WHOIS client with referral chasing and GDPR redaction detection)
  - `dns_email_posture` (full DNS record queries, DoH JSON support, SPF RFC 7208 evaluator, DMARC, DKIM selectors, MTA-STS, TLS-RPT, BIMI, mail provider fingerprinting)
  - `cert_transparency_search` (`crt.sh` domain and organization search with deduplication, issuer breakdown, and optional live DNS check)
  - `web_tls_profile` (SSRF-protected direct TLS certificate handshake, HTTP security headers grader, passive web tech fingerprinter, `robots.txt`, and `security.txt`)
  - `ip_asn_intel` (Team Cymru pure-DNS IP/ASN lookup, IANA RDAP IPv4/IPv6/ASN RIR metadata, Reverse DNS PTR, and DNSBL check with resolver-refusal detection)
  - `email_passive_check` (RFC syntax/alias normalization, built-in disposable/role catalogs, domain mail posture, Gravatar SHA-256, OpenPGP WKD/keyserver, public GitHub check)
  - `username_search` (18-platform open-web and developer catalog with bounded concurrency and `found`/`not_found`/`unknown` classification)
  - `reverse_domain_pivot` (keyless reverse-infrastructure domain discovery via CT org/SAN co-occurrence, live TLS SANs, SPF includes, PTR, and ASN)
  - `osint_investigate` (coordinated entity-relationship pivot graph builder for domains and IPs)
- Strict SSRF guard for IPv4/IPv6 private, loopback, link-local/metadata, CGNAT, ULA, NAT64, and redirect hops.
- MCP Registry `server.json` manifest (`io.github.zororaka00/mcp-osint`) and GitHub Actions CI workflow (Node 18/20/22/24).
- Offline unit and end-to-end stdio MCP protocol test suites.
