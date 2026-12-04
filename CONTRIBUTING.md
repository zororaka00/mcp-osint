# Contributing to `mcp-osint`

Contributions are welcome! Please keep these core principles in mind:

1. **Zero API Keys Required:** Core tools must work without requiring paid accounts or user API keys.
2. **Clean-Room MIT Only:** Never copy code from proprietary, unlicensed, or copyleft (GPL/AGPL) repositories.
3. **Pure Passive OSINT:** No port scanners, brute-force wordlists, exploit payloads, or anti-bot social media scrapers.
4. **SSRF & Resource Safety:** Every outbound fetch or TCP/TLS connection driven by user input must enforce `assertPublicTarget`, timeouts, redirect caps, and byte caps.
5. **Offline-Testable:** Add deterministic tests in `tests/unit.test.js` and/or `tests/mcp.test.js` that pass without live Internet access.

## Local Checks

```bash
npm ci
npm run lint
npm run format:check
npm run build
npm test
```
