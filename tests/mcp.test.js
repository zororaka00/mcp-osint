/** End-to-end MCP stdio protocol tests: spawn dist/index.js and talk to it with the official SDK client. */

const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const http = require('node:http');
const net = require('node:net');
const path = require('node:path');
const { test } = require('node:test');
const { Client } = require('@modelcontextprotocol/sdk/client/index.js');
const { StdioClientTransport } = require('@modelcontextprotocol/sdk/client/stdio.js');

const SERVER_PATH = path.join(__dirname, '..', 'dist', 'index.js');
const PACKAGE_JSON = require(path.join(__dirname, '..', 'package.json'));

async function startMockHttpHub() {
  let baseUrl = '';
  const server = http.createServer((req, res) => {
    const url = new URL(req.url, baseUrl);
    const pathname = url.pathname;

    if (pathname === '/doh-servfail') {
      res.writeHead(200, { 'Content-Type': 'application/dns-json' });
      res.end(JSON.stringify({ Status: 2 }));
      return;
    }

    // 1. Mock DoH JSON API
    if (pathname === '/doh') {
      const name = (url.searchParams.get('name') || '').toLowerCase();
      const type = (url.searchParams.get('type') || 'A').toUpperCase();
      const answers = [];

      if (name === 'example.test' && type === 'A') answers.push({ type: 1, data: '93.184.216.34' });
      if (name === 'example.test' && type === 'AAAA') answers.push({ type: 28, data: '2606:2800:220:1:248:1893:25c8:1946' });
      if (name === 'example.test' && type === 'MX') answers.push({ type: 15, data: '10 aspmx.l.google.com.' });
      if (name === 'example.test' && type === 'NS') {
        answers.push({ type: 2, data: 'ns1.example.test.' });
        answers.push({ type: 2, data: 'ns2.example.test.' });
      }
      if (name === 'example.test' && type === 'TXT') {
        answers.push({ type: 16, data: '"v=spf1 include:_spf.google.com include:mailpartner.test -all"' });
      }
      if (name === 'example.test' && type === 'SOA') {
        answers.push({ type: 6, data: 'ns1.example.test. hostmaster.example.test. 2026112401 3600 600 86400 300' });
      }
      if (name === 'example.test' && type === 'CAA') {
        answers.push({ type: 257, data: '0 issue "letsencrypt.org"' });
      }
      if (name === '_dmarc.example.test' && type === 'TXT') {
        answers.push({ type: 16, data: '"v=DMARC1; p=reject; pct=100; rua=mailto:dmarc@example.test"' });
      }
      if (name === '_mta-sts.example.test' && type === 'TXT') {
        answers.push({ type: 16, data: '"v=STSv1; id=20261124"' });
      }
      if (name === 'google._domainkey.example.test' && type === 'TXT') {
        answers.push({ type: 16, data: '"v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A"' });
      }
      if (name === 'api.example.test' && type === 'A') {
        answers.push({ type: 1, data: '93.184.216.34' });
      }
      if (name === '34.216.184.93.in-addr.arpa' && type === 'PTR') {
        answers.push({ type: 12, data: 'edge.example-cdn.test.' });
      }
      if (name === '34.216.184.93.origin.asn.cymru.com' && type === 'TXT') {
        answers.push({ type: 16, data: '"15133 | 93.184.216.0/24 | US | arin | 2008-06-02"' });
      }
      if (name === 'as15133.asn.cymru.com' && type === 'TXT') {
        answers.push({ type: 16, data: '"15133 | US | arin | 2007-03-19 | EDGECAST, US"' });
      }
      if (name === '34.216.184.93.zen.spamhaus.org' && type === 'A') {
        answers.push({ type: 1, data: '127.255.255.254' });
      }
      if (name === 'webtarget.test' && type === 'A') {
        answers.push({ type: 1, data: '127.0.0.1' });
      }
      if (name === 'ssrf-private.test' && type === 'A') {
        answers.push({ type: 1, data: '169.254.169.254' });
      }
      if (name === 'mailinator.com' && type === 'MX') {
        answers.push({ type: 15, data: '10 mxa.mailinator.com.' });
      }

      res.writeHead(200, { 'Content-Type': 'application/dns-json' });
      res.end(JSON.stringify({ Status: 0, Answer: answers }));
      return;
    }

    // 2. Mock IANA RDAP bootstrap JSONs
    if (pathname === '/rdap-bootstrap/dns.json') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ services: [[['test'], [`${baseUrl}/rdap-srv/`]]] }));
      return;
    }
    if (pathname === '/rdap-bootstrap/ipv4.json' || pathname === '/rdap-bootstrap/ipv6.json') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ services: [[['93.0.0.0/8'], [`${baseUrl}/rdap-srv/`]]] }));
      return;
    }
    if (pathname === '/rdap-bootstrap/asn.json') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ services: [[['15000-16000'], [`${baseUrl}/rdap-srv/`]]] }));
      return;
    }

    // 3. Mock RDAP server
    if (pathname === '/rdap-srv/domain/example.test') {
      res.writeHead(200, { 'Content-Type': 'application/rdap+json' });
      res.end(
        JSON.stringify({
          ldhName: 'example.test',
          status: ['client transfer prohibited'],
          events: [
            { eventAction: 'registration', eventDate: '2018-05-01T00:00:00Z' },
            { eventAction: 'expiration', eventDate: '2029-05-01T00:00:00Z' }
          ],
          nameservers: [{ ldhName: 'ns1.example.test' }, { ldhName: 'ns2.example.test' }],
          secureDNS: { delegationSigned: true },
          entities: [
            {
              handle: '146',
              roles: ['registrar'],
              vcardArray: ['vcard', [['fn', {}, 'text', 'Example Registrar LLC']]],
              entities: [{ roles: ['abuse'], vcardArray: ['vcard', [['email', {}, 'text', 'abuse@registrar.test']]] }]
            },
            {
              roles: ['registrant'],
              vcardArray: [
                'vcard',
                [
                  ['org', {}, 'text', 'Acme Security Labs'],
                  ['adr', { cc: 'ID' }, 'text', ['', '', '', '', '', '', 'ID']]
                ]
              ]
            }
          ]
        })
      );
      return;
    }
    if (pathname === '/rdap-srv/domain/whois-fallback.legacy') {
      res.writeHead(501, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'Not implemented for TLD' }));
      return;
    }
    if (pathname === '/rdap-srv/ip/93.184.216.34') {
      res.writeHead(200, { 'Content-Type': 'application/rdap+json' });
      res.end(
        JSON.stringify({
          handle: 'NET-93-184-216-0-1',
          name: 'EDGECAST-NETBLK',
          type: 'DIRECT ALLOCATION',
          country: 'US',
          startAddress: '93.184.216.0',
          endAddress: '93.184.216.255',
          cidr0_cidrs: [{ v4prefix: '93.184.216.0', length: 24 }],
          status: ['active'],
          entities: [
            { roles: ['registrant'], vcardArray: ['vcard', [['org', {}, 'text', 'Acme Security Labs']]] },
            { roles: ['abuse'], vcardArray: ['vcard', [['email', {}, 'text', 'noc@edgecast.test']]] }
          ]
        })
      );
      return;
    }
    if (pathname === '/rdap-srv/autnum/15133') {
      res.writeHead(200, { 'Content-Type': 'application/rdap+json' });
      res.end(
        JSON.stringify({
          handle: 'AS15133',
          name: 'EDGECAST',
          country: 'US',
          status: ['active']
        })
      );
      return;
    }

    // 4. Mock crt.sh
    if (pathname === '/crtsh/') {
      const q = url.searchParams.get('q');
      const org = url.searchParams.get('O');
      res.writeHead(200, { 'Content-Type': 'application/json' });
      if (org) {
        res.end(
          JSON.stringify([
            {
              issuer_name: 'C=US, O=DigiCert Inc, CN=DigiCert Global G2 TLS RSA SHA256 2020 CA1',
              common_name: 'portal.acme-corp.test',
              name_value: 'portal.acme-corp.test\nstatus.acme-corp.test',
              not_before: '2025-01-01T00:00:00',
              not_after: '2027-01-01T00:00:00'
            }
          ])
        );
        return;
      }
      if (q === '%.example.test') {
        res.end(
          JSON.stringify([
            {
              issuer_name: "C=US, O=Let's Encrypt, CN=R10",
              common_name: 'api.example.test',
              name_value: 'api.example.test\n*.example.test\napp.sister-domain.test',
              not_before: '2025-06-01T00:00:00',
              not_after: '2027-06-01T00:00:00'
            }
          ])
        );
        return;
      }
      res.end('[]');
      return;
    }

    // 5. Mock Gravatar, OpenPGP, GitHub
    if (pathname.startsWith('/gravatar/') && pathname.endsWith('.json')) {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ entry: [{ displayName: 'Alice Security', profileUrl: 'https://gravatar.com/alicesec' }] }));
      return;
    }
    if (pathname.startsWith('/openpgp/vks/v1/by-email/')) {
      res.writeHead(200);
      res.end();
      return;
    }
    if (pathname === '/github/search/users') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ items: [{ login: 'alicesec', html_url: 'https://github.com/alicesec' }] }));
      return;
    }
    if (pathname === '/github/users/octodev') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(
        JSON.stringify({ login: 'octodev', name: 'Octo Dev', bio: 'Open Source Maintainer', html_url: 'https://github.com/octodev' })
      );
      return;
    }
    if (pathname === '/npm/-/v1/search') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ total: url.searchParams.get('text') === 'maintainer:no-packages' ? 0 : 3, objects: [] }));
      return;
    }
    if (pathname === '/hn/v0/user/octodev.json') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end('null');
      return;
    }

    // 6. Mock Web target for web_tls_profile
    if (pathname === '/robots.txt') {
      res.writeHead(200, { 'Content-Type': 'text/plain' });
      res.end('User-agent: *\nDisallow: /admin\nSitemap: https://example.test/sitemap.xml\n');
      return;
    }
    if (pathname === '/.well-known/security.txt') {
      res.writeHead(200, { 'Content-Type': 'text/plain' });
      res.end('Contact: mailto:security@example.test\nExpires: 2027-12-31T23:59:59Z\n');
      return;
    }
    if (pathname === '/web-home') {
      res.writeHead(200, {
        'Content-Type': 'text/html; charset=utf-8',
        'Strict-Transport-Security': 'max-age=31536000',
        'Content-Security-Policy': "default-src 'self'",
        'X-Content-Type-Options': 'nosniff',
        'X-Frame-Options': 'DENY',
        'Referrer-Policy': 'no-referrer',
        'Permissions-Policy': 'camera=()',
        'Cross-Origin-Opener-Policy': 'same-origin',
        Server: 'nginx/1.26',
        'CF-Ray': '99999-SIN'
      });
      res.end(
        '<!doctype html><html><head><title>Example Security Portal</title><meta name="generator" content="Astro v4"></head><body>Hello</body></html>'
      );
      return;
    }
    if (pathname === '/redirect-ssrf') {
      res.writeHead(302, { Location: 'http://169.254.169.254/latest/meta-data/' });
      res.end();
      return;
    }

    res.writeHead(404, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: 'Not found', path: pathname }));
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  baseUrl = `http://127.0.0.1:${port}`;
  return {
    baseUrl,
    port,
    close: () =>
      new Promise((resolve) => {
        if (typeof server.closeAllConnections === 'function') server.closeAllConnections();
        server.close(resolve);
      })
  };
}

async function startMockWhoisServer() {
  const server = net.createServer((socket) => {
    socket.on('data', (chunk) => {
      const query = chunk.toString('utf8').trim();
      if (query === 'whois-fallback.legacy') {
        socket.end(
          [
            'Domain Name: WHOIS-FALLBACK.LEGACY',
            'Registrar: Legacy NIC Registrar',
            'Creation Date: 2019-03-10T00:00:00Z',
            'Registry Expiry Date: 2028-03-10T00:00:00Z',
            'Name Server: ns1.legacy.test',
            'DNSSEC: unsigned'
          ].join('\r\n') + '\r\n'
        );
      } else {
        socket.end('No match for domain.\r\n');
      }
    });
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  return {
    host: '127.0.0.1',
    port,
    close: () => new Promise((resolve) => server.close(resolve))
  };
}

async function withMcpClient(envOverrides, run) {
  const baseEnv = Object.fromEntries(Object.entries(process.env).filter(([, v]) => typeof v === 'string'));
  const transport = new StdioClientTransport({
    command: process.execPath,
    args: [SERVER_PATH],
    env: { ...baseEnv, ...envOverrides },
    stderr: 'pipe'
  });
  const client = new Client({ name: 'mcp-osint-test-client', version: '1.0.0' });
  await client.connect(transport);
  try {
    return await run(client);
  } finally {
    await client.close();
  }
}

function parseToolJson(result) {
  assert.equal(result.isError, undefined, `Expected success, got error: ${result.content?.[0]?.text}`);
  assert.equal(result.content?.[0]?.type, 'text');
  return JSON.parse(result.content[0].text);
}

test('CLI supports --version and --help without starting stdio', () => {
  const ver = execFileSync(process.execPath, [SERVER_PATH, '--version'], { encoding: 'utf8' }).trim();
  assert.equal(ver, PACKAGE_JSON.version);

  const help = execFileSync(process.execPath, [SERVER_PATH, '--help'], { encoding: 'utf8' });
  assert.match(help, /zero-API-key/i);
  assert.match(help, /osint_investigate/);
});

test('MCP HTTP connections remain pinned to validated addresses during DNS rebinding', async () => {
  let requests = 0;
  const server = http.createServer((_req, res) => {
    requests++;
    res.end('unexpected loopback response');
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const preload = path.join(__dirname, 'rebinding-preload.cjs');
  const transport = new StdioClientTransport({
    command: process.execPath,
    args: ['--require', preload, SERVER_PATH],
    env: { ...process.env, MCP_OSINT_TIMEOUT_MS: '1500' },
    stderr: 'pipe'
  });
  const client = new Client({ name: 'mcp-osint-rebinding-test', version: '1.0.0' });
  try {
    await client.connect(transport);
    const result = parseToolJson(
      await client.callTool({
        name: 'web_tls_profile',
        arguments: {
          target: `http://rebind.test:${server.address().port}/`,
          includeRobotsAndSecurityTxt: false
        }
      })
    );
    assert.equal(requests, 0);
    assert.deepEqual(result.resolvedIps, ['93.184.216.34']);
    assert.equal(result.http, null);
    assert.ok(result.httpError);
  } finally {
    await client.close();
    await new Promise((resolve) => server.close(resolve));
  }
});

test('MCP stdio server lists all 9 read-only tools and runs every tool end-to-end offline', async () => {
  const hub = await startMockHttpHub();
  const whois = await startMockWhoisServer();

  try {
    const env = {
      MCP_OSINT_TIMEOUT_MS: '1500',
      MCP_OSINT_DOH_URL: `${hub.baseUrl}/doh`,
      MCP_OSINT_RDAP_BOOTSTRAP_URL: `${hub.baseUrl}/rdap-bootstrap`,
      MCP_OSINT_RDAP_FALLBACK_URL: `${hub.baseUrl}/rdap-srv`,
      MCP_OSINT_CRTSH_URL: `${hub.baseUrl}/crtsh`,
      MCP_OSINT_GRAVATAR_URL: `${hub.baseUrl}/gravatar`,
      MCP_OSINT_OPENPGP_URL: `${hub.baseUrl}/openpgp`,
      MCP_OSINT_GITHUB_API_URL: `${hub.baseUrl}/github`,
      MCP_OSINT_WHOIS_HOST: whois.host,
      MCP_OSINT_WHOIS_PORT: String(whois.port),
      MCP_OSINT_PLATFORM_OVERRIDES: JSON.stringify({
        github: `${hub.baseUrl}/github`,
        npm: `${hub.baseUrl}/npm`,
        hackernews: `${hub.baseUrl}/hn`
      })
    };

    await withMcpClient(env, async (client) => {
      // Tool discovery
      const { tools } = await client.listTools();
      const names = tools.map((t) => t.name).sort();
      assert.deepEqual(names, [
        'cert_transparency_search',
        'dns_email_posture',
        'domain_registration',
        'email_passive_check',
        'ip_asn_intel',
        'osint_investigate',
        'reverse_domain_pivot',
        'username_search',
        'web_tls_profile'
      ]);
      for (const tool of tools) {
        assert.equal(tool.annotations?.readOnlyHint, true, `Tool ${tool.name} should declare readOnlyHint=true`);
        assert.equal(tool.annotations?.destructiveHint, false, `Tool ${tool.name} should declare destructiveHint=false`);
      }

      // 1. domain_registration (RDAP)
      const reg = parseToolJson(await client.callTool({ name: 'domain_registration', arguments: { domain: 'example.test' } }));
      assert.equal(reg.source, 'rdap');
      assert.equal(reg.registrar, 'Example Registrar LLC');
      assert.equal(reg.organization, 'Acme Security Labs');
      assert.equal(reg.dnssecSigned, true);

      // 2. dns_email_posture
      const dns = parseToolJson(
        await client.callTool({ name: 'dns_email_posture', arguments: { domain: 'example.test', dkimSelectors: ['google'] } })
      );
      assert.deepEqual(dns.records.a, ['93.184.216.34']);
      assert.equal(dns.emailSecurity.grade, 'A');
      assert.equal(dns.emailSecurity.dmarc.policy, 'reject');
      assert.equal(dns.emailSecurity.dkim[0].present, true);
      assert.ok(dns.mailProviders.includes('Google Workspace / Gmail'));

      // 3. cert_transparency_search
      const ct = parseToolJson(
        await client.callTool({ name: 'cert_transparency_search', arguments: { query: 'example.test', resolveActive: true } })
      );
      assert.equal(ct.uniqueHostnamesCount, 3);
      assert.ok(ct.hosts.some((h) => h.hostname === 'api.example.test' && h.active === true));
      assert.ok(ct.relatedApexDomains.includes('sister-domain.test'));

      // 4. web_tls_profile SSRF guard must block private/metadata IP by default!
      const ssrfBlocked = await client.callTool({
        name: 'web_tls_profile',
        arguments: { target: 'http://169.254.169.254/latest/meta-data/' }
      });
      assert.equal(ssrfBlocked.isError, true);
      assert.match(ssrfBlocked.content[0].text, /SSRF guard blocked/);

      const dnsSsrfBlocked = await client.callTool({
        name: 'web_tls_profile',
        arguments: { target: 'https://ssrf-private.test' }
      });
      assert.equal(dnsSsrfBlocked.isError, true);
      assert.match(dnsSsrfBlocked.content[0].text, /SSRF guard blocked.*169\.254\.169\.254/);

      // 5. ip_asn_intel (IP + ASN + DNSBL open-resolver handling)
      const ipIntel = parseToolJson(
        await client.callTool({ name: 'ip_asn_intel', arguments: { target: '93.184.216.34', includeDnsbl: true } })
      );
      assert.equal(ipIntel.asn.number, 15133);
      assert.equal(ipIntel.asn.name, 'EDGECAST, US');
      assert.equal(ipIntel.rdap.organization, 'Acme Security Labs');
      assert.deepEqual(ipIntel.reverseDns, ['edge.example-cdn.test']);
      assert.equal(ipIntel.dnsbl.find((d) => d.zone === 'zen.spamhaus.org').status, 'resolver_blocked');

      const asnIntel = parseToolJson(await client.callTool({ name: 'ip_asn_intel', arguments: { target: 'AS15133' } }));
      assert.equal(asnIntel.queryType, 'asn');
      assert.equal(asnIntel.asn.number, 15133);

      // 6. email_passive_check
      const email = parseToolJson(await client.callTool({ name: 'email_passive_check', arguments: { email: 'alice+audit@example.test' } }));
      assert.equal(email.isDisposable, false);
      assert.equal(email.deliverableDomain, true);
      assert.equal(email.gravatar.profileFound, true);
      assert.equal(email.openpgp.keyserverFound, true);
      assert.equal(email.github.matches[0].login, 'alicesec');

      const disp = parseToolJson(
        await client.callTool({ name: 'email_passive_check', arguments: { email: 'test@mailinator.com', includePublicProfiles: false } })
      );
      assert.equal(disp.isDisposable, true);

      // 7. username_search
      const uname = parseToolJson(
        await client.callTool({
          name: 'username_search',
          arguments: { username: '@octodev', platforms: ['github', 'npm', 'hackernews'] }
        })
      );
      assert.equal(uname.checkedCount, 3);
      assert.equal(uname.foundCount, 2);
      assert.equal(uname.notFoundCount, 1);
      assert.ok(uname.found.some((p) => p.platform === 'github' && p.displayName === 'Octo Dev'));
      const npmNoPackages = parseToolJson(
        await client.callTool({ name: 'username_search', arguments: { username: 'no-packages', platforms: ['npm'] } })
      );
      assert.equal(npmNoPackages.results[0].status, 'unknown');

      // 8. reverse_domain_pivot (keyless org + SAN + SPF + PTR correlation)
      const pivot = parseToolJson(await client.callTool({ name: 'reverse_domain_pivot', arguments: { query: 'example.test' } }));
      const relatedNames = pivot.relatedDomains.map((d) => d.domain);
      assert.ok(relatedNames.includes('sister-domain.test'));
      assert.ok(relatedNames.includes('acme-corp.test'));
      assert.ok(relatedNames.includes('mailpartner.test'));
      assert.ok(relatedNames.includes('example-cdn.test'));

      // 9. osint_investigate (entity-relationship pivot graph)
      const inv = parseToolJson(
        await client.callTool({
          name: 'osint_investigate',
          arguments: { target: 'example.test', includeWebTls: false, includeCertTransparency: true }
        })
      );
      assert.equal(inv.targetType, 'domain');
      assert.ok(inv.pivotGraph.nodes.some((n) => n.type === 'registrar' && n.label === 'Example Registrar LLC'));
      assert.ok(inv.pivotGraph.nodes.some((n) => n.type === 'asn' && n.label.includes('AS15133')));
      assert.ok(inv.pivotGraph.edges.some((e) => e.relation === 'RESOLVES_TO'));
      assert.ok(inv.suggestedPivots.length > 0);
    });

    await withMcpClient({ ...env, MCP_OSINT_DOH_URL: `${hub.baseUrl}/doh-servfail` }, async (client) => {
      const failed = parseToolJson(await client.callTool({ name: 'ip_asn_intel', arguments: { target: '1.1.1.1', includeDnsbl: true } }));
      assert.equal(failed.dnsbl.length, 3);
      assert.ok(failed.dnsbl.every((result) => result.status === 'error' && /DNS status 2/.test(result.note)));
    });

    // Separate session with local-test private network override to verify WHOIS fallback and HTTP web_tls_profile end-to-end
    await withMcpClient({ ...env, MCP_OSINT_ALLOW_PRIVATE_TARGETS: '1' }, async (client) => {
      const whoisRes = parseToolJson(
        await client.callTool({ name: 'domain_registration', arguments: { domain: 'whois-fallback.legacy' } })
      );
      assert.equal(whoisRes.source, 'whois');
      assert.equal(whoisRes.registrar, 'Legacy NIC Registrar');
      assert.deepEqual(whoisRes.nameservers, ['ns1.legacy.test']);

      const webRes = parseToolJson(await client.callTool({ name: 'web_tls_profile', arguments: { target: `${hub.baseUrl}/web-home` } }));
      assert.equal(webRes.http.status, 200);
      assert.equal(webRes.http.title, 'Example Security Portal');
      assert.equal(webRes.http.metaGenerator, 'Astro v4');
      assert.equal(webRes.http.securityHeaders.grade, 'A');
      assert.ok(webRes.http.technologies.some((t) => t.name === 'Cloudflare'));
      assert.ok(webRes.http.technologies.some((t) => t.name === 'Nginx'));
      assert.equal(webRes.robotsTxt.present, true);
      assert.equal(webRes.securityTxt.present, true);
      assert.deepEqual(webRes.securityTxt.contacts, ['mailto:security@example.test']);
    });
  } finally {
    await hub.close();
    await whois.close();
  }
});
