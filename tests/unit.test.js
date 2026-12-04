/** Offline unit tests for mcp-osint parsers, SSRF guards, validators, and library helpers. */

const assert = require('node:assert/strict');
const { describe, it } = require('node:test');

const lib = require('../dist/library.js');

describe('Input normalizers & validators', () => {
  it('normalizes domains from URLs, uppercase, ports, and trailing dots', () => {
    assert.equal(lib.normalizeDomain('HTTPS://Example.COM:443/path?x=1'), 'example.com');
    assert.equal(lib.normalizeDomain('sub.Example.Org.'), 'sub.example.org');
    assert.equal(lib.normalizeDomain('user@Example.NET'), 'example.net');
    assert.throws(() => lib.normalizeDomain('127.0.0.1'), /IP address/);
    assert.throws(() => lib.normalizeDomain('not_a_domain'), /Invalid domain/);
    assert.throws(() => lib.normalizeDomain(''), /must not be empty/);
  });

  it('normalizes URLs and rejects unsafe schemes or embedded credentials', () => {
    const parsed = lib.normalizeHostOrUrl('example.com');
    assert.equal(parsed.protocol, 'https:');
    assert.equal(parsed.hostname, 'example.com');
    assert.equal(parsed.port, 443);

    assert.throws(() => lib.normalizeHostOrUrl('file:///etc/passwd'), /Unsupported protocol/);
    assert.throws(() => lib.normalizeHostOrUrl('gopher://127.0.0.1:70/'), /Unsupported protocol/);
    assert.throws(() => lib.normalizeHostOrUrl('https://user:pass@example.com'), /embedded credentials/);
  });

  it('normalizes IP, ASN, email, and username inputs', () => {
    assert.deepEqual(lib.normalizeIp('1.1.1.1'), { ip: '1.1.1.1', version: 4 });
    assert.deepEqual(lib.normalizeIp('[2606:4700:4700::1111]'), { ip: '2606:4700:4700::1111', version: 6 });
    assert.throws(() => lib.normalizeIp('999.999.1.1'), /Invalid IPv4 or IPv6/);

    assert.equal(lib.normalizeAsn('AS13335'), 13335);
    assert.equal(lib.normalizeAsn('15169'), 15169);
    assert.throws(() => lib.normalizeAsn('AS0'), /out of valid/);

    const email = lib.normalizeEmail('Jane.Doe+news@Gmail.com');
    assert.equal(email.domain, 'gmail.com');
    assert.equal(email.hasPlusTag, true);
    assert.equal(email.plusTag, 'news');
    assert.equal(email.canonicalEmail, 'janedoe@gmail.com');
    assert.throws(() => lib.normalizeEmail('bad-email'), /Invalid email/);

    assert.equal(lib.normalizeUsername('@octo_cat-1'), 'octo_cat-1');
    assert.throws(() => lib.normalizeUsername('../admin'), /Invalid username/);
    assert.throws(() => lib.normalizeUsername('user/slash'), /Invalid username/);
  });

  it('encodes Z-Base-32 accurately for OpenPGP WKD', () => {
    // Known test vector from RFC draft-koch-openpgp-webkey-service: SHA-1("joe.doe") -> iy9q119eutrkn8s1mk4r39qejnbu3n5q
    const crypto = require('node:crypto');
    const digest = crypto.createHash('sha1').update('joe.doe').digest();
    assert.equal(lib.encodeZBase32(digest), 'iy9q119eutrkn8s1mk4r39qejnbu3n5q');
  });
});

describe('SSRF IP & hostname guards', () => {
  it('blocks private, loopback, link-local, metadata, CGNAT, and documentation IPv4 ranges', () => {
    const blocked = [
      '0.0.0.0',
      '10.0.0.1',
      '100.64.0.1',
      '127.0.0.1',
      '169.254.169.254',
      '172.16.0.1',
      '172.31.255.254',
      '192.0.2.1',
      '192.168.1.1',
      '198.18.0.1',
      '224.0.0.1',
      '255.255.255.255'
    ];
    for (const ip of blocked) {
      assert.equal(lib.isPublicIp(ip), false, `Expected ${ip} to be blocked`);
    }

    const allowed = ['1.1.1.1', '8.8.8.8', '93.184.216.34', '172.32.0.1', '100.128.0.1'];
    for (const ip of allowed) {
      assert.equal(lib.isPublicIp(ip), true, `Expected ${ip} to be public`);
    }
  });

  it('blocks private IPv6, loopback, ULA, link-local, NAT64, and IPv4-mapped loopback', () => {
    const blocked = [
      '::',
      '::1',
      'fc00::1',
      'fd12:3456:789a::1',
      'fe80::1',
      'ff02::1',
      '2001:db8::1',
      '::ffff:127.0.0.1',
      '::ffff:169.254.169.254',
      '::ffff:7f00:1',
      '64:ff9b::127.0.0.1',
      '64:ff9b::8.8.8.8'
    ];
    for (const ip of blocked) {
      assert.equal(lib.isPublicIp(ip), false, `Expected ${ip} to be blocked`);
    }

    assert.equal(lib.isPublicIp('2606:4700:4700::1111'), true);
    assert.equal(lib.isPublicIp('2001:4860:4860::8888'), true);
  });

  it('blocks private hostnames and DNS-resolved private IPs', async () => {
    const runtime = lib.createRuntime({
      allowPrivateNetworks: false,
      dns: {
        resolve4: async () => ['169.254.169.254'],
        resolve6: async () => [],
        resolveCname: async () => [],
        resolveMx: async () => [],
        resolveNs: async () => [],
        resolveTxt: async () => [],
        resolveSoa: async () => null,
        resolveCaa: async () => [],
        resolvePtr: async () => []
      }
    });

    await assert.rejects(() => lib.assertPublicTarget('localhost', runtime), /SSRF guard/);
    await assert.rejects(() => lib.assertPublicTarget('metadata.internal', runtime), /SSRF guard/);
    await assert.rejects(() => lib.assertPublicTarget('evil.example.com', runtime), /SSRF guard.*169\.254\.169\.254/);
  });

  it('blocks HTTP redirects pointing to cloud metadata or private IPs', async () => {
    const runtime = lib.createRuntime({
      allowPrivateNetworks: false,
      dns: {
        resolve4: async (host) => (host === 'public.example' ? ['93.184.216.34'] : []),
        resolve6: async () => [],
        resolveCname: async () => [],
        resolveMx: async () => [],
        resolveNs: async () => [],
        resolveTxt: async () => [],
        resolveSoa: async () => null,
        resolveCaa: async () => [],
        resolvePtr: async () => []
      },
      fetch: async () =>
        new Response(null, {
          status: 302,
          headers: { location: 'http://169.254.169.254/latest/meta-data/' }
        })
    });

    await assert.rejects(
      () => lib.safeFetch('https://public.example/start', { enforcePublicTarget: true }, runtime),
      /SSRF guard blocked.*169\.254\.169\.254/
    );
  });

  it('reverses IPv4 and IPv6 addresses correctly for PTR/Cymru DNS queries', () => {
    assert.equal(lib.reverseIpForDns('8.8.4.4'), '4.4.8.8');
    assert.equal(lib.reverseIpForDns('2001:4860:4860::8888'), '8.8.8.8.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.6.8.4.0.6.8.4.1.0.0.2');
  });
});

describe('Resolver and username error handling', () => {
  it('distinguishes DNS failure from NXDOMAIN and a successful empty answer', async () => {
    for (const [status, expectedError] of [
      [2, true],
      [5, true],
      [3, false],
      [0, false]
    ]) {
      const runtime = lib.createRuntime({
        endpoints: { dohUrl: 'https://resolver.example/dns-query' },
        fetch: async () => new Response(JSON.stringify({ Status: status }), { status: 200 })
      });
      const query = lib.getDnsResolver(runtime).resolve4('example.com');
      if (expectedError) await assert.rejects(query, new RegExp(`DNS status ${status}`));
      else assert.deepEqual(await query, []);
    }
  });

  it('does not infer that an npm account is absent from an empty package search', async () => {
    for (const [total, expected] of [
      [0, 'unknown'],
      [1, 'found']
    ]) {
      const result = await lib.searchUsername(
        'example',
        { platforms: ['npm'] },
        {
          fetch: async () => new Response(JSON.stringify({ total }), { status: 200 })
        }
      );
      assert.equal(result.results[0].status, expected);
      if (total === 0) assert.match(result.results[0].note, /account existence cannot be determined/i);
    }
  });
});

describe('WHOIS referral connection safety', () => {
  it('connects each referral to its validated address while reporting the original names', async () => {
    const net = require('node:net');
    const { EventEmitter } = require('node:events');
    const original = net.createConnection;
    const connections = [];
    net.createConnection = ({ host }) => {
      connections.push(host);
      const socket = new EventEmitter();
      socket.setTimeout = () => socket;
      socket.destroy = () => socket;
      socket.write = () => {
        const text = host === '93.184.216.34' ? 'refer: referral.example\n' : 'Registrar: Test Registrar\n';
        process.nextTick(() => {
          socket.emit('data', Buffer.from(text));
          socket.emit('end');
        });
        return true;
      };
      process.nextTick(() => socket.emit('connect'));
      return socket;
    };
    try {
      const runtime = {
        endpoints: {
          whoisDefaultHost: 'whois.example',
          rdapBootstrapBaseUrl: 'https://bootstrap.test',
          rdapFallbackBaseUrl: 'https://rdap.test'
        },
        fetch: async (url) =>
          String(url).includes('dns.json')
            ? new Response(JSON.stringify({ services: [] }), { status: 200 })
            : new Response('', { status: 500 }),
        dns: {
          resolve4: async (host) => (host === 'whois.example' ? ['93.184.216.34'] : ['8.8.8.8']),
          resolve6: async () => []
        }
      };
      lib.clearRdapBootstrapCache();
      const result = await lib.lookupDomainRegistration('example.test', {}, runtime);
      assert.deepEqual(connections, ['93.184.216.34', '8.8.8.8']);
      assert.deepEqual(result.whoisServers, ['whois.example', 'referral.example']);
      assert.equal(result.registrar, 'Test Registrar');
    } finally {
      net.createConnection = original;
      lib.clearRdapBootstrapCache();
    }
  });
});

describe('Protocol & security parsers', () => {
  it('parses SPF records, detects >10 lookup RFC 7208 violations and multiple records', () => {
    const good = lib.parseSpfRecord(['v=spf1 include:_spf.google.com include:spf.protection.outlook.com -all']);
    assert.equal(good.present, true);
    assert.equal(good.policy, 'hardfail (-all)');
    assert.deepEqual(good.includes, ['_spf.google.com', 'spf.protection.outlook.com']);
    assert.equal(good.estimatedDnsLookups, 2);
    assert.equal(good.exceedsRfc7208Limit, false);
    assert.equal(good.warnings.length, 0);

    const broken = lib.parseSpfRecord([
      'v=spf1 include:a.com include:b.com include:c.com include:d.com include:e.com include:f.com include:g.com include:h.com include:i.com include:j.com mx ptr +all',
      'v=spf1 -all'
    ]);
    assert.equal(broken.multipleRecords, true);
    assert.equal(broken.exceedsRfc7208Limit, true);
    assert.equal(broken.policy, 'pass-all (+all)');
    assert.ok(broken.warnings.some((w) => w.includes('Multiple SPF')));
    assert.ok(broken.warnings.some((w) => w.includes('RFC 7208')));
  });

  it('parses DMARC records accurately', () => {
    const dmarc = lib.parseDmarcRecord(['v=DMARC1; p=reject; sp=quarantine; pct=100; adkim=s; aspf=r; rua=mailto:dmarc@example.com']);
    assert.equal(dmarc.present, true);
    assert.equal(dmarc.policy, 'reject');
    assert.equal(dmarc.subdomainPolicy, 'quarantine');
    assert.equal(dmarc.percentage, 100);
    assert.equal(dmarc.adkim, 's');
    assert.deepEqual(dmarc.rua, ['mailto:dmarc@example.com']);
    assert.equal(dmarc.warnings.length, 0);
  });

  it('parses RDAP domain responses including redaction & registrar metadata', () => {
    const res = lib.parseRdapDomainResponse('example.com', 'com', 'https://rdap.verisign.com/com/v1/domain/example.com', {
      status: ['client delete prohibited', 'client transfer prohibited'],
      events: [
        { eventAction: 'registration', eventDate: '1995-08-14T04:00:00Z' },
        { eventAction: 'expiration', eventDate: '2030-08-13T04:00:00Z' }
      ],
      nameservers: [{ ldhName: 'A.IANA-SERVERS.NET' }, { ldhName: 'B.IANA-SERVERS.NET' }],
      secureDNS: { delegationSigned: true },
      entities: [
        {
          handle: '376',
          roles: ['registrar'],
          vcardArray: ['vcard', [['fn', {}, 'text', 'RESERVED-Internet Assigned Numbers Authority']]],
          entities: [{ roles: ['abuse'], vcardArray: ['vcard', [['email', {}, 'text', 'abuse@iana.org']]] }]
        }
      ],
      notices: [{ title: 'Status Codes' }]
    });

    assert.equal(res.registered, true);
    assert.equal(res.registrarIanaId, '376');
    assert.equal(res.dnssecSigned, true);
    assert.equal(res.abuseContactEmail, 'abuse@iana.org');
    assert.equal(res.privacyRedacted, true);
    assert.deepEqual(res.nameservers, ['a.iana-servers.net', 'b.iana-servers.net']);
    assert.ok(res.domainAgeDays > 1000);
  });

  it('parses WHOIS plain-text responses cleanly', () => {
    const raw = [
      'Domain Name: EXAMPLE.ID',
      'Registrar: PANDI Example Registrar',
      'Registrar IANA ID: 9999',
      'Creation Date: 2020-01-01T00:00:00Z',
      'Registry Expiry Date: 2028-01-01T00:00:00Z',
      'Registrant Organization: Redacted for Privacy',
      'Registrant Country: ID',
      'Domain Status: clientTransferProhibited https://icann.org/epp#clientTransferProhibited',
      'Name Server: NS1.EXAMPLE.ID',
      'Name Server: NS2.EXAMPLE.ID',
      'DNSSEC: unsigned'
    ].join('\n');

    const parsed = lib.parseWhoisText('example.id', 'id', raw, ['whois.iana.org', 'whois.id']);
    assert.equal(parsed.source, 'whois');
    assert.equal(parsed.registered, true);
    assert.equal(parsed.registrar, 'PANDI Example Registrar');
    assert.equal(parsed.country, 'ID');
    assert.equal(parsed.dnssecSigned, false);
    assert.equal(parsed.privacyRedacted, true);
    assert.deepEqual(parsed.nameservers, ['ns1.example.id', 'ns2.example.id']);
  });

  it('parses Team Cymru DNS ASN strings and classifies DNSBL open-resolver refusals', () => {
    const origin = lib.parseCymruOriginTxt('13335 | 1.1.1.0/24 | AU | apnic | 2011-08-11');
    assert.deepEqual(origin, {
      asn: 13335,
      bgpPrefix: '1.1.1.0/24',
      country: 'AU',
      registry: 'apnic',
      allocatedDate: '2011-08-11'
    });

    const asnInfo = lib.parseCymruAsnTxt('13335 | US | arin | 2010-07-14 | CLOUDFLARENET, US');
    assert.equal(asnInfo.name, 'CLOUDFLARENET, US');

    const refused = lib.classifyDnsblResponse('zen.spamhaus.org', ['127.255.255.254']);
    assert.equal(refused.status, 'resolver_blocked');

    const listed = lib.classifyDnsblResponse('bl.spamcop.net', ['127.0.0.2']);
    assert.equal(listed.status, 'listed');
  });

  it('evaluates HTTP security headers and detects web technologies', () => {
    const headers = {
      'strict-transport-security': 'max-age=63072000; includeSubDomains',
      'content-security-policy': "default-src 'self'; frame-ancestors 'none'",
      'x-content-type-options': 'nosniff',
      'referrer-policy': 'strict-origin-when-cross-origin',
      'permissions-policy': 'geolocation=()',
      'cross-origin-opener-policy': 'same-origin',
      'cf-ray': '123456-SIN',
      server: 'cloudflare',
      'x-powered-by': 'Next.js'
    };
    const sec = lib.evaluateSecurityHeaders(headers);
    assert.equal(sec.grade, 'A');
    assert.equal(sec.score, 100);
    assert.equal(sec.disclosures.server, 'cloudflare');

    const tech = lib.detectWebTechnologies(headers, '<script id="__NEXT_DATA__">{}</script>');
    assert.ok(tech.some((t) => t.name === 'Cloudflare'));
    assert.ok(tech.some((t) => t.name === 'Next.js'));
  });
});
