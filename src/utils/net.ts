import { Resolver } from 'node:dns/promises';
import net from 'node:net';
import { Agent } from 'undici';
import type { CaaRecord, MxRecord, OsintDnsResolver, OsintEndpoints, OsintRuntime, PartialOsintRuntime, SoaRecord } from '../types';
import { version } from '../version';

const DEFAULT_TIMEOUT_MS = 10_000;
const MIN_TIMEOUT_MS = 1_000;
const MAX_TIMEOUT_MS = 60_000;
const DEFAULT_MAX_BYTES = 512 * 1024;
const DEFAULT_MAX_REDIRECTS = 5;

const HOSTNAME_LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const USERNAME_RE = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$/;
const PRIVATE_HOST_SUFFIXES = ['.localhost', '.local', '.localdomain', '.internal', '.home.arpa'];

export function createRuntime(overrides?: PartialOsintRuntime): OsintRuntime {
  const envTimeout = Number(process.env.MCP_OSINT_TIMEOUT_MS ?? '');
  const resolvedTimeout = clampNumber(
    overrides?.timeoutMs ?? (Number.isFinite(envTimeout) && envTimeout > 0 ? envTimeout : DEFAULT_TIMEOUT_MS),
    MIN_TIMEOUT_MS,
    MAX_TIMEOUT_MS
  );

  let envPlatformOverrides: Record<string, string> | undefined;
  if (process.env.MCP_OSINT_PLATFORM_OVERRIDES) {
    try {
      const parsed = JSON.parse(process.env.MCP_OSINT_PLATFORM_OVERRIDES) as unknown;
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        envPlatformOverrides = Object.fromEntries(
          Object.entries(parsed as Record<string, unknown>).filter(([, v]) => typeof v === 'string') as Array<[string, string]>
        );
      }
    } catch {
      envPlatformOverrides = undefined;
    }
  }

  const endpoints: OsintEndpoints = {
    rdapBootstrapBaseUrl: stripTrailingSlash(
      overrides?.endpoints?.rdapBootstrapBaseUrl ?? process.env.MCP_OSINT_RDAP_BOOTSTRAP_URL ?? 'https://data.iana.org/rdap'
    ),
    rdapFallbackBaseUrl: stripTrailingSlash(
      overrides?.endpoints?.rdapFallbackBaseUrl ?? process.env.MCP_OSINT_RDAP_FALLBACK_URL ?? 'https://rdap.org'
    ),
    crtShBaseUrl: stripTrailingSlash(overrides?.endpoints?.crtShBaseUrl ?? process.env.MCP_OSINT_CRTSH_URL ?? 'https://crt.sh'),
    gravatarBaseUrl: stripTrailingSlash(
      overrides?.endpoints?.gravatarBaseUrl ?? process.env.MCP_OSINT_GRAVATAR_URL ?? 'https://gravatar.com'
    ),
    openpgpBaseUrl: stripTrailingSlash(
      overrides?.endpoints?.openpgpBaseUrl ?? process.env.MCP_OSINT_OPENPGP_URL ?? 'https://keys.openpgp.org'
    ),
    githubApiBaseUrl: stripTrailingSlash(
      overrides?.endpoints?.githubApiBaseUrl ?? process.env.MCP_OSINT_GITHUB_API_URL ?? 'https://api.github.com'
    ),
    whoisDefaultHost: overrides?.endpoints?.whoisDefaultHost ?? process.env.MCP_OSINT_WHOIS_HOST ?? 'whois.iana.org',
    whoisDefaultPort:
      overrides?.endpoints?.whoisDefaultPort ??
      (Number.isInteger(Number(process.env.MCP_OSINT_WHOIS_PORT)) && Number(process.env.MCP_OSINT_WHOIS_PORT) > 0
        ? Number(process.env.MCP_OSINT_WHOIS_PORT)
        : 43),
    dohUrl: overrides?.endpoints?.dohUrl ?? (process.env.MCP_OSINT_DOH_URL?.trim() || undefined),
    platformBaseUrlOverrides: overrides?.endpoints?.platformBaseUrlOverrides ?? envPlatformOverrides
  };

  return {
    timeoutMs: resolvedTimeout,
    userAgent:
      overrides?.userAgent ?? process.env.MCP_OSINT_USER_AGENT ?? `mcp-osint/${version} (+https://github.com/zororaka00/mcp-osint)`,
    allowPrivateNetworks: overrides?.allowPrivateNetworks ?? process.env.MCP_OSINT_ALLOW_PRIVATE_TARGETS === '1',
    fetch: overrides?.fetch ?? globalThis.fetch,
    dns: overrides?.dns,
    whoisQuery: overrides?.whoisQuery,
    tlsInspect: overrides?.tlsInspect,
    endpoints
  };
}

export function clampNumber(value: number, min: number, max: number): number {
  if (!Number.isFinite(value)) return min;
  return Math.max(min, Math.min(max, Math.floor(value)));
}

export function stripTrailingSlash(url: string): string {
  return url.replace(/\/+$/, '');
}

export function normalizeDomain(input: string): string {
  let raw = input.trim();
  if (!raw) throw new Error('Domain must not be empty.');

  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(raw)) {
    const parsed = new URL(raw);
    raw = parsed.hostname;
  } else {
    raw = raw.split(/[/?#]/, 1)[0] ?? raw;
    if (raw.includes('@')) {
      raw = raw.slice(raw.lastIndexOf('@') + 1);
    }
    raw = raw.replace(/:\d+$/, '');
  }

  raw = raw.replace(/^\.+|\.+$/g, '').toLowerCase();
  if (!raw) throw new Error(`Invalid domain: ${input}`);

  let asciiHost: string;
  try {
    asciiHost = new URL(`http://${raw}`).hostname.toLowerCase();
  } catch {
    throw new Error(`Invalid domain: ${input}`);
  }

  if (net.isIP(asciiHost) !== 0) {
    throw new Error(`Expected a domain name, received an IP address: ${asciiHost}`);
  }
  if (asciiHost.length > 253) {
    throw new Error(`Domain exceeds maximum DNS length (253): ${asciiHost}`);
  }
  const labels = asciiHost.split('.');
  if (labels.length < 2 || labels.some((label) => !HOSTNAME_LABEL_RE.test(label))) {
    throw new Error(`Invalid domain name: ${input}`);
  }
  return asciiHost;
}

export function normalizeHostOrUrl(input: string): { url: string; hostname: string; port: number; protocol: 'http:' | 'https:' } {
  const trimmed = input.trim();
  if (!trimmed) throw new Error('Target URL or hostname must not be empty.');

  const withScheme = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(trimmed) ? trimmed : `https://${trimmed}`;
  let parsed: URL;
  try {
    parsed = new URL(withScheme);
  } catch {
    throw new Error(`Invalid URL or hostname: ${input}`);
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error(`Unsupported protocol "${parsed.protocol}". Only http: and https: are allowed.`);
  }
  if (parsed.username || parsed.password) {
    throw new Error('URLs containing embedded credentials are not allowed.');
  }

  const hostname = parsed.hostname.replace(/^\[|\]$/g, '').toLowerCase();
  if (!hostname) throw new Error(`Missing hostname in target: ${input}`);

  const defaultPort = parsed.protocol === 'https:' ? 443 : 80;
  const port = parsed.port ? Number(parsed.port) : defaultPort;
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error(`Invalid port in target: ${input}`);
  }

  return {
    url: parsed.toString(),
    hostname,
    port,
    protocol: parsed.protocol
  };
}

export function normalizeIp(input: string): { ip: string; version: 4 | 6 } {
  const cleaned = input.trim().replace(/^\[|\]$/g, '');
  const family = net.isIP(cleaned);
  if (family !== 4 && family !== 6) {
    throw new Error(`Invalid IPv4 or IPv6 address: ${input}`);
  }
  return { ip: cleaned.toLowerCase(), version: family };
}

export function normalizeAsn(input: string | number): number {
  const raw = String(input).trim().replace(/^as/i, '');
  if (!/^\d{1,10}$/.test(raw)) {
    throw new Error(`Invalid ASN: ${input}`);
  }
  const num = Number(raw);
  if (!Number.isSafeInteger(num) || num < 1 || num > 4_294_967_295) {
    throw new Error(`ASN out of valid 32-bit range: ${input}`);
  }
  return num;
}

export function normalizeEmail(input: string): {
  email: string;
  localPart: string;
  domain: string;
  canonicalEmail: string;
  hasPlusTag: boolean;
  plusTag: string | null;
} {
  const trimmed = input.trim();
  const atIndex = trimmed.indexOf('@');
  if (atIndex <= 0 || atIndex !== trimmed.lastIndexOf('@') || atIndex === trimmed.length - 1) {
    throw new Error(`Invalid email address: ${input}`);
  }
  const localPart = trimmed.slice(0, atIndex);
  const rawDomain = trimmed.slice(atIndex + 1);
  if (localPart.length > 64 || /\s/.test(localPart) || /^\.|\.$|\.\./.test(localPart)) {
    throw new Error(`Invalid email local part: ${input}`);
  }
  const domain = normalizeDomain(rawDomain);
  const lowerLocal = localPart.toLowerCase();
  const plusIndex = lowerLocal.indexOf('+');
  const hasPlusTag = plusIndex > 0;
  const plusTag = hasPlusTag ? lowerLocal.slice(plusIndex + 1) : null;
  let canonicalLocal = hasPlusTag ? lowerLocal.slice(0, plusIndex) : lowerLocal;
  if (domain === 'gmail.com' || domain === 'googlemail.com') {
    canonicalLocal = canonicalLocal.replace(/\./g, '');
  }
  return {
    email: `${localPart}@${domain}`,
    localPart,
    domain,
    canonicalEmail: `${canonicalLocal}@${domain}`,
    hasPlusTag,
    plusTag
  };
}

export function normalizeUsername(input: string): string {
  const cleaned = input.trim().replace(/^@+/, '');
  if (!USERNAME_RE.test(cleaned) || cleaned.includes('..')) {
    throw new Error(`Invalid username "${input}". Use 1-64 characters matching [a-zA-Z0-9._-].`);
  }
  return cleaned;
}

function parseIpv4ToUint32(ip: string): number | null {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  let value = 0;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const n = Number(part);
    if (n < 0 || n > 255) return null;
    value = ((value << 8) | n) >>> 0;
  }
  return value;
}

function isIpv4InCidr(ipNum: number, base: string, prefixLen: number): boolean {
  const baseNum = parseIpv4ToUint32(base);
  if (baseNum === null) return false;
  const mask = prefixLen === 0 ? 0 : (~0 << (32 - prefixLen)) >>> 0;
  return (ipNum & mask) === (baseNum & mask);
}

const BLOCKED_IPV4_CIDRS: ReadonlyArray<[string, number, string]> = [
  ['0.0.0.0', 8, 'unspecified/this-network'],
  ['10.0.0.0', 8, 'RFC1918 private'],
  ['100.64.0.0', 10, 'CGNAT shared address space'],
  ['127.0.0.0', 8, 'loopback'],
  ['169.254.0.0', 16, 'link-local / cloud metadata'],
  ['172.16.0.0', 12, 'RFC1918 private'],
  ['192.0.0.0', 24, 'IETF protocol assignment'],
  ['192.0.2.0', 24, 'TEST-NET-1 documentation'],
  ['192.88.99.0', 24, 'deprecated 6to4 relay'],
  ['192.168.0.0', 16, 'RFC1918 private'],
  ['198.18.0.0', 15, 'benchmarking'],
  ['198.51.100.0', 24, 'TEST-NET-2 documentation'],
  ['203.0.113.0', 24, 'TEST-NET-3 documentation'],
  ['224.0.0.0', 4, 'multicast'],
  ['240.0.0.0', 4, 'reserved / broadcast']
];

export function expandIpv6Groups(ip: string): number[] | null {
  const cleaned = ip.split('%', 1)[0]?.toLowerCase() ?? '';
  if (net.isIPv6(cleaned) === false) return null;

  const hasIpv4Tail = cleaned.includes('.');
  let working = cleaned;
  if (hasIpv4Tail) {
    const lastColon = cleaned.lastIndexOf(':');
    const ipv4Part = cleaned.slice(lastColon + 1);
    const v4 = parseIpv4ToUint32(ipv4Part);
    if (v4 === null) return null;
    const hi = ((v4 >>> 16) & 0xffff).toString(16);
    const lo = (v4 & 0xffff).toString(16);
    working = `${cleaned.slice(0, lastColon + 1)}${hi}:${lo}`;
  }

  const halves = working.split('::');
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(':').filter(Boolean) : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(':').filter(Boolean) : [];
  const missing = 8 - (left.length + right.length);
  if (missing < 0 || (halves.length === 1 && missing !== 0)) return null;

  const all = [...left, ...Array<string>(missing).fill('0'), ...right];
  if (all.length !== 8) return null;
  const groups = all.map((part) => Number.parseInt(part, 16));
  if (groups.some((n) => !Number.isInteger(n) || n < 0 || n > 0xffff)) return null;
  return groups;
}

export function classifyIpScope(ip: string): { isPublic: boolean; reason: string } {
  const family = net.isIP(ip);
  if (family === 4) {
    const num = parseIpv4ToUint32(ip);
    if (num === null) return { isPublic: false, reason: 'invalid IPv4' };
    for (const [base, prefix, reason] of BLOCKED_IPV4_CIDRS) {
      if (isIpv4InCidr(num, base, prefix)) return { isPublic: false, reason };
    }
    return { isPublic: true, reason: 'public IPv4' };
  }
  if (family === 6) {
    const g = expandIpv6Groups(ip);
    if (!g) return { isPublic: false, reason: 'invalid IPv6' };

    const allZero = g.every((n) => n === 0);
    if (allZero) return { isPublic: false, reason: 'IPv6 unspecified (::)' };
    if (g[0] === 0 && g[1] === 0 && g[2] === 0 && g[3] === 0 && g[4] === 0 && g[5] === 0 && g[6] === 0 && g[7] === 1) {
      return { isPublic: false, reason: 'IPv6 loopback (::1)' };
    }
    const isV4Mapped = g[0] === 0 && g[1] === 0 && g[2] === 0 && g[3] === 0 && g[4] === 0 && g[5] === 0xffff;
    const isNat64 = g[0] === 0x0064 && g[1] === 0xff9b && g[2] === 0 && g[3] === 0 && g[4] === 0 && g[5] === 0;
    if (isV4Mapped || isNat64) {
      const embedded = `${(g[6] >> 8) & 0xff}.${g[6] & 0xff}.${(g[7] >> 8) & 0xff}.${g[7] & 0xff}`;
      const inner = classifyIpScope(embedded);
      return inner.isPublic ? { isPublic: !isNat64, reason: isNat64 ? 'NAT64 reserved prefix' : 'IPv4-mapped public' } : inner;
    }
    if ((g[0] & 0xfe00) === 0xfc00) return { isPublic: false, reason: 'IPv6 unique local (fc00::/7)' };
    if ((g[0] & 0xffc0) === 0xfe80) return { isPublic: false, reason: 'IPv6 link-local (fe80::/10)' };
    if ((g[0] & 0xffc0) === 0xfec0) return { isPublic: false, reason: 'IPv6 deprecated site-local (fec0::/10)' };
    if ((g[0] & 0xff00) === 0xff00) return { isPublic: false, reason: 'IPv6 multicast (ff00::/8)' };
    if (g[0] === 0x0100 && g[1] === 0 && g[2] === 0 && g[3] === 0) return { isPublic: false, reason: 'IPv6 discard-only (100::/64)' };
    if (g[0] === 0x2001 && g[1] === 0x0db8) return { isPublic: false, reason: 'IPv6 documentation (2001:db8::/32)' };
    return { isPublic: true, reason: 'public IPv6' };
  }
  return { isPublic: false, reason: 'not a valid IP address' };
}

export function isPublicIp(ip: string): boolean {
  return classifyIpScope(ip).isPublic;
}

export function reverseIpForDns(ip: string): string {
  const family = net.isIP(ip);
  if (family === 4) {
    return ip.split('.').reverse().join('.');
  }
  if (family === 6) {
    const groups = expandIpv6Groups(ip);
    if (!groups) throw new Error(`Invalid IPv6 address: ${ip}`);
    const hex = groups.map((g) => g.toString(16).padStart(4, '0')).join('');
    return hex.split('').reverse().join('.');
  }
  throw new Error(`Invalid IP address: ${ip}`);
}

export function isPrivateHostname(hostname: string): boolean {
  const lower = hostname.toLowerCase().replace(/\.$/, '');
  if (lower === 'localhost' || lower === 'localhost.localdomain') return true;
  return PRIVATE_HOST_SUFFIXES.some((suffix) => lower.endsWith(suffix));
}

export async function assertPublicTarget(hostname: string, runtime: OsintRuntime): Promise<string[]> {
  const cleanHost = hostname.replace(/^\[|\]$/g, '').toLowerCase();
  if (net.isIP(cleanHost) !== 0) {
    if (!runtime.allowPrivateNetworks) {
      const scope = classifyIpScope(cleanHost);
      if (!scope.isPublic) {
        throw new Error(`SSRF guard blocked non-public IP ${cleanHost} (${scope.reason}).`);
      }
    }
    return [cleanHost];
  }

  if (!runtime.allowPrivateNetworks && isPrivateHostname(cleanHost)) {
    throw new Error(`SSRF guard blocked private/local hostname "${cleanHost}".`);
  }

  const dns = getDnsResolver(runtime);
  const [v4, v6] = await Promise.all([dns.resolve4(cleanHost).catch(() => []), dns.resolve6(cleanHost).catch(() => [])]);
  const ips = [...v4, ...v6];
  if (ips.length === 0) {
    throw new Error(`Could not resolve DNS A/AAAA records for host "${cleanHost}".`);
  }

  if (!runtime.allowPrivateNetworks) {
    for (const ip of ips) {
      const scope = classifyIpScope(ip);
      if (!scope.isPublic) {
        throw new Error(`SSRF guard blocked host "${cleanHost}" because it resolved to non-public IP ${ip} (${scope.reason}).`);
      }
    }
  }
  return ips;
}

export interface SafeFetchOptions {
  method?: 'GET' | 'HEAD';
  headers?: Record<string, string>;
  maxBytes?: number;
  maxRedirects?: number;
  enforcePublicTarget?: boolean;
  timeoutMs?: number;
}

export interface SafeFetchResult {
  url: string;
  finalUrl: string;
  status: number;
  statusText: string;
  headers: Record<string, string>;
  body: string;
  truncated: boolean;
  redirects: Array<{ status: number; from: string; to: string }>;
}

export async function safeFetch(url: string, options: SafeFetchOptions, runtime: OsintRuntime): Promise<SafeFetchResult> {
  const method = options.method ?? 'GET';
  const maxBytes = options.maxBytes ?? DEFAULT_MAX_BYTES;
  const maxRedirects = options.maxRedirects ?? DEFAULT_MAX_REDIRECTS;
  const enforcePublic = options.enforcePublicTarget ?? true;
  const timeoutMs = options.timeoutMs ?? runtime.timeoutMs;
  const redirects: Array<{ status: number; from: string; to: string }> = [];

  let currentUrl = url;

  for (let hop = 0; hop <= maxRedirects; hop++) {
    const parsed = new URL(currentUrl);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      throw new Error(`Blocked unsupported redirect/request protocol "${parsed.protocol}".`);
    }
    const allowedIps = enforcePublic ? await assertPublicTarget(parsed.hostname, runtime) : null;
    // Each hop gets a dedicated dispatcher whose DNS lookup can only return addresses
    // validated for that hop. Hostname and TLS SNI remain unchanged.
    const lookup: net.LookupFunction = (_hostname, lookupOptions, callback) => {
      const addresses = (allowedIps ?? [])
        .map((address) => ({ address, family: net.isIP(address) }))
        .filter((entry) => entry.family !== 0 && (!lookupOptions.family || lookupOptions.family === entry.family));
      if (addresses.length === 0) {
        const error = Object.assign(new Error('No validated address is available for the requested IP family.'), { code: 'ENOTFOUND' });
        callback(error, '', 0);
      } else if (lookupOptions.all) {
        callback(null, addresses);
      } else {
        callback(null, addresses[0].address, addresses[0].family);
      }
    };
    const dispatcher = allowedIps ? new Agent({ connect: { lookup } }) : null;

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const init: RequestInit & { dispatcher?: Agent } = {
        method,
        redirect: 'manual',
        signal: controller.signal,
        headers: {
          'User-Agent': runtime.userAgent,
          ...options.headers
        },
        ...(dispatcher ? { dispatcher } : {})
      };
      const response = await runtime.fetch(currentUrl, init);
      if (response.status >= 300 && response.status < 400) {
        const location = response.headers.get('location');
        if (location && hop < maxRedirects) {
          const nextUrl = new URL(location, currentUrl).toString();
          redirects.push({ status: response.status, from: currentUrl, to: nextUrl });
          try {
            await response.body?.cancel();
          } catch {
            // ignore cancellation errors
          }
          currentUrl = nextUrl;
          continue;
        }
      }

      const headers: Record<string, string> = {};
      response.headers.forEach((value, key) => {
        headers[key.toLowerCase()] = value;
      });

      const { text, truncated } = method === 'HEAD' ? { text: '', truncated: false } : await readResponseCapped(response, maxBytes);
      return {
        url,
        finalUrl: currentUrl,
        status: response.status,
        statusText: response.statusText,
        headers,
        body: text,
        truncated,
        redirects
      };
    } catch (error) {
      if (error instanceof Error && error.name === 'AbortError') {
        throw new Error(`HTTP request timed out after ${timeoutMs}ms: ${currentUrl}`);
      }
      throw error;
    } finally {
      clearTimeout(timer);
      if (dispatcher) await dispatcher.destroy();
    }
  }

  throw new Error(`Exceeded maximum redirect limit (${maxRedirects}) for ${url}`);
}

async function readResponseCapped(response: Response, maxBytes: number): Promise<{ text: string; truncated: boolean }> {
  if (!response.body) return { text: '', truncated: false };
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  let truncated = false;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;
      if (total + value.byteLength > maxBytes) {
        const remaining = maxBytes - total;
        if (remaining > 0) {
          chunks.push(value.subarray(0, remaining));
          total += remaining;
        }
        truncated = true;
        await reader.cancel();
        break;
      }
      chunks.push(value);
      total += value.byteLength;
    }
  } finally {
    reader.releaseLock();
  }

  const combined = Buffer.concat(
    chunks.map((c) => Buffer.from(c.buffer, c.byteOffset, c.byteLength)),
    total
  );
  return { text: combined.toString('utf8'), truncated };
}

interface DohAnswer {
  name?: string;
  type?: number;
  TTL?: number;
  data?: string;
}

interface DohResponse {
  Status?: number;
  Answer?: DohAnswer[];
}

function unquoteDnsString(raw: string): string {
  const parts: string[] = [];
  const tokenRe = /"((?:\\.|[^"\\])*)"|(\S+)/g;
  let match: RegExpExecArray | null;
  while ((match = tokenRe.exec(raw)) !== null) {
    if (match[1] !== undefined) {
      parts.push(match[1].replace(/\\"/g, '"').replace(/\\\\/g, '\\'));
    } else if (match[2] !== undefined) {
      parts.push(match[2]);
    }
  }
  return parts.length > 0 ? parts.join('') : raw.trim();
}

function stripTrailingDot(value: string): string {
  return value.replace(/\.$/, '');
}

const DEFAULT_AUTO_DOH_URLS = ['https://cloudflare-dns.com/dns-query', 'https://dns.google/resolve'] as const;

function createDohResolver(dohUrls: readonly string[], runtime: OsintRuntime): OsintDnsResolver {
  async function queryDoh(name: string, type: string): Promise<DohAnswer[]> {
    let lastError: unknown = null;
    for (const dohUrl of dohUrls) {
      const separator = dohUrl.includes('?') ? '&' : '?';
      const requestUrl = `${dohUrl}${separator}name=${encodeURIComponent(name)}&type=${encodeURIComponent(type)}`;
      try {
        const res = await safeFetch(
          requestUrl,
          {
            headers: { Accept: 'application/dns-json' },
            enforcePublicTarget: false,
            maxBytes: 256 * 1024
          },
          runtime
        );
        if (res.status !== 200) {
          lastError = new Error(`DoH query failed with HTTP ${res.status} for ${name} (${type})`);
          continue;
        }
        const payload = JSON.parse(res.body) as DohResponse;
        if (payload.Status === 3) return []; // NXDOMAIN
        if (payload.Status !== 0) throw new Error(`DoH query failed with DNS status ${String(payload.Status)} for ${name} (${type})`);
        return Array.isArray(payload.Answer) ? payload.Answer : [];
      } catch (error) {
        lastError = error;
      }
    }
    throw lastError instanceof Error ? lastError : new Error(`DoH query failed for ${name} (${type})`);
  }

  const TYPE_CODES: Record<string, number> = {
    A: 1,
    NS: 2,
    CNAME: 5,
    SOA: 6,
    PTR: 12,
    MX: 15,
    TXT: 16,
    AAAA: 28,
    CAA: 257
  };

  function filterByType(answers: DohAnswer[], typeName: string): string[] {
    const expectedCode = TYPE_CODES[typeName];
    return answers
      .filter((a) => typeof a.data === 'string' && (a.type === undefined || expectedCode === undefined || a.type === expectedCode))
      .map((a) => a.data as string);
  }

  return {
    async resolve4(hostname) {
      return filterByType(await queryDoh(hostname, 'A'), 'A');
    },
    async resolve6(hostname) {
      return filterByType(await queryDoh(hostname, 'AAAA'), 'AAAA');
    },
    async resolveCname(hostname) {
      return filterByType(await queryDoh(hostname, 'CNAME'), 'CNAME').map(stripTrailingDot);
    },
    async resolveMx(hostname) {
      return filterByType(await queryDoh(hostname, 'MX'), 'MX')
        .map((line) => {
          const parts = line.trim().split(/\s+/);
          const priority = Number(parts[0]);
          const exchange = stripTrailingDot(parts[1] ?? '');
          return Number.isFinite(priority) && exchange ? { priority, exchange } : null;
        })
        .filter((item): item is MxRecord => item !== null)
        .sort((a, b) => a.priority - b.priority);
    },
    async resolveNs(hostname) {
      return filterByType(await queryDoh(hostname, 'NS'), 'NS').map(stripTrailingDot);
    },
    async resolveTxt(hostname) {
      return filterByType(await queryDoh(hostname, 'TXT'), 'TXT').map(unquoteDnsString);
    },
    async resolveSoa(hostname) {
      const first = filterByType(await queryDoh(hostname, 'SOA'), 'SOA')[0];
      if (!first) return null;
      const parts = first.trim().split(/\s+/);
      if (parts.length < 7) return null;
      return {
        nsname: stripTrailingDot(parts[0]),
        hostmaster: stripTrailingDot(parts[1]),
        serial: Number(parts[2]) || 0,
        refresh: Number(parts[3]) || 0,
        retry: Number(parts[4]) || 0,
        expire: Number(parts[5]) || 0,
        minttl: Number(parts[6]) || 0
      };
    },
    async resolveCaa(hostname) {
      return filterByType(await queryDoh(hostname, 'CAA'), 'CAA')
        .map((line): CaaRecord | null => {
          const match = line.trim().match(/^(\d+)\s+([a-zA-Z0-9]+)\s+"?([^"]*)"?$/);
          if (!match) return null;
          const critical = Number(match[1]) || 0;
          const tag = match[2].toLowerCase();
          const value = match[3];
          const record: CaaRecord = { critical, tag, value };
          if (tag === 'issue') record.issue = value;
          else if (tag === 'issuewild') record.issuewild = value;
          else if (tag === 'iodef') record.iodef = value;
          return record;
        })
        .filter((item): item is CaaRecord => item !== null);
    },
    async resolvePtr(ip) {
      const rev = reverseIpForDns(ip);
      const suffix = net.isIP(ip) === 6 ? 'ip6.arpa' : 'in-addr.arpa';
      return filterByType(await queryDoh(`${rev}.${suffix}`, 'PTR'), 'PTR').map(stripTrailingDot);
    }
  };
}

let preferAutoDohUntil = 0;

function createNativeDnsResolver(runtime: OsintRuntime): OsintDnsResolver {
  const resolver = new Resolver({ timeout: Math.min(runtime.timeoutMs, 4_000), tries: 1 });
  const dohFallback = createDohResolver(DEFAULT_AUTO_DOH_URLS, runtime);

  async function withFallback<T>(nativeFn: () => Promise<T>, dohFn: () => Promise<T>, emptyValue: T): Promise<T> {
    if (Date.now() < preferAutoDohUntil) {
      return dohFn();
    }
    try {
      return await nativeFn();
    } catch (error) {
      const code = (error as NodeJS.ErrnoException | undefined)?.code;
      if (code === 'ENODATA' || code === 'ENOTFOUND' || code === 'NODATA' || code === 'NOTFOUND') {
        return emptyValue;
      }
      // On Windows/VPN/sandbox environments where c-ares UDP-53 cannot reach local resolvers (e.g. 127.0.0.1 ECONNREFUSED),
      // seamlessly fall back to keyless DNS-over-HTTPS.
      if (
        code === 'ECONNREFUSED' ||
        code === 'ETIMEOUT' ||
        code === 'EREFUSED' ||
        code === 'ESERVFAIL' ||
        code === 'ECONNRESET' ||
        code === 'EAI_AGAIN'
      ) {
        preferAutoDohUntil = Date.now() + 5 * 60 * 1000;
        return dohFn();
      }
      throw error;
    }
  }

  return {
    resolve4: (hostname) =>
      withFallback(
        () => resolver.resolve4(hostname),
        () => dohFallback.resolve4(hostname),
        []
      ),
    resolve6: (hostname) =>
      withFallback(
        () => resolver.resolve6(hostname),
        () => dohFallback.resolve6(hostname),
        []
      ),
    resolveCname: (hostname) =>
      withFallback(
        () => resolver.resolveCname(hostname),
        () => dohFallback.resolveCname(hostname),
        []
      ),
    resolveMx: (hostname) =>
      withFallback(
        async () => (await resolver.resolveMx(hostname)).sort((a, b) => a.priority - b.priority),
        () => dohFallback.resolveMx(hostname),
        []
      ),
    resolveNs: (hostname) =>
      withFallback(
        () => resolver.resolveNs(hostname),
        () => dohFallback.resolveNs(hostname),
        []
      ),
    resolveTxt: (hostname) =>
      withFallback(
        async () => (await resolver.resolveTxt(hostname)).map((chunks) => chunks.join('')),
        () => dohFallback.resolveTxt(hostname),
        []
      ),
    resolveSoa: (hostname) =>
      withFallback<SoaRecord | null>(
        () => resolver.resolveSoa(hostname),
        () => dohFallback.resolveSoa(hostname),
        null
      ),
    resolveCaa: (hostname) =>
      withFallback<CaaRecord[]>(
        async () =>
          (await resolver.resolveCaa(hostname)).map((item): CaaRecord => ({
            critical: item.critical,
            issue: item.issue,
            issuewild: item.issuewild,
            iodef: item.iodef
          })),
        () => dohFallback.resolveCaa(hostname),
        []
      ),
    resolvePtr: (ip) =>
      withFallback(
        () => resolver.reverse(ip),
        () => dohFallback.resolvePtr(ip),
        []
      )
  };
}

export function getDnsResolver(runtime: OsintRuntime): OsintDnsResolver {
  if (runtime.dns) return runtime.dns;
  if (runtime.endpoints.dohUrl) return createDohResolver([runtime.endpoints.dohUrl], runtime);
  return createNativeDnsResolver(runtime);
}

const ZBASE32_ALPHABET = 'ybndrfg8ejkmcpqxot1uwisza345h769';

/**
 * RFC draft-koch-openpgp-webkey-service Z-Base-32 encoding used for OpenPGP WKD lookups.
 */
export function encodeZBase32(bytes: Uint8Array): string {
  let bits = 0;
  let value = 0;
  let output = '';
  for (const byte of bytes) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      output += ZBASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    output += ZBASE32_ALPHABET[(value << (5 - bits)) & 31];
  }
  return output;
}
