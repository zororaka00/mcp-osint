import net from 'node:net';
import type { OsintDnsResolver, OsintRuntime, PartialOsintRuntime } from '../types';
import { mapLimit, uniqueStrings } from '../utils/concurrency';
import {
  classifyIpScope,
  createRuntime,
  expandIpv6Groups,
  getDnsResolver,
  normalizeAsn,
  normalizeIp,
  reverseIpForDns,
  safeFetch,
  stripTrailingSlash
} from '../utils/net';
import { extractVcardFields, fetchIanaBootstrap, type IanaRdapBootstrap } from './registration';

export interface DnsblCheckResult {
  zone: string;
  status: 'listed' | 'clean' | 'resolver_blocked' | 'error';
  returnCodes: string[];
  note: string | null;
}

export interface IpAsnIntelResult {
  query: string;
  queryType: 'ip' | 'asn';
  ipVersion: 4 | 6 | null;
  ipScope: { isPublic: boolean; reason: string } | null;
  reverseDns: string[];
  asn: {
    number: number | null;
    name: string | null;
    bgpPrefix: string | null;
    country: string | null;
    registry: string | null;
    allocatedDate: string | null;
    source: string | null;
  };
  rdap: {
    url: string | null;
    handle: string | null;
    networkName: string | null;
    networkType: string | null;
    cidr: string | null;
    startAddress: string | null;
    endAddress: string | null;
    country: string | null;
    organization: string | null;
    abuseContactEmail: string | null;
    statuses: string[];
  } | null;
  dnsbl: DnsblCheckResult[];
}

const DEFAULT_DNSBL_ZONES = ['zen.spamhaus.org', 'bl.spamcop.net', 'b.barracudacentral.org'];

function ipv4InCidr(ip: string, cidr: string): boolean {
  const [base, prefixStr] = cidr.split('/');
  const prefix = Number(prefixStr);
  if (!base || !Number.isInteger(prefix) || prefix < 0 || prefix > 32) return false;
  const toInt = (addr: string): number | null => {
    const parts = addr.split('.').map(Number);
    if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
    return ((parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]) >>> 0;
  };
  const ipNum = toInt(ip);
  const baseNum = toInt(base);
  if (ipNum === null || baseNum === null) return false;
  const mask = prefix === 0 ? 0 : (~0 << (32 - prefix)) >>> 0;
  return (ipNum & mask) === (baseNum & mask);
}

function ipv6InCidr(ip: string, cidr: string): boolean {
  const [base, prefixStr] = cidr.split('/');
  const prefix = Number(prefixStr);
  if (!base || !Number.isInteger(prefix) || prefix < 0 || prefix > 128) return false;
  const ipGroups = expandIpv6Groups(ip);
  const baseGroups = expandIpv6Groups(base);
  if (!ipGroups || !baseGroups) return false;

  let bitsLeft = prefix;
  for (let i = 0; i < 8 && bitsLeft > 0; i++) {
    const bits = Math.min(16, bitsLeft);
    const mask = (0xffff << (16 - bits)) & 0xffff;
    if ((ipGroups[i] & mask) !== (baseGroups[i] & mask)) return false;
    bitsLeft -= bits;
  }
  return true;
}

function findIpRdapServer(ip: string, version: 4 | 6, bootstrap: IanaRdapBootstrap | null): string | null {
  if (!bootstrap) return null;
  for (const [cidrs, urls] of bootstrap.services) {
    const matched = cidrs.some((cidr) => (version === 4 ? ipv4InCidr(ip, cidr) : ipv6InCidr(ip, cidr)));
    if (matched) {
      const httpsUrl = urls.find((u) => u.startsWith('https://')) ?? urls[0];
      if (httpsUrl) return stripTrailingSlash(httpsUrl);
    }
  }
  return null;
}

function findAsnRdapServer(asn: number, bootstrap: IanaRdapBootstrap | null): string | null {
  if (!bootstrap) return null;
  for (const [ranges, urls] of bootstrap.services) {
    for (const range of ranges) {
      const [startStr, endStr] = range.split('-');
      const start = Number(startStr);
      const end = endStr !== undefined ? Number(endStr) : start;
      if (Number.isFinite(start) && Number.isFinite(end) && asn >= start && asn <= end) {
        const httpsUrl = urls.find((u) => u.startsWith('https://')) ?? urls[0];
        if (httpsUrl) return stripTrailingSlash(httpsUrl);
      }
    }
  }
  return null;
}

export function parseCymruOriginTxt(txt: string): {
  asn: number | null;
  bgpPrefix: string | null;
  country: string | null;
  registry: string | null;
  allocatedDate: string | null;
} | null {
  const parts = txt.split('|').map((s) => s.trim());
  if (parts.length < 4) return null;
  const firstAsn = parts[0].split(/\s+/)[0];
  const asn = /^\d+$/.test(firstAsn) ? Number(firstAsn) : null;
  return {
    asn,
    bgpPrefix: parts[1] || null,
    country: parts[2] ? parts[2].toUpperCase() : null,
    registry: parts[3] || null,
    allocatedDate: parts[4] || null
  };
}

export function parseCymruAsnTxt(txt: string): {
  asn: number | null;
  country: string | null;
  registry: string | null;
  allocatedDate: string | null;
  name: string | null;
} | null {
  const parts = txt.split('|').map((s) => s.trim());
  if (parts.length < 5) return null;
  const asn = /^\d+$/.test(parts[0]) ? Number(parts[0]) : null;
  return {
    asn,
    country: parts[1] ? parts[1].toUpperCase() : null,
    registry: parts[2] || null,
    allocatedDate: parts[3] || null,
    name: parts[4] || null
  };
}

interface RdapNetworkResponse {
  handle?: string;
  name?: string;
  type?: string;
  country?: string;
  startAddress?: string;
  endAddress?: string;
  status?: string[];
  cidr0_cidrs?: Array<{ v4prefix?: string; v6prefix?: string; length?: number }>;
  entities?: Array<{
    handle?: string;
    roles?: string[];
    vcardArray?: unknown[];
    entities?: Array<{ handle?: string; roles?: string[]; vcardArray?: unknown[] }>;
  }>;
}

function parseRdapNetwork(url: string, payload: RdapNetworkResponse): NonNullable<IpAsnIntelResult['rdap']> {
  let organization: string | null = null;
  let abuseContactEmail: string | null = null;

  const inspect = (entities: RdapNetworkResponse['entities']): void => {
    if (!Array.isArray(entities)) return;
    for (const ent of entities) {
      const roles = (ent.roles ?? []).map((r) => r.toLowerCase());
      const vcard = extractVcardFields(ent.vcardArray);
      if (roles.includes('registrant') || roles.includes('administrative') || roles.includes('technical')) {
        organization = organization ?? vcard.org ?? vcard.fn;
      }
      if (roles.includes('abuse')) {
        abuseContactEmail = abuseContactEmail ?? vcard.email;
      }
      if (ent.entities) inspect(ent.entities);
    }
  };
  inspect(payload.entities);

  const firstCidr = payload.cidr0_cidrs?.[0];
  const prefix = firstCidr?.v4prefix ?? firstCidr?.v6prefix;
  const cidr = prefix && typeof firstCidr?.length === 'number' ? `${prefix}/${firstCidr.length}` : null;

  return {
    url,
    handle: payload.handle ?? null,
    networkName: payload.name ?? null,
    networkType: payload.type ?? null,
    cidr,
    startAddress: payload.startAddress ?? null,
    endAddress: payload.endAddress ?? null,
    country: payload.country ? payload.country.toUpperCase() : null,
    organization,
    abuseContactEmail,
    statuses: uniqueStrings(payload.status ?? [])
  };
}

export function classifyDnsblResponse(zone: string, addresses: string[]): DnsblCheckResult {
  if (addresses.length === 0) {
    return { zone, status: 'clean', returnCodes: [], note: null };
  }
  // Spamhaus and similar DNSBLs return 127.255.255.252/254/255 when queried via open/public DNS resolvers
  const resolverBlocked = addresses.some((a) => /^127\.255\.255\.(252|254|255)$/.test(a));
  if (resolverBlocked) {
    return {
      zone,
      status: 'resolver_blocked',
      returnCodes: addresses,
      note: 'DNSBL refused query from shared/public resolver (not a listing).'
    };
  }
  return {
    zone,
    status: 'listed',
    returnCodes: addresses,
    note: `Listed on ${zone} with return code(s): ${addresses.join(', ')}`
  };
}

async function checkDnsbl(ip: string, zones: string[], dns: OsintDnsResolver): Promise<DnsblCheckResult[]> {
  if (net.isIP(ip) !== 4) return [];
  const reversed = reverseIpForDns(ip);
  return mapLimit(zones, 3, async (zone) => {
    try {
      const addresses = await dns.resolve4(`${reversed}.${zone}`);
      return classifyDnsblResponse(zone, addresses);
    } catch (error) {
      return {
        zone,
        status: 'error',
        returnCodes: [],
        note: error instanceof Error ? error.message : String(error)
      };
    }
  });
}

async function fetchRdapJson(url: string, runtime: OsintRuntime): Promise<{ finalUrl: string; data: RdapNetworkResponse } | null> {
  try {
    const res = await safeFetch(
      url,
      {
        headers: { Accept: 'application/rdap+json, application/json' },
        enforcePublicTarget: false,
        maxBytes: 512 * 1024
      },
      runtime
    );
    if (res.status !== 200) return null;
    return { finalUrl: res.finalUrl, data: JSON.parse(res.body) as RdapNetworkResponse };
  } catch {
    return null;
  }
}

export async function lookupIpAsn(
  targetInput: string,
  options?: { includeDnsbl?: boolean; dnsblZones?: string[] },
  runtimeOverrides?: PartialOsintRuntime
): Promise<IpAsnIntelResult> {
  const runtime = createRuntime(runtimeOverrides);
  const trimmed = targetInput.trim();
  const dns = getDnsResolver(runtime);

  if (/^as\d+$/i.test(trimmed) || /^\d{1,10}$/.test(trimmed)) {
    const asnNumber = normalizeAsn(trimmed);
    const [cymruTxt, asnBootstrap] = await Promise.all([
      dns.resolveTxt(`AS${asnNumber}.asn.cymru.com`).catch(() => []),
      fetchIanaBootstrap('asn', runtime)
    ]);
    const cymru = cymruTxt.map(parseCymruAsnTxt).find((item) => item !== null) ?? null;
    const rdapBase = findAsnRdapServer(asnNumber, asnBootstrap) ?? runtime.endpoints.rdapFallbackBaseUrl;
    const rdapRaw = await fetchRdapJson(`${stripTrailingSlash(rdapBase)}/autnum/${asnNumber}`, runtime);
    const rdap = rdapRaw ? parseRdapNetwork(rdapRaw.finalUrl, rdapRaw.data) : null;

    return {
      query: `AS${asnNumber}`,
      queryType: 'asn',
      ipVersion: null,
      ipScope: null,
      reverseDns: [],
      asn: {
        number: asnNumber,
        name: cymru?.name ?? rdap?.networkName ?? rdap?.organization ?? null,
        bgpPrefix: null,
        country: cymru?.country ?? rdap?.country ?? null,
        registry: cymru?.registry ?? null,
        allocatedDate: cymru?.allocatedDate ?? null,
        source: cymru ? 'team-cymru-dns' : rdap ? 'rdap' : null
      },
      rdap,
      dnsbl: []
    };
  }

  const { ip, version } = normalizeIp(trimmed);
  const scope = classifyIpScope(ip);

  if (!scope.isPublic && !runtime.allowPrivateNetworks) {
    return {
      query: ip,
      queryType: 'ip',
      ipVersion: version,
      ipScope: scope,
      reverseDns: [],
      asn: { number: null, name: null, bgpPrefix: null, country: null, registry: null, allocatedDate: null, source: null },
      rdap: null,
      dnsbl: []
    };
  }

  const originZone = version === 4 ? 'origin.asn.cymru.com' : 'origin6.asn.cymru.com';
  const reversed = reverseIpForDns(ip);

  const [ptrRecords, originTxt, bootstrap] = await Promise.all([
    dns.resolvePtr(ip).catch(() => []),
    dns.resolveTxt(`${reversed}.${originZone}`).catch(() => []),
    fetchIanaBootstrap(version === 4 ? 'ipv4' : 'ipv6', runtime)
  ]);

  const cymruOrigin = originTxt.map(parseCymruOriginTxt).find((item) => item !== null) ?? null;
  const rdapBase = findIpRdapServer(ip, version, bootstrap) ?? runtime.endpoints.rdapFallbackBaseUrl;

  const [cymruAsnTxt, rdapRaw, dnsbl] = await Promise.all([
    cymruOrigin?.asn ? dns.resolveTxt(`AS${cymruOrigin.asn}.asn.cymru.com`).catch(() => []) : Promise.resolve([]),
    fetchRdapJson(`${stripTrailingSlash(rdapBase)}/ip/${encodeURIComponent(ip)}`, runtime),
    options?.includeDnsbl ? checkDnsbl(ip, options.dnsblZones?.length ? options.dnsblZones : DEFAULT_DNSBL_ZONES, dns) : Promise.resolve([])
  ]);

  const cymruAsn = cymruAsnTxt.map(parseCymruAsnTxt).find((item) => item !== null) ?? null;
  const rdap = rdapRaw ? parseRdapNetwork(rdapRaw.finalUrl, rdapRaw.data) : null;

  return {
    query: ip,
    queryType: 'ip',
    ipVersion: version,
    ipScope: scope,
    reverseDns: uniqueStrings(ptrRecords.map((h) => h.toLowerCase())),
    asn: {
      number: cymruOrigin?.asn ?? null,
      name: cymruAsn?.name ?? rdap?.organization ?? rdap?.networkName ?? null,
      bgpPrefix: cymruOrigin?.bgpPrefix ?? rdap?.cidr ?? null,
      country: cymruOrigin?.country ?? cymruAsn?.country ?? rdap?.country ?? null,
      registry: cymruOrigin?.registry ?? cymruAsn?.registry ?? null,
      allocatedDate: cymruOrigin?.allocatedDate ?? cymruAsn?.allocatedDate ?? null,
      source: cymruOrigin ? 'team-cymru-dns' : rdap ? 'rdap' : null
    },
    rdap,
    dnsbl
  };
}
