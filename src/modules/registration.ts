import net from 'node:net';
import type { OsintRuntime, PartialOsintRuntime } from '../types';
import { TtlCache } from '../utils/cache';
import { uniqueStrings } from '../utils/concurrency';
import { assertPublicTarget, createRuntime, normalizeDomain, safeFetch, stripTrailingSlash } from '../utils/net';

const BOOTSTRAP_TTL_MS = 60 * 60 * 1000;
const WHOIS_MAX_BYTES = 256 * 1024;
const MAX_WHOIS_REFERRALS = 2;

export interface IanaRdapBootstrap {
  services: Array<[string[], string[]]>;
}

const bootstrapCache = new TtlCache<IanaRdapBootstrap>(16);

export function clearRdapBootstrapCache(): void {
  bootstrapCache.clear();
}

export interface DomainRegistrationResult {
  domain: string;
  tld: string;
  source: 'rdap' | 'whois' | 'rdap+whois';
  rdapUrl: string | null;
  whoisServers: string[];
  registered: boolean | null;
  registrar: string | null;
  registrarIanaId: string | null;
  organization: string | null;
  country: string | null;
  createdAt: string | null;
  updatedAt: string | null;
  expiresAt: string | null;
  domainAgeDays: number | null;
  daysUntilExpiry: number | null;
  statuses: string[];
  nameservers: string[];
  dnssecSigned: boolean | null;
  abuseContactEmail: string | null;
  privacyRedacted: boolean;
  notices: string[];
}

export async function fetchIanaBootstrap(kind: 'dns' | 'ipv4' | 'ipv6' | 'asn', runtime: OsintRuntime): Promise<IanaRdapBootstrap | null> {
  const url = `${stripTrailingSlash(runtime.endpoints.rdapBootstrapBaseUrl)}/${kind}.json`;
  const cached = bootstrapCache.get(url);
  if (cached) return cached;

  try {
    const res = await safeFetch(
      url,
      {
        headers: { Accept: 'application/json' },
        enforcePublicTarget: false,
        maxBytes: 1024 * 1024
      },
      runtime
    );
    if (res.status !== 200) return null;
    const data = JSON.parse(res.body) as Partial<IanaRdapBootstrap>;
    if (!Array.isArray(data.services)) return null;
    const bootstrap: IanaRdapBootstrap = { services: data.services };
    bootstrapCache.set(url, bootstrap, BOOTSTRAP_TTL_MS);
    return bootstrap;
  } catch {
    return null;
  }
}

function findDomainRdapServer(tld: string, bootstrap: IanaRdapBootstrap | null): string | null {
  if (!bootstrap) return null;
  const lowerTld = tld.toLowerCase();
  for (const [tlds, urls] of bootstrap.services) {
    if (tlds.some((item) => item.toLowerCase() === lowerTld)) {
      const httpsUrl = urls.find((u) => u.startsWith('https://')) ?? urls[0];
      if (httpsUrl) return stripTrailingSlash(httpsUrl);
    }
  }
  return null;
}

interface RdapEntity {
  handle?: string;
  roles?: string[];
  vcardArray?: unknown[];
  entities?: RdapEntity[];
  remarks?: Array<{ title?: string; description?: string[] }>;
}

interface RdapDomainResponse {
  ldhName?: string;
  unicodeName?: string;
  status?: string[];
  events?: Array<{ eventAction?: string; eventDate?: string }>;
  nameservers?: Array<{ ldhName?: string }>;
  entities?: RdapEntity[];
  secureDNS?: { delegationSigned?: boolean };
  notices?: Array<{ title?: string; description?: string[] }>;
  remarks?: Array<{ title?: string; description?: string[] }>;
  publicIds?: Array<{ type?: string; identifier?: string }>;
}

export function extractVcardFields(vcardArray: unknown): {
  fn: string | null;
  org: string | null;
  email: string | null;
  country: string | null;
} {
  let fn: string | null = null;
  let org: string | null = null;
  let email: string | null = null;
  let country: string | null = null;

  if (!Array.isArray(vcardArray) || !Array.isArray(vcardArray[1])) {
    return { fn, org, email, country };
  }

  for (const item of vcardArray[1] as unknown[]) {
    if (!Array.isArray(item) || item.length < 4) continue;
    const fieldName = String(item[0]).toLowerCase();
    const value = item[3];
    if (fieldName === 'fn' && typeof value === 'string' && value.trim()) {
      fn = value.trim();
    } else if (fieldName === 'org') {
      const orgStr = Array.isArray(value) ? value.filter((v) => typeof v === 'string' && v.trim()).join(', ') : String(value ?? '');
      if (orgStr.trim()) org = orgStr.trim();
    } else if (fieldName === 'email' && typeof value === 'string' && value.trim()) {
      email = value.trim();
    } else if (fieldName === 'adr') {
      const params = item[1] as Record<string, unknown> | undefined;
      if (params && typeof params.cc === 'string' && params.cc.trim()) {
        country = params.cc.trim().toUpperCase();
      } else if (Array.isArray(value) && typeof value[6] === 'string' && value[6].trim()) {
        country = value[6].trim();
      }
    }
  }

  return { fn, org, email, country };
}

function daysBetween(fromIso: string | null, toMs: number): number | null {
  if (!fromIso) return null;
  const parsed = Date.parse(fromIso);
  if (!Number.isFinite(parsed)) return null;
  return Math.floor((toMs - parsed) / (24 * 60 * 60 * 1000));
}

export function parseRdapDomainResponse(
  domain: string,
  tld: string,
  rdapUrl: string,
  payload: RdapDomainResponse
): DomainRegistrationResult {
  const now = Date.now();
  const events = Array.isArray(payload.events) ? payload.events : [];
  const getEvent = (actions: string[]): string | null => {
    for (const action of actions) {
      const match = events.find((e) => e.eventAction?.toLowerCase() === action);
      if (match?.eventDate) return match.eventDate;
    }
    return null;
  };

  const createdAt = getEvent(['registration', 'created']);
  const updatedAt = getEvent(['last changed', 'last update of rdap database']);
  const expiresAt = getEvent(['expiration']);

  let registrar: string | null = null;
  let registrarIanaId: string | null = null;
  let organization: string | null = null;
  let country: string | null = null;
  let abuseContactEmail: string | null = null;
  let privacyRedacted = false;

  const inspectEntities = (entities: RdapEntity[] | undefined): void => {
    if (!Array.isArray(entities)) return;
    for (const entity of entities) {
      const roles = (entity.roles ?? []).map((r) => r.toLowerCase());
      const vcard = extractVcardFields(entity.vcardArray);
      const remarksText = (entity.remarks ?? [])
        .flatMap((r) => [r.title ?? '', ...(r.description ?? [])])
        .join(' ')
        .toLowerCase();

      if (remarksText.includes('redacted') || remarksText.includes('privacy')) {
        privacyRedacted = true;
      }
      if (roles.includes('registrar')) {
        registrar = registrar ?? vcard.fn ?? vcard.org ?? entity.handle ?? null;
        if (!registrarIanaId && entity.handle && /^\d+$/.test(entity.handle)) {
          registrarIanaId = entity.handle;
        }
      }
      if (roles.includes('registrant')) {
        const candidateOrg = vcard.org ?? vcard.fn;
        if (candidateOrg && /redacted|privacy|whoisguard|proxy/i.test(candidateOrg)) {
          privacyRedacted = true;
        }
        organization = organization ?? candidateOrg;
        country = country ?? vcard.country;
      }
      if (roles.includes('abuse')) {
        abuseContactEmail = abuseContactEmail ?? vcard.email;
      }
      if (entity.entities) {
        inspectEntities(entity.entities);
      }
    }
  };

  inspectEntities(payload.entities);

  const notices = (payload.notices ?? [])
    .map((n) => n.title?.trim())
    .filter((t): t is string => Boolean(t))
    .slice(0, 6);

  if (!privacyRedacted) {
    const noticeText = notices.join(' ').toLowerCase();
    if (noticeText.includes('redacted') || (!organization && Boolean(registrar))) {
      privacyRedacted = true;
    }
  }

  const nameservers = uniqueStrings((payload.nameservers ?? []).map((ns) => (ns.ldhName ?? '').toLowerCase().replace(/\.$/, '')));
  const statuses = uniqueStrings(payload.status ?? []);

  return {
    domain,
    tld,
    source: 'rdap',
    rdapUrl,
    whoisServers: [],
    registered: true,
    registrar,
    registrarIanaId,
    organization,
    country,
    createdAt,
    updatedAt,
    expiresAt,
    domainAgeDays: daysBetween(createdAt, now),
    daysUntilExpiry: expiresAt ? -1 * (daysBetween(expiresAt, now) ?? 0) : null,
    statuses,
    nameservers,
    dnssecSigned: typeof payload.secureDNS?.delegationSigned === 'boolean' ? payload.secureDNS.delegationSigned : null,
    abuseContactEmail,
    privacyRedacted,
    notices
  };
}

export function defaultWhoisQuery(server: string, query: string, timeoutMs: number, port = 43): Promise<string> {
  return new Promise((resolve, reject) => {
    const socket = net.createConnection({ host: server, port });
    const chunks: Buffer[] = [];
    let totalBytes = 0;
    let settled = false;

    const finish = (error: Error | null, data?: string): void => {
      if (settled) return;
      settled = true;
      socket.destroy();
      if (error) reject(error);
      else resolve(data ?? '');
    };

    socket.setTimeout(timeoutMs, () => {
      finish(new Error(`WHOIS query to ${server}:${port} timed out after ${timeoutMs}ms`));
    });

    socket.on('connect', () => {
      socket.write(`${query}\r\n`, 'utf8');
    });

    socket.on('data', (chunk: Buffer) => {
      totalBytes += chunk.byteLength;
      if (totalBytes > WHOIS_MAX_BYTES) {
        chunks.push(chunk.subarray(0, Math.max(0, WHOIS_MAX_BYTES - (totalBytes - chunk.byteLength))));
        finish(null, Buffer.concat(chunks).toString('utf8'));
        return;
      }
      chunks.push(chunk);
    });

    socket.on('end', () => {
      finish(null, Buffer.concat(chunks).toString('utf8'));
    });

    socket.on('error', (err) => {
      finish(err);
    });
  });
}

function normalizeIsoDate(raw: string | null): string | null {
  if (!raw) return null;
  const cleaned = raw.trim();
  const parsed = Date.parse(cleaned);
  return Number.isFinite(parsed) ? new Date(parsed).toISOString() : cleaned;
}

export function parseWhoisText(domain: string, tld: string, rawText: string, servers: string[]): DomainRegistrationResult {
  const now = Date.now();
  const lines = rawText.split(/\r?\n/);

  const notFound =
    /^(no match for|not found|domain not found|no entries found|status:\s*free|status:\s*available|object does not exist)/im.test(rawText);

  let registrar: string | null = null;
  let registrarIanaId: string | null = null;
  let organization: string | null = null;
  let country: string | null = null;
  let createdAt: string | null = null;
  let updatedAt: string | null = null;
  let expiresAt: string | null = null;
  let abuseContactEmail: string | null = null;
  let dnssecSigned: boolean | null = null;
  let privacyRedacted = false;
  const statuses: string[] = [];
  const nameservers: string[] = [];

  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('%') || trimmed.startsWith('#') || trimmed.startsWith('>>>')) continue;
    const colon = trimmed.indexOf(':');
    if (colon <= 0) continue;

    const key = trimmed.slice(0, colon).trim().toLowerCase();
    const val = trimmed.slice(colon + 1).trim();
    if (!val) continue;

    if (/redacted|data protected|privacy|whoisguard|statutory masking/i.test(val)) {
      privacyRedacted = true;
    }

    if ((key === 'registrar' || key === 'sponsoring registrar') && !registrar) {
      registrar = val;
    } else if (key === 'registrar iana id' && !registrarIanaId) {
      registrarIanaId = val;
    } else if ((key === 'registrant organization' || key === 'org' || key === 'organization') && !organization) {
      organization = val;
    } else if ((key === 'registrant country' || key === 'country') && !country) {
      country = val.toUpperCase();
    } else if ((key === 'creation date' || key === 'created' || key === 'created on' || key === 'registered on') && !createdAt) {
      createdAt = normalizeIsoDate(val);
    } else if ((key === 'updated date' || key === 'last updated' || key === 'last modified' || key === 'changed') && !updatedAt) {
      updatedAt = normalizeIsoDate(val);
    } else if (
      (key === 'registry expiry date' ||
        key === 'registrar registration expiration date' ||
        key === 'expiration date' ||
        key === 'expiry date' ||
        key === 'paid-till') &&
      !expiresAt
    ) {
      expiresAt = normalizeIsoDate(val);
    } else if (key === 'registrar abuse contact email' && !abuseContactEmail) {
      abuseContactEmail = val;
    } else if (key === 'domain status' || key === 'status') {
      const token = val.split(/\s+/)[0];
      if (token) statuses.push(token);
    } else if (key === 'name server' || key === 'nserver' || key === 'nameserver') {
      const host = val.split(/\s+/)[0]?.toLowerCase().replace(/\.$/, '');
      if (host) nameservers.push(host);
    } else if (key === 'dnssec' && dnssecSigned === null) {
      if (/^signed/i.test(val)) dnssecSigned = true;
      else if (/^unsigned/i.test(val)) dnssecSigned = false;
    }
  }

  return {
    domain,
    tld,
    source: 'whois',
    rdapUrl: null,
    whoisServers: servers,
    registered: notFound ? false : Boolean(registrar || createdAt || nameservers.length > 0),
    registrar,
    registrarIanaId,
    organization,
    country,
    createdAt,
    updatedAt,
    expiresAt,
    domainAgeDays: daysBetween(createdAt, now),
    daysUntilExpiry: expiresAt ? -1 * (daysBetween(expiresAt, now) ?? 0) : null,
    statuses: uniqueStrings(statuses),
    nameservers: uniqueStrings(nameservers),
    dnssecSigned,
    abuseContactEmail,
    privacyRedacted,
    notices: []
  };
}

function extractWhoisReferral(rawText: string): string | null {
  const match = rawText.match(/^(?:refer|whois|registrar whois server):\s*([a-z0-9.-]+)/im);
  if (!match?.[1]) return null;
  const candidate = match[1].trim().toLowerCase().replace(/\.$/, '');
  if (!candidate.includes('.') || candidate.length > 253) return null;
  return candidate;
}

async function queryWhoisWithReferrals(domain: string, runtime: OsintRuntime): Promise<{ rawText: string; servers: string[] }> {
  const queryFn = runtime.whoisQuery ?? defaultWhoisQuery;
  const visited = new Set<string>();
  const servers: string[] = [];
  let currentServer = runtime.endpoints.whoisDefaultHost;
  let currentPort = runtime.endpoints.whoisDefaultPort;
  let combined = '';

  for (let hop = 0; hop <= MAX_WHOIS_REFERRALS; hop++) {
    if (visited.has(currentServer)) break;
    visited.add(currentServer);

    const connectionTarget = runtime.whoisQuery ? currentServer : (await assertPublicTarget(currentServer, runtime))[0];

    servers.push(currentServer);
    const text = await queryFn(connectionTarget, domain, runtime.timeoutMs, currentPort);
    combined = combined ? `${combined}\n\n${text}` : text;

    const referral = extractWhoisReferral(text);
    if (!referral || visited.has(referral)) break;
    currentServer = referral;
    currentPort = 43;
  }

  return { rawText: combined, servers };
}

export async function lookupDomainRegistration(
  domainInput: string,
  options?: { preferWhoisFallback?: boolean },
  runtimeOverrides?: PartialOsintRuntime
): Promise<DomainRegistrationResult> {
  const runtime = createRuntime(runtimeOverrides);
  const domain = normalizeDomain(domainInput);
  const tld = domain.slice(domain.lastIndexOf('.') + 1);
  const preferWhoisFallback = options?.preferWhoisFallback ?? true;

  let rdapError: string | null = null;
  const bootstrap = await fetchIanaBootstrap('dns', runtime);
  const rdapBase = findDomainRdapServer(tld, bootstrap) ?? runtime.endpoints.rdapFallbackBaseUrl;
  const rdapUrl = `${stripTrailingSlash(rdapBase)}/domain/${encodeURIComponent(domain)}`;

  try {
    const res = await safeFetch(
      rdapUrl,
      {
        headers: { Accept: 'application/rdap+json, application/json' },
        enforcePublicTarget: false,
        maxBytes: 512 * 1024
      },
      runtime
    );

    if (res.status === 200) {
      const payload = JSON.parse(res.body) as RdapDomainResponse;
      return parseRdapDomainResponse(domain, tld, res.finalUrl, payload);
    }
    if (res.status === 404) {
      return {
        domain,
        tld,
        source: 'rdap',
        rdapUrl: res.finalUrl,
        whoisServers: [],
        registered: false,
        registrar: null,
        registrarIanaId: null,
        organization: null,
        country: null,
        createdAt: null,
        updatedAt: null,
        expiresAt: null,
        domainAgeDays: null,
        daysUntilExpiry: null,
        statuses: [],
        nameservers: [],
        dnssecSigned: null,
        abuseContactEmail: null,
        privacyRedacted: false,
        notices: ['RDAP returned 404 Not Found (domain appears unregistered or unavailable via this RDAP server).']
      };
    }
    rdapError = `RDAP returned HTTP ${res.status}`;
  } catch (error) {
    rdapError = error instanceof Error ? error.message : String(error);
  }

  if (!preferWhoisFallback) {
    throw new Error(`RDAP lookup failed for ${domain}: ${rdapError ?? 'unknown error'}`);
  }

  try {
    const { rawText, servers } = await queryWhoisWithReferrals(domain, runtime);
    const parsed = parseWhoisText(domain, tld, rawText, servers);
    if (rdapError) {
      parsed.notices.push(`RDAP fallback triggered: ${rdapError}`);
    }
    return parsed;
  } catch (whoisError) {
    const whoisMsg = whoisError instanceof Error ? whoisError.message : String(whoisError);
    throw new Error(`Both RDAP (${rdapError ?? 'unavailable'}) and WHOIS (${whoisMsg}) failed for ${domain}.`);
  }
}
