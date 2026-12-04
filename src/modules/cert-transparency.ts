import type { PartialOsintRuntime } from '../types';
import { mapLimit, uniqueStrings } from '../utils/concurrency';
import { clampNumber, createRuntime, getDnsResolver, normalizeDomain, safeFetch, stripTrailingSlash } from '../utils/net';

interface CrtShEntry {
  id?: number;
  issuer_ca_id?: number;
  issuer_name?: string;
  common_name?: string;
  name_value?: string;
  not_before?: string;
  not_after?: string;
}

export interface CertTransparencyHost {
  hostname: string;
  isWildcard: boolean;
  certificateCount: number;
  earliestSeen: string | null;
  latestExpiry: string | null;
  active?: boolean;
  resolvedIps?: string[];
}

export interface CertTransparencyResult {
  query: string;
  queryType: 'domain' | 'organization';
  sourceUrl: string;
  totalCertificatesScanned: number;
  uniqueHostnamesCount: number;
  wildcardCount: number;
  truncated: boolean;
  issuers: Array<{ name: string; count: number }>;
  hosts: CertTransparencyHost[];
  relatedApexDomains: string[];
}

function extractApexDomain(hostname: string): string {
  const clean = hostname.replace(/^\*\./, '').toLowerCase();
  const parts = clean.split('.').filter(Boolean);
  if (parts.length <= 2) return clean;
  // Common 2-label ccTLD heuristic (co.uk, co.id, com.au, org.uk, etc.)
  const secondLast = parts[parts.length - 2];
  const last = parts[parts.length - 1];
  if (last.length === 2 && ['co', 'com', 'org', 'net', 'gov', 'edu', 'ac', 'go', 'or'].includes(secondLast) && parts.length >= 3) {
    return parts.slice(-3).join('.');
  }
  return parts.slice(-2).join('.');
}

function parseIssuerCommonName(issuerName: string | undefined): string {
  if (!issuerName) return 'Unknown Issuer';
  const oMatch = issuerName.match(/(?:^|,\s*)O=([^,]+)/);
  const cnMatch = issuerName.match(/(?:^|,\s*)CN=([^,]+)/);
  if (oMatch?.[1] && cnMatch?.[1]) return `${oMatch[1].trim()} (${cnMatch[1].trim()})`;
  return (oMatch?.[1] ?? cnMatch?.[1] ?? issuerName).trim();
}

export async function searchCertTransparency(
  queryInput: string,
  options?: {
    queryType?: 'domain' | 'organization';
    includeExpired?: boolean;
    includeWildcards?: boolean;
    limit?: number;
    resolveActive?: boolean;
  },
  runtimeOverrides?: PartialOsintRuntime
): Promise<CertTransparencyResult> {
  const runtime = createRuntime(runtimeOverrides);
  const queryType = options?.queryType ?? 'domain';
  const includeExpired = options?.includeExpired ?? true;
  const includeWildcards = options?.includeWildcards ?? true;
  const limit = clampNumber(options?.limit ?? 100, 1, 500);
  const resolveActive = options?.resolveActive ?? false;

  let normalizedQuery: string;
  let queryParam: string;
  if (queryType === 'domain') {
    normalizedQuery = normalizeDomain(queryInput);
    queryParam = `q=${encodeURIComponent(`%.${normalizedQuery}`)}&output=json`;
  } else {
    normalizedQuery = queryInput.trim();
    if (normalizedQuery.length < 2 || normalizedQuery.length > 120) {
      throw new Error('Organization query must be between 2 and 120 characters.');
    }
    queryParam = `O=${encodeURIComponent(normalizedQuery)}&output=json`;
  }

  const url = `${stripTrailingSlash(runtime.endpoints.crtShBaseUrl)}/?${queryParam}`;
  const res = await safeFetch(
    url,
    {
      headers: { Accept: 'application/json' },
      enforcePublicTarget: false,
      maxBytes: 4 * 1024 * 1024
    },
    runtime
  );

  if (res.status !== 200) {
    throw new Error(`Certificate Transparency lookup (crt.sh) failed with HTTP ${res.status}.`);
  }

  let entries: CrtShEntry[] = [];
  const trimmedBody = res.body.trim();
  if (trimmedBody) {
    try {
      const parsed = JSON.parse(trimmedBody) as unknown;
      if (Array.isArray(parsed)) entries = parsed as CrtShEntry[];
    } catch {
      throw new Error('Certificate Transparency service returned malformed or truncated JSON.');
    }
  }

  const now = Date.now();
  const hostMap = new Map<string, CertTransparencyHost>();
  const issuerCounts = new Map<string, number>();
  let scanned = 0;

  for (const entry of entries) {
    const notAfterMs = entry.not_after ? Date.parse(entry.not_after) : NaN;
    if (!includeExpired && Number.isFinite(notAfterMs) && notAfterMs < now) {
      continue;
    }
    scanned += 1;

    const issuerLabel = parseIssuerCommonName(entry.issuer_name);
    issuerCounts.set(issuerLabel, (issuerCounts.get(issuerLabel) ?? 0) + 1);

    const rawNames = [entry.common_name ?? '', ...(entry.name_value ?? '').split(/\r?\n/)]
      .map((s) => s.trim().toLowerCase().replace(/\.$/, ''))
      .filter((s) => Boolean(s) && s.includes('.') && !s.includes(' ') && !s.includes('@'));

    for (const rawName of uniqueStrings(rawNames)) {
      const isWildcard = rawName.startsWith('*.');
      if (isWildcard && !includeWildcards) continue;

      const existing = hostMap.get(rawName);
      if (!existing) {
        hostMap.set(rawName, {
          hostname: rawName,
          isWildcard,
          certificateCount: 1,
          earliestSeen: entry.not_before ?? null,
          latestExpiry: entry.not_after ?? null
        });
      } else {
        existing.certificateCount += 1;
        if (entry.not_before && (!existing.earliestSeen || entry.not_before < existing.earliestSeen)) {
          existing.earliestSeen = entry.not_before;
        }
        if (entry.not_after && (!existing.latestExpiry || entry.not_after > existing.latestExpiry)) {
          existing.latestExpiry = entry.not_after;
        }
      }
    }
  }

  const allHosts = Array.from(hostMap.values()).sort((a, b) => {
    if (a.isWildcard !== b.isWildcard) return a.isWildcard ? 1 : -1;
    if (b.certificateCount !== a.certificateCount) return b.certificateCount - a.certificateCount;
    return a.hostname.localeCompare(b.hostname);
  });

  const wildcardCount = allHosts.filter((h) => h.isWildcard).length;
  const relatedApexDomains = uniqueStrings(allHosts.map((h) => extractApexDomain(h.hostname))).slice(0, 100);
  const slicedHosts = allHosts.slice(0, limit);

  if (resolveActive && slicedHosts.length > 0) {
    const dns = getDnsResolver(runtime);
    const resolvable = slicedHosts.filter((h) => !h.isWildcard).slice(0, 30);
    await mapLimit(resolvable, 6, async (item) => {
      const [v4, v6] = await Promise.all([dns.resolve4(item.hostname).catch(() => []), dns.resolve6(item.hostname).catch(() => [])]);
      const ips = uniqueStrings([...v4, ...v6]);
      item.active = ips.length > 0;
      item.resolvedIps = ips;
    });
  }

  const issuers = Array.from(issuerCounts.entries())
    .map(([name, count]) => ({ name, count }))
    .sort((a, b) => b.count - a.count)
    .slice(0, 10);

  return {
    query: normalizedQuery,
    queryType,
    sourceUrl: url,
    totalCertificatesScanned: scanned,
    uniqueHostnamesCount: allHosts.length,
    wildcardCount,
    truncated: allHosts.length > slicedHosts.length,
    issuers,
    hosts: slicedHosts,
    relatedApexDomains
  };
}
