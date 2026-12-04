import tls from 'node:tls';
import { detectWebTechnologies, type WebTechMatch } from '../data/web-tech';
import type { PartialOsintRuntime, TlsCertificateDetails } from '../types';
import { uniqueStrings } from '../utils/concurrency';
import { assertPublicTarget, createRuntime, normalizeHostOrUrl, safeFetch } from '../utils/net';

export interface SecurityHeadersAnalysis {
  score: number;
  grade: 'A' | 'B' | 'C' | 'D' | 'F';
  present: Record<string, string>;
  missing: string[];
  disclosures: Record<string, string>;
}

export interface WebTlsProfileResult {
  target: string;
  hostname: string;
  resolvedIps: string[];
  tls: TlsCertificateDetails | null;
  tlsError: string | null;
  http: {
    finalUrl: string;
    status: number;
    redirects: Array<{ status: number; from: string; to: string }>;
    title: string | null;
    metaGenerator: string | null;
    contentType: string | null;
    securityHeaders: SecurityHeadersAnalysis;
    technologies: WebTechMatch[];
  } | null;
  httpError: string | null;
  robotsTxt: {
    present: boolean;
    sitemaps: string[];
    disallowCount: number;
    sampleDisallows: string[];
  } | null;
  securityTxt: {
    present: boolean;
    url: string | null;
    contacts: string[];
    expires: string | null;
    policy: string | null;
  } | null;
}

function formatSubjectObject(raw: tls.PeerCertificate['subject'] | undefined): Record<string, string> {
  if (!raw || typeof raw !== 'object') return {};
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(raw)) {
    if (typeof v === 'string' && v.trim()) out[k] = v.trim();
    else if (Array.isArray(v)) out[k] = v.join(', ');
  }
  return out;
}

function parseSubjectAltNames(rawSan: string | undefined): string[] {
  if (!rawSan) return [];
  const names: string[] = [];
  for (const part of rawSan.split(',')) {
    const trimmed = part.trim();
    if (trimmed.startsWith('DNS:')) {
      names.push(trimmed.slice(4).trim().toLowerCase());
    } else if (trimmed.startsWith('IP Address:')) {
      names.push(trimmed.slice('IP Address:'.length).trim());
    }
  }
  return uniqueStrings(names);
}

export function defaultTlsInspect(host: string, resolvedIp: string, port: number, timeoutMs: number): Promise<TlsCertificateDetails> {
  return new Promise((resolve, reject) => {
    const socket = tls.connect({
      host: resolvedIp,
      port,
      servername: host,
      rejectUnauthorized: false
    });

    let settled = false;
    const finish = (error: Error | null, details?: TlsCertificateDetails): void => {
      if (settled) return;
      settled = true;
      socket.destroy();
      if (error) reject(error);
      else if (details) resolve(details);
    };

    socket.setTimeout(timeoutMs, () => {
      finish(new Error(`TLS handshake to ${host}:${port} timed out after ${timeoutMs}ms`));
    });

    socket.once('secureConnect', () => {
      try {
        const cert = socket.getPeerCertificate(true);
        if (!cert || Object.keys(cert).length === 0) {
          finish(new Error(`Peer ${host}:${port} did not present a TLS certificate.`));
          return;
        }
        const validFromIso = cert.valid_from ? new Date(cert.valid_from).toISOString() : null;
        const validToIso = cert.valid_to ? new Date(cert.valid_to).toISOString() : null;
        const daysRemaining = validToIso ? Math.floor((Date.parse(validToIso) - Date.now()) / (24 * 60 * 60 * 1000)) : null;

        const chain: Array<{ subject: string; issuer: string; validTo: string | null }> = [];
        const seen = new Set<string>();
        let cursor: tls.DetailedPeerCertificate | undefined = cert;
        while (cursor && chain.length < 6) {
          const id = cursor.fingerprint256 ?? cursor.serialNumber ?? String(chain.length);
          if (seen.has(id)) break;
          seen.add(id);
          const subj = formatSubjectObject(cursor.subject);
          const iss = formatSubjectObject(cursor.issuer);
          chain.push({
            subject: subj.CN ?? subj.O ?? 'Unknown',
            issuer: iss.CN ?? iss.O ?? 'Unknown',
            validTo: cursor.valid_to ? new Date(cursor.valid_to).toISOString() : null
          });
          cursor = cursor.issuerCertificate && cursor.issuerCertificate !== cursor ? cursor.issuerCertificate : undefined;
        }

        const cipher = socket.getCipher();
        finish(null, {
          host,
          resolvedIp,
          port,
          protocol: socket.getProtocol() ?? null,
          cipher: cipher?.name ?? null,
          authorized: socket.authorized,
          authorizationError: socket.authorizationError ? String(socket.authorizationError) : null,
          subject: formatSubjectObject(cert.subject),
          issuer: formatSubjectObject(cert.issuer),
          subjectAltNames: parseSubjectAltNames(cert.subjectaltname),
          validFrom: validFromIso,
          validTo: validToIso,
          daysRemaining,
          expired: daysRemaining !== null && daysRemaining < 0,
          expiringSoon: daysRemaining !== null && daysRemaining >= 0 && daysRemaining <= 30,
          serialNumber: cert.serialNumber ?? null,
          fingerprint256: cert.fingerprint256 ?? null,
          chain
        });
      } catch (err) {
        finish(err instanceof Error ? err : new Error(String(err)));
      }
    });

    socket.once('error', (err) => {
      finish(err);
    });
  });
}

const SECURITY_HEADER_WEIGHTS: ReadonlyArray<{ key: string; weight: number }> = [
  { key: 'strict-transport-security', weight: 25 },
  { key: 'content-security-policy', weight: 25 },
  { key: 'x-content-type-options', weight: 15 },
  { key: 'x-frame-options', weight: 10 },
  { key: 'referrer-policy', weight: 10 },
  { key: 'permissions-policy', weight: 10 },
  { key: 'cross-origin-opener-policy', weight: 5 }
];

export function evaluateSecurityHeaders(headers: Record<string, string>): SecurityHeadersAnalysis {
  const present: Record<string, string> = {};
  const missing: string[] = [];
  let score = 0;

  for (const { key, weight } of SECURITY_HEADER_WEIGHTS) {
    const val = headers[key];
    if (val && val.trim()) {
      present[key] = val.trim().slice(0, 300);
      score += weight;
    } else {
      missing.push(key);
    }
  }

  // Frame-ancestors in CSP satisfies clickjacking protection even without legacy X-Frame-Options
  if (!present['x-frame-options'] && present['content-security-policy']?.toLowerCase().includes('frame-ancestors')) {
    score = Math.min(100, score + 10);
  }

  const disclosures: Record<string, string> = {};
  for (const leakHeader of ['server', 'x-powered-by', 'x-aspnet-version', 'x-generator']) {
    if (headers[leakHeader]) {
      disclosures[leakHeader] = headers[leakHeader].slice(0, 120);
    }
  }

  const grade: SecurityHeadersAnalysis['grade'] = score >= 85 ? 'A' : score >= 70 ? 'B' : score >= 50 ? 'C' : score >= 30 ? 'D' : 'F';

  return { score, grade, present, missing, disclosures };
}

function extractHtmlMetadata(html: string): { title: string | null; metaGenerator: string | null } {
  const titleMatch = html.match(/<title[^>]*>([\s\S]{1,300}?)<\/title>/i);
  const title = titleMatch?.[1]?.replace(/\s+/g, ' ').trim() ?? null;
  const genMatch =
    html.match(/<meta[^>]+name=["']generator["'][^>]+content=["']([^"']{1,160})["']/i) ??
    html.match(/<meta[^>]+content=["']([^"']{1,160})["'][^>]+name=["']generator["']/i);
  const metaGenerator = genMatch?.[1]?.trim() ?? null;
  return { title, metaGenerator };
}

function parseRobotsTxt(body: string): { sitemaps: string[]; disallowCount: number; sampleDisallows: string[] } {
  const sitemaps: string[] = [];
  const disallows: string[] = [];
  for (const line of body.split(/\r?\n/)) {
    const clean = line.split('#', 1)[0]?.trim() ?? '';
    if (!clean) continue;
    const match = clean.match(/^([a-zA-Z-]+):\s*(.+)$/);
    if (!match) continue;
    const key = match[1].toLowerCase();
    const val = match[2].trim();
    if (key === 'sitemap' && val) sitemaps.push(val);
    else if (key === 'disallow' && val) disallows.push(val);
  }
  const uniqueDisallows = uniqueStrings(disallows);
  return {
    sitemaps: uniqueStrings(sitemaps).slice(0, 10),
    disallowCount: uniqueDisallows.length,
    sampleDisallows: uniqueDisallows.slice(0, 15)
  };
}

function parseSecurityTxt(body: string): { contacts: string[]; expires: string | null; policy: string | null } {
  const contacts: string[] = [];
  let expires: string | null = null;
  let policy: string | null = null;

  for (const line of body.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const match = trimmed.match(/^([a-zA-Z-]+):\s*(.+)$/);
    if (!match) continue;
    const key = match[1].toLowerCase();
    const val = match[2].trim();
    if (key === 'contact') contacts.push(val);
    else if (key === 'expires' && !expires) expires = val;
    else if (key === 'policy' && !policy) policy = val;
  }
  return { contacts: uniqueStrings(contacts).slice(0, 5), expires, policy };
}

export async function inspectWebTls(
  targetInput: string,
  options?: { includeRobotsAndSecurityTxt?: boolean },
  runtimeOverrides?: PartialOsintRuntime
): Promise<WebTlsProfileResult> {
  const runtime = createRuntime(runtimeOverrides);
  const parsed = normalizeHostOrUrl(targetInput);
  const resolvedIps = await assertPublicTarget(parsed.hostname, runtime);
  const includeExtras = options?.includeRobotsAndSecurityTxt ?? true;

  const tlsInspectFn = runtime.tlsInspect ?? defaultTlsInspect;
  const tlsPromise =
    parsed.protocol === 'https:'
      ? tlsInspectFn(parsed.hostname, resolvedIps[0], parsed.port, runtime.timeoutMs)
          .then((details) => ({ details, error: null as string | null }))
          .catch((error: unknown) => ({
            details: null as TlsCertificateDetails | null,
            error: error instanceof Error ? error.message : String(error)
          }))
      : Promise.resolve({ details: null as TlsCertificateDetails | null, error: 'Target uses plain HTTP (no TLS).' });

  const httpPromise = safeFetch(
    parsed.url,
    {
      method: 'GET',
      headers: { Accept: 'text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8' },
      maxBytes: 256 * 1024,
      maxRedirects: 5,
      enforcePublicTarget: true
    },
    runtime
  )
    .then((res) => ({ res, error: null as string | null }))
    .catch((error: unknown) => ({ res: null, error: error instanceof Error ? error.message : String(error) }));

  const origin = `${parsed.protocol}//${parsed.hostname}${parsed.port === 443 && parsed.protocol === 'https:' ? '' : parsed.port === 80 && parsed.protocol === 'http:' ? '' : `:${parsed.port}`}`;

  const robotsPromise = includeExtras
    ? safeFetch(`${origin}/robots.txt`, { maxBytes: 64 * 1024, maxRedirects: 3, enforcePublicTarget: true }, runtime)
        .then((res) => {
          if (res.status !== 200 || /<html/i.test(res.body.slice(0, 200))) {
            return { present: false, sitemaps: [], disallowCount: 0, sampleDisallows: [] };
          }
          return { present: true, ...parseRobotsTxt(res.body) };
        })
        .catch(() => null)
    : Promise.resolve(null);

  const securityTxtPromise = includeExtras
    ? safeFetch(`${origin}/.well-known/security.txt`, { maxBytes: 32 * 1024, maxRedirects: 3, enforcePublicTarget: true }, runtime)
        .then((res) => {
          if (res.status !== 200 || !/contact:/i.test(res.body)) {
            return { present: false, url: null, contacts: [], expires: null, policy: null };
          }
          return { present: true, url: res.finalUrl, ...parseSecurityTxt(res.body) };
        })
        .catch(() => null)
    : Promise.resolve(null);

  const [tlsOut, httpOut, robotsTxt, securityTxt] = await Promise.all([tlsPromise, httpPromise, robotsPromise, securityTxtPromise]);

  let httpProfile: WebTlsProfileResult['http'] = null;
  if (httpOut.res) {
    const contentType = httpOut.res.headers['content-type'] ?? null;
    const htmlSnippet =
      contentType?.includes('html') || httpOut.res.body.trimStart().startsWith('<') ? httpOut.res.body.slice(0, 64 * 1024) : '';
    const { title, metaGenerator } = htmlSnippet ? extractHtmlMetadata(htmlSnippet) : { title: null, metaGenerator: null };
    httpProfile = {
      finalUrl: httpOut.res.finalUrl,
      status: httpOut.res.status,
      redirects: httpOut.res.redirects,
      title,
      metaGenerator,
      contentType,
      securityHeaders: evaluateSecurityHeaders(httpOut.res.headers),
      technologies: detectWebTechnologies(httpOut.res.headers, htmlSnippet)
    };
  }

  return {
    target: parsed.url,
    hostname: parsed.hostname,
    resolvedIps,
    tls: tlsOut.details,
    tlsError: tlsOut.error,
    http: httpProfile,
    httpError: httpOut.error,
    robotsTxt,
    securityTxt
  };
}
