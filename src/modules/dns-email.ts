import { detectMailProviders } from '../data/mail-providers';
import type { CaaRecord, MxRecord, OsintDnsResolver, PartialOsintRuntime, SoaRecord } from '../types';
import { mapLimit, uniqueStrings } from '../utils/concurrency';
import { createRuntime, getDnsResolver, normalizeDomain } from '../utils/net';

export interface SpfAnalysis {
  present: boolean;
  record: string | null;
  multipleRecords: boolean;
  policy: 'hardfail (-all)' | 'softfail (~all)' | 'neutral (?all)' | 'pass-all (+all)' | 'missing-all' | 'none';
  includes: string[];
  redirect: string | null;
  estimatedDnsLookups: number;
  exceedsRfc7208Limit: boolean;
  warnings: string[];
}

export interface DmarcAnalysis {
  present: boolean;
  record: string | null;
  policy: string | null;
  subdomainPolicy: string | null;
  percentage: number | null;
  adkim: string | null;
  aspf: string | null;
  rua: string[];
  ruf: string[];
  warnings: string[];
}

export interface DkimSelectorResult {
  selector: string;
  host: string;
  present: boolean;
  keyType: string | null;
  revoked: boolean;
  recordPreview: string | null;
}

export interface DnsEmailPostureResult {
  domain: string;
  records: {
    a: string[];
    aaaa: string[];
    cname: string[];
    mx: MxRecord[];
    ns: string[];
    txt: string[];
    soa: SoaRecord | null;
    caa: CaaRecord[];
  };
  mailProviders: string[];
  emailSecurity: {
    spf: SpfAnalysis;
    dmarc: DmarcAnalysis;
    dkim: DkimSelectorResult[];
    mtaSts: { present: boolean; record: string | null };
    tlsRpt: { present: boolean; record: string | null };
    bimi: { present: boolean; record: string | null };
    grade: 'A' | 'B' | 'C' | 'D' | 'F';
    findings: string[];
  };
}

const DEFAULT_DKIM_SELECTORS = ['default', 'google', 'selector1', 'selector2', 'k1', 's1', 's2', 'dkim', 'mail', 'protonmail'];

export function parseSpfRecord(txtRecords: string[]): SpfAnalysis {
  const spfRecords = txtRecords.filter((t) => /^v=spf1(?:\s|$)/i.test(t.trim()));
  if (spfRecords.length === 0) {
    return {
      present: false,
      record: null,
      multipleRecords: false,
      policy: 'none',
      includes: [],
      redirect: null,
      estimatedDnsLookups: 0,
      exceedsRfc7208Limit: false,
      warnings: ['No SPF (v=spf1) TXT record found.']
    };
  }

  const record = spfRecords[0].trim();
  const tokens = record.split(/\s+/).slice(1);
  const includes: string[] = [];
  let redirect: string | null = null;
  let policy: SpfAnalysis['policy'] = 'missing-all';
  let lookups = 0;
  const warnings: string[] = [];

  if (spfRecords.length > 1) {
    warnings.push(`Multiple SPF records detected (${spfRecords.length}); RFC 7208 treats this as PermError.`);
  }

  for (const token of tokens) {
    const lower = token.toLowerCase();
    if (lower === '-all') {
      policy = 'hardfail (-all)';
    } else if (lower === '~all') {
      policy = 'softfail (~all)';
    } else if (lower === '?all') {
      policy = 'neutral (?all)';
    } else if (lower === '+all' || lower === 'all') {
      policy = 'pass-all (+all)';
      warnings.push('SPF uses +all/all which permits any IP on the Internet to send mail.');
    } else if (lower.startsWith('include:')) {
      includes.push(token.slice('include:'.length));
      lookups += 1;
    } else if (lower.startsWith('redirect=')) {
      redirect = token.slice('redirect='.length);
      lookups += 1;
    } else if (/^[+\-~?]?(?:a|mx|ptr|exists)(?:[:/]|$)/i.test(lower)) {
      lookups += 1;
      if (/^[+\-~?]?ptr(?:[:/]|$)/i.test(lower)) {
        warnings.push('SPF uses deprecated ptr mechanism (RFC 7208).');
      }
    }
  }

  if (policy === 'missing-all' && !redirect) {
    warnings.push('SPF record has no terminal "all" mechanism or redirect modifier.');
  }
  const exceedsRfc7208Limit = lookups > 10;
  if (exceedsRfc7208Limit) {
    warnings.push(`SPF directly triggers ${lookups} DNS-lookup mechanisms (RFC 7208 maximum is 10).`);
  }

  return {
    present: true,
    record,
    multipleRecords: spfRecords.length > 1,
    policy,
    includes: uniqueStrings(includes),
    redirect,
    estimatedDnsLookups: lookups,
    exceedsRfc7208Limit,
    warnings
  };
}

export function parseDmarcRecord(txtRecords: string[]): DmarcAnalysis {
  const record = txtRecords.find((t) => /^v=DMARC1(?:\s*;|$)/i.test(t.trim()))?.trim() ?? null;
  if (!record) {
    return {
      present: false,
      record: null,
      policy: null,
      subdomainPolicy: null,
      percentage: null,
      adkim: null,
      aspf: null,
      rua: [],
      ruf: [],
      warnings: ['No DMARC record found at _dmarc.<domain>.']
    };
  }

  const tags = new Map<string, string>();
  for (const part of record.split(';')) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    const eq = trimmed.indexOf('=');
    if (eq <= 0) continue;
    tags.set(trimmed.slice(0, eq).trim().toLowerCase(), trimmed.slice(eq + 1).trim());
  }

  const policy = tags.get('p')?.toLowerCase() ?? null;
  const subdomainPolicy = tags.get('sp')?.toLowerCase() ?? null;
  const pctRaw = tags.get('pct');
  const percentage = pctRaw !== undefined && /^\d+$/.test(pctRaw) ? Number(pctRaw) : 100;
  const adkim = tags.get('adkim')?.toLowerCase() ?? null;
  const aspf = tags.get('aspf')?.toLowerCase() ?? null;
  const rua = (tags.get('rua') ?? '')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
  const ruf = (tags.get('ruf') ?? '')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);

  const warnings: string[] = [];
  if (!policy) warnings.push('DMARC record is missing required p= policy tag.');
  else if (policy === 'none') warnings.push('DMARC policy is p=none (monitoring only; does not block spoofing).');
  if (percentage < 100) warnings.push(`DMARC pct=${percentage} applies policy to less than 100% of mail.`);
  if (rua.length === 0) warnings.push('DMARC record has no rua= aggregate reporting address.');

  return {
    present: true,
    record,
    policy,
    subdomainPolicy,
    percentage,
    adkim,
    aspf,
    rua,
    ruf,
    warnings
  };
}

async function resolveDkimSelectors(domain: string, selectors: string[], dns: OsintDnsResolver): Promise<DkimSelectorResult[]> {
  return mapLimit(selectors, 5, async (selector) => {
    const cleanSelector = selector.trim().toLowerCase();
    const host = `${cleanSelector}._domainkey.${domain}`;
    const txt = await dns.resolveTxt(host).catch(() => []);
    const dkim = txt.find((t) => /v=DKIM1|p=/i.test(t)) ?? null;
    if (!dkim) {
      return { selector: cleanSelector, host, present: false, keyType: null, revoked: false, recordPreview: null };
    }
    const keyType = dkim.match(/(?:^|;\s*)k=([^;\s]+)/i)?.[1]?.toLowerCase() ?? 'rsa';
    const pMatch = dkim.match(/(?:^|;\s*)p=([^;\s]*)/i);
    const revoked = Boolean(pMatch && pMatch[1].trim() === '');
    return {
      selector: cleanSelector,
      host,
      present: true,
      keyType,
      revoked,
      recordPreview: dkim.length > 120 ? `${dkim.slice(0, 120)}...` : dkim
    };
  });
}

function gradeEmailPosture(
  spf: SpfAnalysis,
  dmarc: DmarcAnalysis,
  mtaStsPresent: boolean,
  hasMx: boolean
): { grade: 'A' | 'B' | 'C' | 'D' | 'F'; findings: string[] } {
  const findings: string[] = [...spf.warnings, ...dmarc.warnings];

  if (!hasMx && spf.policy === 'hardfail (-all)' && dmarc.policy === 'reject') {
    findings.push('Domain appears parked/non-sending with strict anti-spoofing SPF (-all) and DMARC (reject).');
    return { grade: 'A', findings };
  }

  let score = 0;
  if (spf.present && !spf.multipleRecords && !spf.exceedsRfc7208Limit) {
    if (spf.policy === 'hardfail (-all)') score += 35;
    else if (spf.policy === 'softfail (~all)') score += 28;
    else if (spf.policy === 'neutral (?all)') score += 10;
  }

  if (dmarc.present) {
    if (dmarc.policy === 'reject' && (dmarc.percentage ?? 100) === 100) score += 50;
    else if (dmarc.policy === 'quarantine') score += 38;
    else if (dmarc.policy === 'none') score += 18;
  }

  if (mtaStsPresent) score += 15;
  else findings.push('No MTA-STS record (_mta-sts) detected for enforcing TLS on inbound mail.');

  const grade: 'A' | 'B' | 'C' | 'D' | 'F' = score >= 85 ? 'A' : score >= 65 ? 'B' : score >= 45 ? 'C' : score >= 25 ? 'D' : 'F';
  return { grade, findings };
}

export async function analyzeDnsEmail(
  domainInput: string,
  options?: { dkimSelectors?: string[]; probeCommonDkim?: boolean },
  runtimeOverrides?: PartialOsintRuntime
): Promise<DnsEmailPostureResult> {
  const runtime = createRuntime(runtimeOverrides);
  const domain = normalizeDomain(domainInput);
  const dns = getDnsResolver(runtime);

  const [a, aaaa, cname, mx, ns, txt, soa, caa, dmarcTxt, mtaStsTxt, tlsRptTxt, bimiTxt] = await Promise.all([
    dns.resolve4(domain).catch(() => []),
    dns.resolve6(domain).catch(() => []),
    dns.resolveCname(domain).catch(() => []),
    dns.resolveMx(domain).catch(() => []),
    dns.resolveNs(domain).catch(() => []),
    dns.resolveTxt(domain).catch(() => []),
    dns.resolveSoa(domain).catch(() => null),
    dns.resolveCaa(domain).catch(() => []),
    dns.resolveTxt(`_dmarc.${domain}`).catch(() => []),
    dns.resolveTxt(`_mta-sts.${domain}`).catch(() => []),
    dns.resolveTxt(`_smtp._tls.${domain}`).catch(() => []),
    dns.resolveTxt(`default._bimi.${domain}`).catch(() => [])
  ]);

  const spf = parseSpfRecord(txt);
  const dmarc = parseDmarcRecord(dmarcTxt);
  const mtaStsRecord = mtaStsTxt.find((t) => /^v=STSv1/i.test(t.trim()))?.trim() ?? null;
  const tlsRptRecord = tlsRptTxt.find((t) => /^v=TLSRPTv1/i.test(t.trim()))?.trim() ?? null;
  const bimiRecord = bimiTxt.find((t) => /^v=BIMI1/i.test(t.trim()))?.trim() ?? null;

  const selectorsToCheck =
    options?.dkimSelectors && options.dkimSelectors.length > 0
      ? uniqueStrings(options.dkimSelectors).slice(0, 20)
      : options?.probeCommonDkim
        ? DEFAULT_DKIM_SELECTORS
        : [];
  const dkimAll = selectorsToCheck.length > 0 ? await resolveDkimSelectors(domain, selectorsToCheck, dns) : [];
  const dkim = options?.dkimSelectors?.length ? dkimAll : dkimAll.filter((d) => d.present);

  const mailProviders = detectMailProviders(
    mx.map((m) => m.exchange),
    spf.record
  );
  const { grade, findings } = gradeEmailPosture(spf, dmarc, Boolean(mtaStsRecord), mx.length > 0);

  return {
    domain,
    records: {
      a: uniqueStrings(a),
      aaaa: uniqueStrings(aaaa),
      cname: uniqueStrings(cname),
      mx,
      ns: uniqueStrings(ns.map((n) => n.toLowerCase())),
      txt,
      soa,
      caa
    },
    mailProviders,
    emailSecurity: {
      spf,
      dmarc,
      dkim,
      mtaSts: { present: Boolean(mtaStsRecord), record: mtaStsRecord },
      tlsRpt: { present: Boolean(tlsRptRecord), record: tlsRptRecord },
      bimi: { present: Boolean(bimiRecord), record: bimiRecord },
      grade,
      findings
    }
  };
}
