import net from 'node:net';
import type { PartialOsintRuntime } from '../types';
import { mapLimit, uniqueStrings } from '../utils/concurrency';
import { clampNumber, createRuntime, normalizeDomain, normalizeIp } from '../utils/net';
import { searchCertTransparency, type CertTransparencyResult } from './cert-transparency';
import { analyzeDnsEmail, type DnsEmailPostureResult } from './dns-email';
import { lookupIpAsn, type IpAsnIntelResult } from './ip-asn';
import { lookupDomainRegistration, type DomainRegistrationResult } from './registration';
import { inspectWebTls, type WebTlsProfileResult } from './web-tls';

export interface RelatedDomainSignal {
  domain: string;
  signals: string[];
  evidence: string[];
}

export interface ReverseDomainPivotResult {
  query: string;
  queryType: 'domain' | 'organization' | 'ip';
  relatedDomains: RelatedDomainSignal[];
  sharedInfrastructure: {
    nameservers: string[];
    mailExchanges: string[];
    ips: string[];
    asns: Array<{ number: number; name: string | null }>;
    tlsSanDomains: string[];
    certificateOrganization: string | null;
  };
  limitations: string[];
  warnings: string[];
}

function toApexDomain(host: string): string | null {
  const clean = host.trim().toLowerCase().replace(/^\*\./, '').replace(/\.$/, '');
  if (!clean.includes('.') || net.isIP(clean) !== 0 || clean.includes(' ')) return null;
  const parts = clean.split('.');
  if (parts.length <= 2) return clean;
  const secondLast = parts[parts.length - 2];
  const last = parts[parts.length - 1];
  if (last.length === 2 && ['co', 'com', 'org', 'net', 'gov', 'edu', 'ac', 'go', 'or'].includes(secondLast) && parts.length >= 3) {
    return parts.slice(-3).join('.');
  }
  return parts.slice(-2).join('.');
}

export async function pivotRelatedDomains(
  queryInput: string,
  options?: { queryType?: 'auto' | 'domain' | 'organization' | 'ip'; limit?: number },
  runtimeOverrides?: PartialOsintRuntime
): Promise<ReverseDomainPivotResult> {
  const runtime = createRuntime(runtimeOverrides);
  const raw = queryInput.trim();
  if (!raw) throw new Error('Pivot query must not be empty.');
  const limit = clampNumber(options?.limit ?? 50, 1, 200);

  let queryType: 'domain' | 'organization' | 'ip';
  if (options?.queryType && options.queryType !== 'auto') {
    queryType = options.queryType;
  } else if (net.isIP(raw.replace(/^\[|\]$/g, '')) !== 0) {
    queryType = 'ip';
  } else if (!raw.includes(' ') && raw.includes('.')) {
    queryType = 'domain';
  } else {
    queryType = 'organization';
  }

  const domainSignals = new Map<string, { signals: Set<string>; evidence: Set<string> }>();
  const addSignal = (candidate: string, signal: string, evidence: string): void => {
    const apex = toApexDomain(candidate);
    if (!apex) return;
    let entry = domainSignals.get(apex);
    if (!entry) {
      entry = { signals: new Set(), evidence: new Set() };
      domainSignals.set(apex, entry);
    }
    entry.signals.add(signal);
    entry.evidence.add(evidence);
  };

  const warnings: string[] = [];
  const nameservers: string[] = [];
  const mailExchanges: string[] = [];
  const ips: string[] = [];
  const asns: Array<{ number: number; name: string | null }> = [];
  const tlsSanDomains: string[] = [];
  let certificateOrganization: string | null = null;

  if (queryType === 'organization') {
    try {
      const ct = await searchCertTransparency(raw, { queryType: 'organization', limit: Math.min(limit * 2, 200) }, runtime);
      certificateOrganization = raw;
      for (const host of ct.hosts) {
        addSignal(host.hostname, 'ct_organization_match', `CT cert subject O="${raw}" (${host.hostname})`);
      }
    } catch (error) {
      warnings.push(`Certificate Transparency org search failed: ${error instanceof Error ? error.message : String(error)}`);
    }
  } else if (queryType === 'ip') {
    const { ip } = normalizeIp(raw);
    ips.push(ip);
    try {
      const ipInfo = await lookupIpAsn(ip, { includeDnsbl: false }, runtime);
      if (ipInfo.asn.number) {
        asns.push({ number: ipInfo.asn.number, name: ipInfo.asn.name });
      }
      for (const ptr of ipInfo.reverseDns) {
        addSignal(ptr, 'reverse_dns_ptr', `PTR ${ip} -> ${ptr}`);
      }
      const orgHint = ipInfo.rdap?.organization;
      if (orgHint && orgHint.length >= 3 && !/redacted|privacy/i.test(orgHint)) {
        certificateOrganization = orgHint;
        try {
          const ctOrg = await searchCertTransparency(orgHint, { queryType: 'organization', limit: 60 }, runtime);
          for (const host of ctOrg.hosts) {
            addSignal(host.hostname, 'rdap_org_ct_pivot', `RDAP org "${orgHint}" CT match (${host.hostname})`);
          }
        } catch (error) {
          warnings.push(`CT pivot for RDAP org "${orgHint}" failed: ${error instanceof Error ? error.message : String(error)}`);
        }
      }
    } catch (error) {
      warnings.push(`IP/ASN lookup failed: ${error instanceof Error ? error.message : String(error)}`);
    }
  } else {
    const domain = normalizeDomain(raw);
    const [regRes, dnsRes, ctRes, tlsRes] = await Promise.allSettled([
      lookupDomainRegistration(domain, {}, runtime),
      analyzeDnsEmail(domain, {}, runtime),
      searchCertTransparency(domain, { queryType: 'domain', limit: 100 }, runtime),
      inspectWebTls(`https://${domain}`, { includeRobotsAndSecurityTxt: false }, runtime)
    ]);

    let orgCandidate: string | null = null;

    if (regRes.status === 'fulfilled') {
      nameservers.push(...regRes.value.nameservers);
      if (regRes.value.organization && !regRes.value.privacyRedacted) {
        orgCandidate = regRes.value.organization;
      }
    } else {
      warnings.push(`Registration lookup failed: ${regRes.reason instanceof Error ? regRes.reason.message : String(regRes.reason)}`);
    }

    if (dnsRes.status === 'fulfilled') {
      nameservers.push(...dnsRes.value.records.ns);
      mailExchanges.push(...dnsRes.value.records.mx.map((m) => m.exchange));
      ips.push(...dnsRes.value.records.a, ...dnsRes.value.records.aaaa);
      for (const inc of dnsRes.value.emailSecurity.spf.includes) {
        addSignal(inc, 'spf_include_domain', `SPF include:${inc}`);
      }
    } else {
      warnings.push(`DNS lookup failed: ${dnsRes.reason instanceof Error ? dnsRes.reason.message : String(dnsRes.reason)}`);
    }

    if (ctRes.status === 'fulfilled') {
      for (const apex of ctRes.value.relatedApexDomains) {
        if (apex !== domain) {
          addSignal(apex, 'ct_san_cooccurrence', `Co-occurred in CT logs for ${domain}`);
        }
      }
    } else {
      warnings.push(`CT domain search failed: ${ctRes.reason instanceof Error ? ctRes.reason.message : String(ctRes.reason)}`);
    }

    if (tlsRes.status === 'fulfilled' && tlsRes.value.tls) {
      const certOrg = tlsRes.value.tls.subject.O;
      if (certOrg) {
        certificateOrganization = certOrg;
        orgCandidate = orgCandidate ?? certOrg;
      }
      for (const san of tlsRes.value.tls.subjectAltNames) {
        const apex = toApexDomain(san);
        if (apex) {
          tlsSanDomains.push(apex);
          if (apex !== domain) {
            addSignal(apex, 'live_tls_san_cooccurrence', `Live TLS SAN on ${domain} includes ${san}`);
          }
        }
      }
    } else if (tlsRes.status === 'rejected') {
      warnings.push(`TLS inspection skipped/failed: ${tlsRes.reason instanceof Error ? tlsRes.reason.message : String(tlsRes.reason)}`);
    }

    // Pivot on first 2 IPs for PTR & ASN
    const uniqueIps = uniqueStrings(ips).slice(0, 2);
    const ipDetails = await mapLimit(uniqueIps, 2, (ip) => lookupIpAsn(ip, { includeDnsbl: false }, runtime).catch(() => null));
    for (const detail of ipDetails) {
      if (!detail) continue;
      if (detail.asn.number && !asns.some((a) => a.number === detail.asn.number)) {
        asns.push({ number: detail.asn.number, name: detail.asn.name });
      }
      for (const ptr of detail.reverseDns) {
        const apex = toApexDomain(ptr);
        if (apex && apex !== domain) {
          addSignal(apex, 'shared_ip_ptr', `Shared IP ${detail.query} PTR -> ${ptr}`);
        }
      }
    }

    // Keyless organization-level reverse domain pivot via Certificate Transparency O=
    if (orgCandidate && orgCandidate.length >= 3 && !/redacted|privacy|domains by proxy/i.test(orgCandidate)) {
      try {
        const ctOrg = await searchCertTransparency(orgCandidate, { queryType: 'organization', limit: 80 }, runtime);
        for (const apex of ctOrg.relatedApexDomains) {
          if (apex !== domain) {
            addSignal(apex, 'ct_organization_match', `Certificate org O="${orgCandidate}"`);
          }
        }
      } catch (error) {
        warnings.push(`CT org pivot failed for "${orgCandidate}": ${error instanceof Error ? error.message : String(error)}`);
      }
    }

    // Remove the seed domain itself from relatedDomains list
    domainSignals.delete(domain);
  }

  const relatedDomains: RelatedDomainSignal[] = Array.from(domainSignals.entries())
    .map(([domain, data]) => ({
      domain,
      signals: Array.from(data.signals),
      evidence: Array.from(data.evidence).slice(0, 5)
    }))
    .sort((a, b) => b.signals.length - a.signals.length || a.domain.localeCompare(b.domain))
    .slice(0, limit);

  return {
    query: raw,
    queryType,
    relatedDomains,
    sharedInfrastructure: {
      nameservers: uniqueStrings(nameservers),
      mailExchanges: uniqueStrings(mailExchanges),
      ips: uniqueStrings(ips),
      asns,
      tlsSanDomains: uniqueStrings(tlsSanDomains),
      certificateOrganization
    },
    limitations: [
      'Keyless mode discovers related domains via public Certificate Transparency organization/SAN co-occurrence, DNS/SPF, PTR, and ASN correlations.',
      'Historical WHOIS registrant reverse indexes are largely GDPR-redacted at the protocol level and are intentionally not scraped from anti-bot websites.'
    ],
    warnings
  };
}

export interface PivotGraphNode {
  id: string;
  type: 'domain' | 'subdomain' | 'ip' | 'asn' | 'nameserver' | 'mx' | 'registrar' | 'organization' | 'certificate_san';
  label: string;
}

export interface PivotGraphEdge {
  from: string;
  to: string;
  relation: string;
}

export interface InvestigationReport {
  target: string;
  targetType: 'domain' | 'ip';
  generatedAt: string;
  registration: DomainRegistrationResult | null;
  dnsEmail: DnsEmailPostureResult | null;
  certTransparency: {
    uniqueHostnamesCount: number;
    wildcardCount: number;
    sampleSubdomains: string[];
    relatedApexDomains: string[];
    issuers: Array<{ name: string; count: number }>;
  } | null;
  webTls: WebTlsProfileResult | null;
  ipIntel: IpAsnIntelResult[];
  pivotGraph: {
    nodes: PivotGraphNode[];
    edges: PivotGraphEdge[];
  };
  findings: string[];
  suggestedPivots: string[];
  errors: Array<{ module: string; message: string }>;
}

export async function investigateTarget(
  targetInput: string,
  options?: { includeWebTls?: boolean; includeCertTransparency?: boolean; maxIps?: number },
  runtimeOverrides?: PartialOsintRuntime
): Promise<InvestigationReport> {
  const runtime = createRuntime(runtimeOverrides);
  const raw = targetInput.trim();
  const isIp = net.isIP(raw.replace(/^\[|\]$/g, '')) !== 0;
  const includeWebTls = options?.includeWebTls ?? true;
  const includeCt = options?.includeCertTransparency ?? true;
  const maxIps = clampNumber(options?.maxIps ?? 3, 1, 5);

  const errors: Array<{ module: string; message: string }> = [];
  const findings: string[] = [];
  const suggestedPivots: string[] = [];
  const nodeMap = new Map<string, PivotGraphNode>();
  const edgeSet = new Set<string>();
  const edges: PivotGraphEdge[] = [];

  const addNode = (type: PivotGraphNode['type'], label: string): string => {
    const id = `${type}:${label.toLowerCase()}`;
    if (!nodeMap.has(id)) {
      nodeMap.set(id, { id, type, label });
    }
    return id;
  };

  const addEdge = (from: string, to: string, relation: string): void => {
    const key = `${from}|${relation}|${to}`;
    if (!edgeSet.has(key)) {
      edgeSet.add(key);
      edges.push({ from, to, relation });
    }
  };

  if (isIp) {
    const { ip } = normalizeIp(raw);
    const rootId = addNode('ip', ip);
    let ipResult: IpAsnIntelResult | null = null;
    try {
      ipResult = await lookupIpAsn(ip, { includeDnsbl: false }, runtime);
      if (ipResult.asn.number) {
        const asnId = addNode('asn', `AS${ipResult.asn.number}${ipResult.asn.name ? ` (${ipResult.asn.name})` : ''}`);
        addEdge(rootId, asnId, 'ANNOUNCED_BY');
      }
      if (ipResult.rdap?.organization) {
        const orgId = addNode('organization', ipResult.rdap.organization);
        addEdge(rootId, orgId, 'ALLOCATED_TO');
        suggestedPivots.push(`Run reverse_domain_pivot on organization "${ipResult.rdap.organization}" to find related domains.`);
      }
      for (const ptr of ipResult.reverseDns) {
        const domId = addNode('domain', ptr);
        addEdge(rootId, domId, 'PTR_POINTS_TO');
        suggestedPivots.push(`Run osint_investigate on PTR hostname "${ptr}".`);
      }
      if (ipResult.ipScope && !ipResult.ipScope.isPublic) {
        findings.push(`Target IP ${ip} is non-public (${ipResult.ipScope.reason}); external lookups were skipped.`);
      }
    } catch (error) {
      errors.push({ module: 'ip_asn_intel', message: error instanceof Error ? error.message : String(error) });
    }

    return {
      target: ip,
      targetType: 'ip',
      generatedAt: new Date().toISOString(),
      registration: null,
      dnsEmail: null,
      certTransparency: null,
      webTls: null,
      ipIntel: ipResult ? [ipResult] : [],
      pivotGraph: { nodes: Array.from(nodeMap.values()), edges },
      findings,
      suggestedPivots: uniqueStrings(suggestedPivots),
      errors
    };
  }

  const domain = normalizeDomain(raw);
  const rootId = addNode('domain', domain);

  const [regRes, dnsRes, ctRes, webRes] = await Promise.allSettled([
    lookupDomainRegistration(domain, {}, runtime),
    analyzeDnsEmail(domain, {}, runtime),
    includeCt ? searchCertTransparency(domain, { queryType: 'domain', limit: 50 }, runtime) : Promise.resolve(null),
    includeWebTls ? inspectWebTls(`https://${domain}`, { includeRobotsAndSecurityTxt: true }, runtime) : Promise.resolve(null)
  ]);

  let registration: DomainRegistrationResult | null = null;
  if (regRes.status === 'fulfilled') {
    registration = regRes.value;
    if (registration.registrar) {
      addEdge(rootId, addNode('registrar', registration.registrar), 'REGISTERED_WITH');
    }
    if (registration.organization) {
      addEdge(rootId, addNode('organization', registration.organization), 'REGISTRANT_ORG');
      if (!registration.privacyRedacted) {
        suggestedPivots.push(`Run reverse_domain_pivot on organization "${registration.organization}".`);
      }
    }
    for (const ns of registration.nameservers) {
      addEdge(rootId, addNode('nameserver', ns), 'USES_NS');
    }
    if (registration.daysUntilExpiry !== null && registration.daysUntilExpiry <= 30) {
      findings.push(`Domain expires in ${registration.daysUntilExpiry} day(s) (${registration.expiresAt}).`);
    }
    if (registration.dnssecSigned === false) {
      findings.push('DNSSEC delegation is not signed.');
    }
  } else {
    errors.push({ module: 'domain_registration', message: regRes.reason instanceof Error ? regRes.reason.message : String(regRes.reason) });
  }

  let dnsEmail: DnsEmailPostureResult | null = null;
  const candidateIps: string[] = [];
  if (dnsRes.status === 'fulfilled') {
    dnsEmail = dnsRes.value;
    for (const ip of [...dnsEmail.records.a, ...dnsEmail.records.aaaa]) {
      candidateIps.push(ip);
      addEdge(rootId, addNode('ip', ip), 'RESOLVES_TO');
    }
    for (const ns of dnsEmail.records.ns) {
      addEdge(rootId, addNode('nameserver', ns), 'USES_NS');
    }
    for (const mx of dnsEmail.records.mx) {
      addEdge(rootId, addNode('mx', mx.exchange), 'MAIL_HANDLED_BY');
    }
    if (dnsEmail.emailSecurity.grade === 'D' || dnsEmail.emailSecurity.grade === 'F') {
      findings.push(
        `Weak email authentication posture (grade ${dnsEmail.emailSecurity.grade}): ${dnsEmail.emailSecurity.findings[0] ?? 'missing SPF/DMARC'}`
      );
    }
  } else {
    errors.push({ module: 'dns_email_posture', message: dnsRes.reason instanceof Error ? dnsRes.reason.message : String(dnsRes.reason) });
  }

  let certSummary: InvestigationReport['certTransparency'] = null;
  if (ctRes.status === 'fulfilled' && ctRes.value) {
    const ct: CertTransparencyResult = ctRes.value;
    const concreteSubs = ct.hosts.filter((h) => !h.isWildcard && h.hostname !== domain).slice(0, 15);
    for (const sub of concreteSubs.slice(0, 10)) {
      addEdge(rootId, addNode('subdomain', sub.hostname), 'CT_LOG_SUBDOMAIN');
    }
    for (const apex of ct.relatedApexDomains.filter((d) => d !== domain).slice(0, 10)) {
      addEdge(rootId, addNode('certificate_san', apex), 'CT_SHARED_CERT_DOMAIN');
      suggestedPivots.push(`Inspect co-hosted/related domain "${apex}" found in Certificate Transparency logs.`);
    }
    certSummary = {
      uniqueHostnamesCount: ct.uniqueHostnamesCount,
      wildcardCount: ct.wildcardCount,
      sampleSubdomains: concreteSubs.map((h) => h.hostname),
      relatedApexDomains: ct.relatedApexDomains,
      issuers: ct.issuers.slice(0, 5)
    };
  } else if (ctRes.status === 'rejected') {
    errors.push({
      module: 'cert_transparency_search',
      message: ctRes.reason instanceof Error ? ctRes.reason.message : String(ctRes.reason)
    });
  }

  let webTls: WebTlsProfileResult | null = null;
  if (webRes.status === 'fulfilled' && webRes.value) {
    webTls = webRes.value;
    if (webTls.tls) {
      if (webTls.tls.expired) findings.push(`TLS certificate is expired (${webTls.tls.validTo}).`);
      else if (webTls.tls.expiringSoon) findings.push(`TLS certificate expires in ${webTls.tls.daysRemaining} day(s).`);
      if (webTls.tls.subject.O) {
        addEdge(rootId, addNode('organization', webTls.tls.subject.O), 'TLS_CERT_ORG');
        suggestedPivots.push(`Run reverse_domain_pivot on TLS certificate org "${webTls.tls.subject.O}".`);
      }
      for (const san of webTls.tls.subjectAltNames.slice(0, 10)) {
        if (san !== domain && san !== `*.${domain}`) {
          addEdge(rootId, addNode('certificate_san', san), 'TLS_SAN');
        }
      }
    }
    if (webTls.http && (webTls.http.securityHeaders.grade === 'D' || webTls.http.securityHeaders.grade === 'F')) {
      findings.push(
        `Low HTTP security header grade (${webTls.http.securityHeaders.grade}, score ${webTls.http.securityHeaders.score}/100); missing: ${webTls.http.securityHeaders.missing.join(', ')}.`
      );
    }
  } else if (webRes.status === 'rejected') {
    errors.push({ module: 'web_tls_profile', message: webRes.reason instanceof Error ? webRes.reason.message : String(webRes.reason) });
  }

  const uniqueIps = uniqueStrings(candidateIps).slice(0, maxIps);
  const ipIntel = (
    await mapLimit(uniqueIps, 3, async (ip) => {
      try {
        return await lookupIpAsn(ip, { includeDnsbl: false }, runtime);
      } catch (error) {
        errors.push({ module: `ip_asn_intel(${ip})`, message: error instanceof Error ? error.message : String(error) });
        return null;
      }
    })
  ).filter((item): item is IpAsnIntelResult => item !== null);

  for (const intel of ipIntel) {
    const ipNode = addNode('ip', intel.query);
    if (intel.asn.number) {
      const asnNode = addNode('asn', `AS${intel.asn.number}${intel.asn.name ? ` (${intel.asn.name})` : ''}`);
      addEdge(ipNode, asnNode, 'ANNOUNCED_BY');
    }
    if (intel.rdap?.organization) {
      addEdge(ipNode, addNode('organization', intel.rdap.organization), 'ALLOCATED_TO');
    }
  }

  return {
    target: domain,
    targetType: 'domain',
    generatedAt: new Date().toISOString(),
    registration,
    dnsEmail,
    certTransparency: certSummary,
    webTls,
    ipIntel,
    pivotGraph: { nodes: Array.from(nodeMap.values()), edges },
    findings: uniqueStrings(findings),
    suggestedPivots: uniqueStrings(suggestedPivots).slice(0, 8),
    errors
  };
}
