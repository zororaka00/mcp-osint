export { createOsintServer, registerOsintTools } from './server';
export { version } from './version';

export {
  clearRdapBootstrapCache,
  defaultWhoisQuery,
  extractVcardFields,
  fetchIanaBootstrap,
  lookupDomainRegistration,
  parseRdapDomainResponse,
  parseWhoisText
} from './modules/registration';
export type { DomainRegistrationResult, IanaRdapBootstrap } from './modules/registration';

export { analyzeDnsEmail, parseDmarcRecord, parseSpfRecord } from './modules/dns-email';
export type { DkimSelectorResult, DmarcAnalysis, DnsEmailPostureResult, SpfAnalysis } from './modules/dns-email';

export { searchCertTransparency } from './modules/cert-transparency';
export type { CertTransparencyHost, CertTransparencyResult } from './modules/cert-transparency';

export { defaultTlsInspect, evaluateSecurityHeaders, inspectWebTls } from './modules/web-tls';
export type { SecurityHeadersAnalysis, WebTlsProfileResult } from './modules/web-tls';

export { classifyDnsblResponse, lookupIpAsn, parseCymruAsnTxt, parseCymruOriginTxt } from './modules/ip-asn';
export type { DnsblCheckResult, IpAsnIntelResult } from './modules/ip-asn';

export { checkEmailPassive } from './modules/email-intel';
export type { EmailPassiveResult } from './modules/email-intel';

export { listSupportedUsernamePlatforms, searchUsername } from './modules/username';
export type { UsernamePlatformCheck, UsernameSearchResult } from './modules/username';

export { investigateTarget, pivotRelatedDomains } from './modules/pivot';
export type { InvestigationReport, PivotGraphEdge, PivotGraphNode, RelatedDomainSignal, ReverseDomainPivotResult } from './modules/pivot';

export { detectMailProviders } from './data/mail-providers';
export { detectWebTechnologies } from './data/web-tech';
export type { WebTechMatch } from './data/web-tech';
export { DISPOSABLE_EMAIL_DOMAINS, ROLE_BASED_LOCAL_PARTS } from './data/disposable-domains';
export { USERNAME_PLATFORMS } from './data/username-platforms';
export type { UsernamePlatformSpec } from './data/username-platforms';

export {
  assertPublicTarget,
  classifyIpScope,
  createRuntime,
  encodeZBase32,
  expandIpv6Groups,
  getDnsResolver,
  isPrivateHostname,
  isPublicIp,
  normalizeAsn,
  normalizeDomain,
  normalizeEmail,
  normalizeHostOrUrl,
  normalizeIp,
  normalizeUsername,
  reverseIpForDns,
  safeFetch
} from './utils/net';
export type { SafeFetchOptions, SafeFetchResult } from './utils/net';

export type {
  CaaRecord,
  MxRecord,
  OsintDnsResolver,
  OsintEndpoints,
  OsintRuntime,
  PartialOsintRuntime,
  SoaRecord,
  TlsCertificateDetails,
  TlsInspectFn,
  WhoisQueryFn
} from './types';
