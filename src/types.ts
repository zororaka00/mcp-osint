export interface MxRecord {
  exchange: string;
  priority: number;
}

export interface SoaRecord {
  nsname: string;
  hostmaster: string;
  serial: number;
  refresh: number;
  retry: number;
  expire: number;
  minttl: number;
}

export interface CaaRecord {
  critical: number;
  issue?: string;
  issuewild?: string;
  iodef?: string;
  tag?: string;
  value?: string;
}

export interface OsintDnsResolver {
  resolve4(hostname: string): Promise<string[]>;
  resolve6(hostname: string): Promise<string[]>;
  resolveCname(hostname: string): Promise<string[]>;
  resolveMx(hostname: string): Promise<MxRecord[]>;
  resolveNs(hostname: string): Promise<string[]>;
  resolveTxt(hostname: string): Promise<string[]>;
  resolveSoa(hostname: string): Promise<SoaRecord | null>;
  resolveCaa(hostname: string): Promise<CaaRecord[]>;
  resolvePtr(ip: string): Promise<string[]>;
}

export interface TlsCertificateDetails {
  host: string;
  resolvedIp: string;
  port: number;
  protocol: string | null;
  cipher: string | null;
  authorized: boolean;
  authorizationError: string | null;
  subject: Record<string, string>;
  issuer: Record<string, string>;
  subjectAltNames: string[];
  validFrom: string | null;
  validTo: string | null;
  daysRemaining: number | null;
  expired: boolean;
  expiringSoon: boolean;
  serialNumber: string | null;
  fingerprint256: string | null;
  chain: Array<{ subject: string; issuer: string; validTo: string | null }>;
}

export interface WhoisQueryFn {
  (server: string, query: string, timeoutMs: number, port?: number): Promise<string>;
}

export interface TlsInspectFn {
  (host: string, resolvedIp: string, port: number, timeoutMs: number): Promise<TlsCertificateDetails>;
}

export interface OsintEndpoints {
  rdapBootstrapBaseUrl: string;
  rdapFallbackBaseUrl: string;
  crtShBaseUrl: string;
  gravatarBaseUrl: string;
  openpgpBaseUrl: string;
  githubApiBaseUrl: string;
  whoisDefaultHost: string;
  whoisDefaultPort: number;
  dohUrl?: string;
  platformBaseUrlOverrides?: Record<string, string>;
}

export interface OsintRuntime {
  timeoutMs: number;
  userAgent: string;
  allowPrivateNetworks: boolean;
  fetch: typeof globalThis.fetch;
  dns?: OsintDnsResolver;
  whoisQuery?: WhoisQueryFn;
  tlsInspect?: TlsInspectFn;
  endpoints: OsintEndpoints;
}

export type PartialOsintRuntime = Partial<Omit<OsintRuntime, 'endpoints'>> & {
  endpoints?: Partial<OsintEndpoints>;
};
