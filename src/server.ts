import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { z } from 'zod';
import { searchCertTransparency } from './modules/cert-transparency';
import { analyzeDnsEmail } from './modules/dns-email';
import { checkEmailPassive } from './modules/email-intel';
import { lookupIpAsn } from './modules/ip-asn';
import { investigateTarget, pivotRelatedDomains } from './modules/pivot';
import { lookupDomainRegistration } from './modules/registration';
import { listSupportedUsernamePlatforms, searchUsername } from './modules/username';
import { inspectWebTls } from './modules/web-tls';
import type { PartialOsintRuntime } from './types';
import { version } from './version';

interface ToolResult {
  [key: string]: unknown;
  content: Array<{ type: 'text'; text: string }>;
  isError?: boolean;
}

const READ_ONLY_ANNOTATIONS = {
  readOnlyHint: true,
  destructiveHint: false,
  idempotentHint: true,
  openWorldHint: true
} as const;

function success(value: unknown): ToolResult {
  return { content: [{ type: 'text', text: JSON.stringify(value, null, 2) }] };
}

function failure(error: unknown): ToolResult {
  const message = error instanceof Error ? error.message : String(error);
  return { content: [{ type: 'text', text: `Error: ${message}` }], isError: true };
}

async function handled(run: () => Promise<unknown>): Promise<ToolResult> {
  try {
    return success(await run());
  } catch (error) {
    return failure(error);
  }
}

export function registerOsintTools(server: McpServer, runtimeOverrides?: PartialOsintRuntime): void {
  server.registerTool(
    'domain_registration',
    {
      title: 'Domain registration (RDAP + WHOIS)',
      description:
        'Look up domain registration metadata via IANA RDAP with automatic port-43 WHOIS fallback. Zero API keys required. Returns registrar, dates, age/expiry, EPP statuses, nameservers, DNSSEC status, and privacy redaction state.',
      inputSchema: {
        domain: z.string().min(3).describe('Domain name or URL (for example example.com)'),
        preferWhoisFallback: z.boolean().default(true).describe('Fall back to native TCP port-43 WHOIS if RDAP is unavailable for the TLD')
      },
      annotations: READ_ONLY_ANNOTATIONS
    },
    ({ domain, preferWhoisFallback }) => handled(() => lookupDomainRegistration(domain, { preferWhoisFallback }, runtimeOverrides))
  );

  server.registerTool(
    'dns_email_posture',
    {
      title: 'DNS records & email authentication posture',
      description:
        'Query A, AAAA, CNAME, MX, NS, TXT, SOA, and CAA records and evaluate email security (SPF RFC 7208 lookup count, DMARC, optional DKIM selectors, MTA-STS, TLS-RPT, BIMI, and mail provider detection). Zero API keys required.',
      inputSchema: {
        domain: z.string().min(3).describe('Domain name to inspect'),
        dkimSelectors: z
          .array(z.string().min(1))
          .max(20)
          .optional()
          .describe('Optional list of specific DKIM selectors to probe (<selector>._domainkey.<domain>)'),
        probeCommonDkim: z
          .boolean()
          .default(false)
          .describe('When true and dkimSelectors is omitted, probe common selectors (google, selector1, selector2, default, k1, etc.)')
      },
      annotations: READ_ONLY_ANNOTATIONS
    },
    ({ domain, dkimSelectors, probeCommonDkim }) =>
      handled(() => analyzeDnsEmail(domain, { dkimSelectors, probeCommonDkim }, runtimeOverrides))
  );

  server.registerTool(
    'cert_transparency_search',
    {
      title: 'Certificate Transparency log search',
      description:
        'Search public Certificate Transparency logs (crt.sh) by domain (subdomains and SANs) or by organization name (O=). Zero API keys required. Deduplicates hostnames, summarizes issuers, and can optionally resolve active DNS.',
      inputSchema: {
        query: z.string().min(2).describe('Domain name (when queryType=domain) or organization name (when queryType=organization)'),
        queryType: z
          .enum(['domain', 'organization'])
          .default('domain')
          .describe('Search certificates for a domain/subdomains or by certificate Subject Organization'),
        includeExpired: z.boolean().default(true).describe('Include expired historical certificates'),
        includeWildcards: z.boolean().default(true).describe('Include wildcard (*.domain) hostnames'),
        limit: z.coerce.number().int().min(1).max(500).default(100).describe('Maximum hostnames to return'),
        resolveActive: z
          .boolean()
          .default(false)
          .describe('Resolve DNS A/AAAA for up to 30 concrete discovered hostnames to mark active hosts')
      },
      annotations: READ_ONLY_ANNOTATIONS
    },
    ({ query, queryType, includeExpired, includeWildcards, limit, resolveActive }) =>
      handled(() => searchCertTransparency(query, { queryType, includeExpired, includeWildcards, limit, resolveActive }, runtimeOverrides))
  );

  server.registerTool(
    'web_tls_profile',
    {
      title: 'Passive TLS certificate & HTTP security profile',
      description:
        'Inspect a public HTTPS/HTTP target with SSRF protection (blocks private, loopback, and metadata IPs on initial host and redirects). Returns live TLS certificate/SANs/expiry, HTTP security headers grade, passive technology fingerprints, robots.txt, and security.txt.',
      inputSchema: {
        target: z.string().min(3).describe('Public hostname or http(s) URL (for example https://example.com)'),
        includeRobotsAndSecurityTxt: z.boolean().default(true).describe('Also inspect /robots.txt and /.well-known/security.txt')
      },
      annotations: READ_ONLY_ANNOTATIONS
    },
    ({ target, includeRobotsAndSecurityTxt }) => handled(() => inspectWebTls(target, { includeRobotsAndSecurityTxt }, runtimeOverrides))
  );

  server.registerTool(
    'ip_asn_intel',
    {
      title: 'IP & ASN network intelligence',
      description:
        'Look up an IPv4/IPv6 address or ASN (for example 1.1.1.1 or AS13335) using pure-DNS Team Cymru ASN mapping, IANA RDAP network/RIR records, Reverse DNS (PTR), and optional DNSBL reputation checks. Zero API keys required.',
      inputSchema: {
        target: z.string().min(2).describe('IPv4 address, IPv6 address, or ASN (for example 8.8.8.8 or AS15169)'),
        includeDnsbl: z
          .boolean()
          .default(false)
          .describe('When true for a public IPv4 address, query public DNSBL zones (classifies open-resolver refusals cleanly)')
      },
      annotations: READ_ONLY_ANNOTATIONS
    },
    ({ target, includeDnsbl }) => handled(() => lookupIpAsn(target, { includeDnsbl }, runtimeOverrides))
  );

  server.registerTool(
    'email_passive_check',
    {
      title: 'Passive email intelligence & hygiene check',
      description:
        'Passively inspect an email address without SMTP probing or API keys: syntax and alias normalization, disposable/role detection, domain MX/SPF/DMARC posture, Gravatar SHA-256 profile, OpenPGP WKD/keyserver, and public GitHub match.',
      inputSchema: {
        email: z.string().min(5).describe('Email address to inspect passively'),
        includePublicProfiles: z
          .boolean()
          .default(true)
          .describe('Check public keyless sources (Gravatar, OpenPGP WKD/keyserver, and GitHub public search)')
      },
      annotations: READ_ONLY_ANNOTATIONS
    },
    ({ email, includePublicProfiles }) => handled(() => checkEmailPassive(email, { includePublicProfiles }, runtimeOverrides))
  );

  server.registerTool(
    'username_search',
    {
      title: 'Public open-web username search',
      description:
        'Check a username across built-in open-web and developer platforms (GitHub, GitLab, npm, PyPI, crates.io, Hacker News, Reddit, DEV, Keybase, Docker Hub, Hugging Face, Codeberg, Gravatar, Wikipedia, etc.) with zero API keys and clean found/not_found/unknown classification.',
      inputSchema: {
        username: z.string().min(1).max(64).describe('Public handle or username (leading @ is stripped)'),
        platforms: z
          .array(z.string().min(1))
          .max(20)
          .optional()
          .describe(
            `Optional subset of platform IDs to check (${listSupportedUsernamePlatforms()
              .map((p) => p.id)
              .join(', ')})`
          ),
        categories: z
          .array(z.enum(['code', 'package', 'community', 'identity', 'ai', 'writing']))
          .optional()
          .describe('Optional platform categories to filter when platforms is omitted')
      },
      annotations: READ_ONLY_ANNOTATIONS
    },
    ({ username, platforms, categories }) => handled(() => searchUsername(username, { platforms, categories }, runtimeOverrides))
  );

  server.registerTool(
    'reverse_domain_pivot',
    {
      title: 'Keyless reverse-infrastructure domain pivot',
      description:
        'Discover related domains and shared infrastructure from a domain, organization name, or IP address using keyless public signals (Certificate Transparency org/SAN co-occurrence, live TLS SANs, SPF includes, PTR, and ASN clustering). Check warnings for incomplete results.',
      inputSchema: {
        query: z.string().min(2).describe('Domain name, organization name, or IP address to pivot from'),
        queryType: z
          .enum(['auto', 'domain', 'organization', 'ip'])
          .default('auto')
          .describe('Interpret query automatically or force domain, organization, or ip mode'),
        limit: z.coerce.number().int().min(1).max(200).default(50).describe('Maximum related domains to return')
      },
      annotations: READ_ONLY_ANNOTATIONS
    },
    ({ query, queryType, limit }) => handled(() => pivotRelatedDomains(query, { queryType, limit }, runtimeOverrides))
  );

  server.registerTool(
    'osint_investigate',
    {
      title: 'All-in-one passive OSINT entity graph investigation',
      description:
        'Run a coordinated passive OSINT investigation for a domain or IP (registration RDAP/WHOIS, DNS/email security, Certificate Transparency, TLS/HTTP profile, and IP/ASN) and return a structured entity-relationship pivot graph, hygiene findings, and suggested next pivots. Zero API keys required. Check errors for incomplete results.',
      inputSchema: {
        target: z.string().min(3).describe('Domain name or public IP address to investigate'),
        includeWebTls: z.boolean().default(true).describe('Include direct SSRF-guarded TLS and HTTP security header profiling'),
        includeCertTransparency: z.boolean().default(true).describe('Include Certificate Transparency subdomain and SAN discovery'),
        maxIps: z.coerce.number().int().min(1).max(5).default(3).describe('Maximum resolved IPs to enrich with ASN and RDAP metadata')
      },
      annotations: READ_ONLY_ANNOTATIONS
    },
    ({ target, includeWebTls, includeCertTransparency, maxIps }) =>
      handled(() => investigateTarget(target, { includeWebTls, includeCertTransparency, maxIps }, runtimeOverrides))
  );
}

export function createOsintServer(runtimeOverrides?: PartialOsintRuntime): McpServer {
  const server = new McpServer(
    { name: 'mcp-osint', version },
    {
      instructions:
        'Passive zero-API-key OSINT toolkit for domains, DNS/email security, Certificate Transparency, TLS/HTTP profiling, IP/ASN intel, passive email checks, open-web usernames, and entity pivoting. All tools are read-only and enforce SSRF guards against private/loopback/metadata networks. Present OSINT correlations as passive signals and verify independently.'
    }
  );
  registerOsintTools(server, runtimeOverrides);
  return server;
}
