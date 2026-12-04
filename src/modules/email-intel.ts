import { createHash } from 'node:crypto';
import { DISPOSABLE_EMAIL_DOMAINS, ROLE_BASED_LOCAL_PARTS } from '../data/disposable-domains';
import type { PartialOsintRuntime } from '../types';
import { createRuntime, encodeZBase32, normalizeEmail, safeFetch, stripTrailingSlash } from '../utils/net';
import { analyzeDnsEmail } from './dns-email';

export interface EmailPassiveResult {
  email: string;
  canonicalEmail: string;
  localPart: string;
  domain: string;
  syntaxValid: true;
  hasPlusTag: boolean;
  plusTag: string | null;
  isRoleBased: boolean;
  isDisposable: boolean;
  deliverableDomain: boolean;
  mailProviders: string[];
  emailSecurityGrade: 'A' | 'B' | 'C' | 'D' | 'F';
  mxRecords: Array<{ exchange: string; priority: number }>;
  gravatar: {
    sha256: string;
    profileFound: boolean;
    displayName: string | null;
    profileUrl: string | null;
    avatarUrl: string;
  };
  openpgp: {
    wkdHash: string;
    wkdFound: boolean;
    wkdUrl: string | null;
    keyserverFound: boolean;
    keyserverUrl: string | null;
  };
  github: {
    checked: boolean;
    rateLimited: boolean;
    matches: Array<{ login: string; profileUrl: string }>;
  };
  notes: string[];
}

export async function checkEmailPassive(
  emailInput: string,
  options?: { includePublicProfiles?: boolean },
  runtimeOverrides?: PartialOsintRuntime
): Promise<EmailPassiveResult> {
  const runtime = createRuntime(runtimeOverrides);
  const parsed = normalizeEmail(emailInput);
  const includePublicProfiles = options?.includePublicProfiles ?? true;

  const baseLocal = parsed.localPart.toLowerCase().split('+', 1)[0] ?? parsed.localPart.toLowerCase();
  const isRoleBased = ROLE_BASED_LOCAL_PARTS.has(baseLocal);
  const isDisposable = DISPOSABLE_EMAIL_DOMAINS.has(parsed.domain);

  const sha256 = createHash('sha256').update(parsed.email.toLowerCase()).digest('hex');
  const wkdHash = encodeZBase32(createHash('sha1').update(parsed.localPart.toLowerCase()).digest());
  const avatarUrl = `${stripTrailingSlash(runtime.endpoints.gravatarBaseUrl)}/avatar/${sha256}?d=404`;

  const dnsPromise = analyzeDnsEmail(parsed.domain, {}, runtime);

  const gravatarPromise = includePublicProfiles
    ? safeFetch(
        `${stripTrailingSlash(runtime.endpoints.gravatarBaseUrl)}/${sha256}.json`,
        { headers: { Accept: 'application/json' }, enforcePublicTarget: false, maxBytes: 128 * 1024 },
        runtime
      )
        .then((res) => {
          if (res.status !== 200) return { profileFound: false, displayName: null, profileUrl: null };
          const data = JSON.parse(res.body) as { entry?: Array<{ displayName?: string; preferredUsername?: string; profileUrl?: string }> };
          const first = Array.isArray(data.entry) ? data.entry[0] : undefined;
          return {
            profileFound: Boolean(first),
            displayName: first?.displayName ?? first?.preferredUsername ?? null,
            profileUrl: first?.profileUrl ?? null
          };
        })
        .catch(() => ({ profileFound: false, displayName: null, profileUrl: null }))
    : Promise.resolve({ profileFound: false, displayName: null, profileUrl: null });

  const wkdDirectUrl = `https://${parsed.domain}/.well-known/openpgpkey/hu/${wkdHash}?l=${encodeURIComponent(parsed.localPart.toLowerCase())}`;
  const wkdPromise = includePublicProfiles
    ? safeFetch(
        wkdDirectUrl,
        { method: 'HEAD', enforcePublicTarget: true, maxRedirects: 2, timeoutMs: Math.min(runtime.timeoutMs, 5_000) },
        runtime
      )
        .then((res) => ({ found: res.status === 200, url: res.status === 200 ? res.finalUrl : null }))
        .catch(() => ({ found: false, url: null }))
    : Promise.resolve({ found: false, url: null });

  const openpgpUrl = `${stripTrailingSlash(runtime.endpoints.openpgpBaseUrl)}/vks/v1/by-email/${encodeURIComponent(parsed.email.toLowerCase())}`;
  const openpgpKeyserverPromise = includePublicProfiles
    ? safeFetch(
        openpgpUrl,
        { method: 'HEAD', enforcePublicTarget: false, maxRedirects: 2, timeoutMs: Math.min(runtime.timeoutMs, 5_000) },
        runtime
      )
        .then((res) => ({ found: res.status === 200, url: res.status === 200 ? openpgpUrl : null }))
        .catch(() => ({ found: false, url: null }))
    : Promise.resolve({ found: false, url: null });

  const githubPromise = includePublicProfiles
    ? safeFetch(
        `${stripTrailingSlash(runtime.endpoints.githubApiBaseUrl)}/search/users?q=${encodeURIComponent(`${parsed.email.toLowerCase()} in:email`)}&per_page=3`,
        {
          headers: { Accept: 'application/vnd.github+json' },
          enforcePublicTarget: false,
          maxBytes: 128 * 1024,
          timeoutMs: Math.min(runtime.timeoutMs, 5_000)
        },
        runtime
      )
        .then((res) => {
          if (res.status === 403 || res.status === 429) {
            return { checked: true, rateLimited: true, matches: [] as Array<{ login: string; profileUrl: string }> };
          }
          if (res.status !== 200) {
            return { checked: true, rateLimited: false, matches: [] as Array<{ login: string; profileUrl: string }> };
          }
          const payload = JSON.parse(res.body) as { items?: Array<{ login?: string; html_url?: string }> };
          const matches = (payload.items ?? [])
            .filter((item) => typeof item.login === 'string' && typeof item.html_url === 'string')
            .map((item) => ({ login: item.login as string, profileUrl: item.html_url as string }));
          return { checked: true, rateLimited: false, matches };
        })
        .catch(() => ({ checked: false, rateLimited: false, matches: [] as Array<{ login: string; profileUrl: string }> }))
    : Promise.resolve({ checked: false, rateLimited: false, matches: [] as Array<{ login: string; profileUrl: string }> });

  const [dnsResult, gravatarInfo, wkdInfo, keyserverInfo, githubInfo] = await Promise.all([
    dnsPromise,
    gravatarPromise,
    wkdPromise,
    openpgpKeyserverPromise,
    githubPromise
  ]);

  const notes: string[] = [
    'Passive check only: no SMTP mailbox probing (VRFY/RCPT) was performed; domain MX reachability does not guarantee the individual mailbox exists.'
  ];
  if (isDisposable) notes.push(`Domain "${parsed.domain}" is in the built-in disposable email domain list.`);
  if (githubInfo.rateLimited) notes.push('GitHub unauthenticated search API rate limit reached; other checks completed normally.');

  return {
    email: parsed.email,
    canonicalEmail: parsed.canonicalEmail,
    localPart: parsed.localPart,
    domain: parsed.domain,
    syntaxValid: true,
    hasPlusTag: parsed.hasPlusTag,
    plusTag: parsed.plusTag,
    isRoleBased,
    isDisposable,
    deliverableDomain: dnsResult.records.mx.length > 0,
    mailProviders: dnsResult.mailProviders,
    emailSecurityGrade: dnsResult.emailSecurity.grade,
    mxRecords: dnsResult.records.mx,
    gravatar: {
      sha256,
      profileFound: gravatarInfo.profileFound,
      displayName: gravatarInfo.displayName,
      profileUrl: gravatarInfo.profileUrl,
      avatarUrl
    },
    openpgp: {
      wkdHash,
      wkdFound: wkdInfo.found,
      wkdUrl: wkdInfo.url,
      keyserverFound: keyserverInfo.found,
      keyserverUrl: keyserverInfo.url
    },
    github: githubInfo,
    notes
  };
}
