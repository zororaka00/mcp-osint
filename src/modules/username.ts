import { USERNAME_PLATFORMS, type UsernamePlatformSpec } from '../data/username-platforms';
import type { OsintRuntime, PartialOsintRuntime } from '../types';
import { mapLimit } from '../utils/concurrency';
import { clampNumber, createRuntime, normalizeUsername, safeFetch, stripTrailingSlash } from '../utils/net';

export interface UsernamePlatformCheck {
  platform: string;
  name: string;
  category: UsernamePlatformSpec['category'];
  status: 'found' | 'not_found' | 'unknown';
  profileUrl: string;
  httpStatus: number | null;
  displayName?: string;
  bio?: string;
  note?: string;
}

export interface UsernameSearchResult {
  username: string;
  checkedCount: number;
  foundCount: number;
  notFoundCount: number;
  unknownCount: number;
  found: UsernamePlatformCheck[];
  results: UsernamePlatformCheck[];
}

export function listSupportedUsernamePlatforms(): Array<{ id: string; name: string; category: string }> {
  return USERNAME_PLATFORMS.map((p) => ({ id: p.id, name: p.name, category: p.category }));
}

async function checkSinglePlatform(spec: UsernamePlatformSpec, username: string, runtime: OsintRuntime): Promise<UsernamePlatformCheck> {
  const encoded = encodeURIComponent(username);
  const overrideBase = runtime.endpoints.platformBaseUrlOverrides?.[spec.id];
  const baseUrl = stripTrailingSlash(overrideBase ?? spec.baseUrl);
  const checkUrl = `${baseUrl}${spec.checkPath.replace(/\{u\}/g, encoded)}`;
  const profileUrl = spec.profilePath.replace(/\{u\}/g, encoded);

  try {
    const res = await safeFetch(
      checkUrl,
      {
        method: spec.method ?? 'GET',
        headers: {
          Accept: spec.mode === 'json' ? 'application/json' : 'text/html,application/json;q=0.9,*/*;q=0.8',
          ...spec.headers
        },
        enforcePublicTarget: false,
        maxBytes: 128 * 1024,
        maxRedirects: 3,
        timeoutMs: Math.min(runtime.timeoutMs, 7_000)
      },
      runtime
    );

    if (res.status === 404 || res.status === 410) {
      if (spec.emptyResultIsInconclusive) {
        return {
          platform: spec.id,
          name: spec.name,
          category: spec.category,
          status: 'unknown',
          profileUrl,
          httpStatus: res.status,
          note: 'Search endpoint unavailable; account existence cannot be determined'
        };
      }
      return { platform: spec.id, name: spec.name, category: spec.category, status: 'not_found', profileUrl, httpStatus: res.status };
    }
    if (res.status === 403 || res.status === 429 || res.status >= 500) {
      return {
        platform: spec.id,
        name: spec.name,
        category: spec.category,
        status: 'unknown',
        profileUrl,
        httpStatus: res.status,
        note: res.status === 429 || res.status === 403 ? 'Rate-limited or blocked by platform' : `Upstream HTTP ${res.status}`
      };
    }

    if (spec.mode === 'json' && spec.extractProfile) {
      let parsed: unknown;
      try {
        parsed = JSON.parse(res.body);
      } catch {
        return {
          platform: spec.id,
          name: spec.name,
          category: spec.category,
          status: 'unknown',
          profileUrl,
          httpStatus: res.status,
          note: 'Platform returned non-JSON response'
        };
      }
      const extracted = spec.extractProfile(parsed, username);
      if (!extracted.exists) {
        if (spec.emptyResultIsInconclusive) {
          return {
            platform: spec.id,
            name: spec.name,
            category: spec.category,
            status: 'unknown',
            profileUrl,
            httpStatus: res.status,
            note: 'No matching maintained packages; account existence cannot be determined'
          };
        }
        return { platform: spec.id, name: spec.name, category: spec.category, status: 'not_found', profileUrl, httpStatus: res.status };
      }
      return {
        platform: spec.id,
        name: spec.name,
        category: spec.category,
        status: 'found',
        profileUrl: extracted.url ?? profileUrl,
        httpStatus: res.status,
        displayName: extracted.displayName,
        bio: extracted.bio ? extracted.bio.slice(0, 200) : undefined
      };
    }

    if (res.status === 200) {
      const softNotFound = spec.notFoundPatterns?.some((pattern) => pattern.test(res.body));
      return {
        platform: spec.id,
        name: spec.name,
        category: spec.category,
        status: softNotFound ? 'not_found' : 'found',
        profileUrl,
        httpStatus: res.status
      };
    }

    return {
      platform: spec.id,
      name: spec.name,
      category: spec.category,
      status: 'unknown',
      profileUrl,
      httpStatus: res.status,
      note: `Unexpected HTTP ${res.status}`
    };
  } catch (error) {
    return {
      platform: spec.id,
      name: spec.name,
      category: spec.category,
      status: 'unknown',
      profileUrl,
      httpStatus: null,
      note: error instanceof Error ? error.message : String(error)
    };
  }
}

export async function searchUsername(
  usernameInput: string,
  options?: {
    platforms?: string[];
    categories?: Array<UsernamePlatformSpec['category']>;
    concurrency?: number;
  },
  runtimeOverrides?: PartialOsintRuntime
): Promise<UsernameSearchResult> {
  const runtime = createRuntime(runtimeOverrides);
  const username = normalizeUsername(usernameInput);
  const concurrency = clampNumber(options?.concurrency ?? 6, 1, 10);

  let selected = USERNAME_PLATFORMS;
  if (options?.platforms && options.platforms.length > 0) {
    const wanted = new Set(options.platforms.map((p) => p.trim().toLowerCase()));
    selected = selected.filter((p) => wanted.has(p.id));
    if (selected.length === 0) {
      const valid = USERNAME_PLATFORMS.map((p) => p.id).join(', ');
      throw new Error(`No matching platforms selected. Supported platform IDs: ${valid}`);
    }
  } else if (options?.categories && options.categories.length > 0) {
    const wantedCats = new Set(options.categories);
    selected = selected.filter((p) => wantedCats.has(p.category));
  }

  const results = await mapLimit(selected, concurrency, (spec) => checkSinglePlatform(spec, username, runtime));
  const found = results.filter((r) => r.status === 'found');
  const notFoundCount = results.filter((r) => r.status === 'not_found').length;
  const unknownCount = results.filter((r) => r.status === 'unknown').length;

  return {
    username,
    checkedCount: results.length,
    foundCount: found.length,
    notFoundCount,
    unknownCount,
    found,
    results
  };
}
