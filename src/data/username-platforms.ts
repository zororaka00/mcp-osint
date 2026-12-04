export interface UsernamePlatformSpec {
  id: string;
  name: string;
  category: 'code' | 'package' | 'community' | 'identity' | 'ai' | 'writing';
  baseUrl: string;
  checkPath: string;
  profilePath: string;
  method?: 'GET' | 'HEAD';
  mode: 'json' | 'status';
  headers?: Record<string, string>;
  /** For JSON endpoints, inspect parsed payload to confirm account existence and extract metadata */
  extractProfile?: (payload: unknown, username: string) => { exists: boolean; displayName?: string; bio?: string; url?: string };
  /** For status endpoints, optional substrings that indicate a soft-404 not-found page */
  notFoundPatterns?: RegExp[];
  /** A search with no results does not establish that an account is absent. */
  emptyResultIsInconclusive?: boolean;
}

function asRecord(value: unknown): Record<string, unknown> | null {
  return value && typeof value === 'object' && !Array.isArray(value) ? (value as Record<string, unknown>) : null;
}

function asString(value: unknown): string | undefined {
  return typeof value === 'string' && value.trim() ? value.trim() : undefined;
}

/**
 * Curated catalog of open-web and developer platforms exposing stable, keyless public endpoints.
 * Deliberately excludes ToS-restricted social scrapers (Instagram, TikTok, X/Twitter, LinkedIn).
 */
export const USERNAME_PLATFORMS: readonly UsernamePlatformSpec[] = [
  {
    id: 'github',
    name: 'GitHub',
    category: 'code',
    baseUrl: 'https://api.github.com',
    checkPath: '/users/{u}',
    profilePath: 'https://github.com/{u}',
    mode: 'json',
    headers: { Accept: 'application/vnd.github+json' },
    extractProfile: (payload) => {
      const obj = asRecord(payload);
      if (!obj || !asString(obj.login)) return { exists: false };
      return {
        exists: true,
        displayName: asString(obj.name) ?? asString(obj.login),
        bio: asString(obj.bio),
        url: asString(obj.html_url)
      };
    }
  },
  {
    id: 'gitlab',
    name: 'GitLab',
    category: 'code',
    baseUrl: 'https://gitlab.com',
    checkPath: '/api/v4/users?username={u}',
    profilePath: 'https://gitlab.com/{u}',
    mode: 'json',
    extractProfile: (payload, username) => {
      if (!Array.isArray(payload) || payload.length === 0) return { exists: false };
      const match = payload.map(asRecord).find((item) => item && asString(item.username)?.toLowerCase() === username.toLowerCase());
      if (!match) return { exists: false };
      return {
        exists: true,
        displayName: asString(match.name) ?? asString(match.username),
        url: asString(match.web_url)
      };
    }
  },
  {
    id: 'codeberg',
    name: 'Codeberg',
    category: 'code',
    baseUrl: 'https://codeberg.org',
    checkPath: '/api/v1/users/{u}',
    profilePath: 'https://codeberg.org/{u}',
    mode: 'json',
    extractProfile: (payload) => {
      const obj = asRecord(payload);
      if (!obj || !asString(obj.login)) return { exists: false };
      return {
        exists: true,
        displayName: asString(obj.full_name) ?? asString(obj.login),
        bio: asString(obj.description)
      };
    }
  },
  {
    id: 'npm',
    name: 'npm',
    category: 'package',
    baseUrl: 'https://registry.npmjs.org',
    checkPath: '/-/v1/search?text=maintainer:{u}&size=1',
    profilePath: 'https://www.npmjs.com/~{u}',
    mode: 'json',
    emptyResultIsInconclusive: true,
    extractProfile: (payload) => {
      const obj = asRecord(payload);
      const total = typeof obj?.total === 'number' ? obj.total : 0;
      return { exists: total > 0 };
    }
  },
  {
    id: 'pypi',
    name: 'PyPI',
    category: 'package',
    baseUrl: 'https://pypi.org',
    checkPath: '/user/{u}/',
    profilePath: 'https://pypi.org/user/{u}/',
    mode: 'status',
    notFoundPatterns: [/page not found/i]
  },
  {
    id: 'crates',
    name: 'crates.io',
    category: 'package',
    baseUrl: 'https://crates.io',
    checkPath: '/api/v1/users/{u}',
    profilePath: 'https://crates.io/users/{u}',
    mode: 'json',
    extractProfile: (payload) => {
      const obj = asRecord(payload);
      const user = asRecord(obj?.user);
      if (!user || !asString(user.login)) return { exists: false };
      return {
        exists: true,
        displayName: asString(user.name) ?? asString(user.login),
        url: asString(user.url)
      };
    }
  },
  {
    id: 'rubygems',
    name: 'RubyGems',
    category: 'package',
    baseUrl: 'https://rubygems.org',
    checkPath: '/api/v1/profiles/{u}.json',
    profilePath: 'https://rubygems.org/profiles/{u}',
    mode: 'json',
    extractProfile: (payload) => {
      const obj = asRecord(payload);
      if (!obj || !asString(obj.handle)) return { exists: false };
      return { exists: true, displayName: asString(obj.handle) };
    }
  },
  {
    id: 'dockerhub',
    name: 'Docker Hub',
    category: 'package',
    baseUrl: 'https://hub.docker.com',
    checkPath: '/v2/users/{u}/',
    profilePath: 'https://hub.docker.com/u/{u}',
    mode: 'json',
    extractProfile: (payload) => {
      const obj = asRecord(payload);
      if (!obj || !asString(obj.username)) return { exists: false };
      return { exists: true, displayName: asString(obj.full_name) ?? asString(obj.username) };
    }
  },
  {
    id: 'huggingface',
    name: 'Hugging Face',
    category: 'ai',
    baseUrl: 'https://huggingface.co',
    checkPath: '/api/users/{u}/overview',
    profilePath: 'https://huggingface.co/{u}',
    mode: 'json',
    extractProfile: (payload) => {
      const obj = asRecord(payload);
      if (!obj || !asString(obj.user)) return { exists: false };
      return { exists: true, displayName: asString(obj.fullname) ?? asString(obj.user), bio: asString(obj.details) };
    }
  },
  {
    id: 'hackernews',
    name: 'Hacker News',
    category: 'community',
    baseUrl: 'https://hacker-news.firebaseio.com',
    checkPath: '/v0/user/{u}.json',
    profilePath: 'https://news.ycombinator.com/user?id={u}',
    mode: 'json',
    extractProfile: (payload) => {
      const obj = asRecord(payload);
      if (!obj || !asString(obj.id)) return { exists: false };
      return { exists: true, displayName: asString(obj.id), bio: asString(obj.about) };
    }
  },
  {
    id: 'devto',
    name: 'DEV Community',
    category: 'writing',
    baseUrl: 'https://dev.to',
    checkPath: '/api/users/by_username?url={u}',
    profilePath: 'https://dev.to/{u}',
    mode: 'json',
    extractProfile: (payload) => {
      const obj = asRecord(payload);
      if (!obj || !asString(obj.username)) return { exists: false };
      return { exists: true, displayName: asString(obj.name) ?? asString(obj.username), bio: asString(obj.summary) };
    }
  },
  {
    id: 'reddit',
    name: 'Reddit',
    category: 'community',
    baseUrl: 'https://www.reddit.com',
    checkPath: '/user/{u}/about.json',
    profilePath: 'https://www.reddit.com/user/{u}',
    mode: 'json',
    extractProfile: (payload) => {
      const obj = asRecord(payload);
      const data = asRecord(obj?.data);
      if (!data || !asString(data.name) || data.is_suspended === true) return { exists: false };
      return { exists: true, displayName: asString(data.name) };
    }
  },
  {
    id: 'keybase',
    name: 'Keybase',
    category: 'identity',
    baseUrl: 'https://keybase.io',
    checkPath: '/_/api/1.0/user/lookup.json?usernames={u}&fields=basics,profile',
    profilePath: 'https://keybase.io/{u}',
    mode: 'json',
    extractProfile: (payload) => {
      const obj = asRecord(payload);
      const them = Array.isArray(obj?.them) ? obj.them : [];
      const first = asRecord(them[0]);
      const basics = asRecord(first?.basics);
      const profile = asRecord(first?.profile);
      if (!basics || !asString(basics.username)) return { exists: false };
      return {
        exists: true,
        displayName: asString(profile?.full_name) ?? asString(basics.username),
        bio: asString(profile?.bio)
      };
    }
  },
  {
    id: 'gravatar',
    name: 'Gravatar',
    category: 'identity',
    baseUrl: 'https://gravatar.com',
    checkPath: '/{u}.json',
    profilePath: 'https://gravatar.com/{u}',
    mode: 'json',
    extractProfile: (payload) => {
      const obj = asRecord(payload);
      const entries = Array.isArray(obj?.entry) ? obj.entry : [];
      const first = asRecord(entries[0]);
      if (!first) return { exists: false };
      return {
        exists: true,
        displayName: asString(first.displayName) ?? asString(first.preferredUsername),
        bio: asString(first.aboutMe),
        url: asString(first.profileUrl)
      };
    }
  },
  {
    id: 'wikipedia',
    name: 'Wikipedia',
    category: 'community',
    baseUrl: 'https://en.wikipedia.org',
    checkPath: '/w/api.php?action=query&list=users&ususers={u}&format=json',
    profilePath: 'https://en.wikipedia.org/wiki/User:{u}',
    mode: 'json',
    extractProfile: (payload) => {
      const obj = asRecord(payload);
      const query = asRecord(obj?.query);
      const users = Array.isArray(query?.users) ? query.users : [];
      const first = asRecord(users[0]);
      if (!first || first.missing !== undefined || first.invalid !== undefined) return { exists: false };
      return { exists: true, displayName: asString(first.name) };
    }
  },
  {
    id: 'packagist',
    name: 'Packagist',
    category: 'package',
    baseUrl: 'https://packagist.org',
    checkPath: '/users/{u}/',
    profilePath: 'https://packagist.org/users/{u}/',
    mode: 'status',
    notFoundPatterns: [/user not found/i, /404/i]
  },
  {
    id: 'launchpad',
    name: 'Launchpad',
    category: 'code',
    baseUrl: 'https://api.launchpad.net',
    checkPath: '/1.0/~{u}',
    profilePath: 'https://launchpad.net/~{u}',
    mode: 'json',
    extractProfile: (payload) => {
      const obj = asRecord(payload);
      if (!obj || !asString(obj.name)) return { exists: false };
      return { exists: true, displayName: asString(obj.display_name) ?? asString(obj.name), url: asString(obj.web_link) };
    }
  },
  {
    id: 'medium',
    name: 'Medium',
    category: 'writing',
    baseUrl: 'https://medium.com',
    checkPath: '/@{u}?format=json',
    profilePath: 'https://medium.com/@{u}',
    mode: 'status',
    notFoundPatterns: [/"error":\s*"User not found"/i, /page not found/i]
  }
];
