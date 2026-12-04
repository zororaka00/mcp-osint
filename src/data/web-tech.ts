export interface WebTechMatch {
  name: string;
  category: string;
  evidence: string;
}

interface WebTechRule {
  name: string;
  category: string;
  headers?: Array<{ name: string; pattern?: RegExp }>;
  htmlPatterns?: RegExp[];
  cookiePatterns?: RegExp[];
}

const WEB_TECH_RULES: readonly WebTechRule[] = [
  {
    name: 'Cloudflare',
    category: 'CDN / WAF',
    headers: [{ name: 'cf-ray' }, { name: 'server', pattern: /cloudflare/i }]
  },
  {
    name: 'Fastly',
    category: 'CDN',
    headers: [{ name: 'x-served-by', pattern: /cache-/i }, { name: 'via', pattern: /varnish/i }, { name: 'fastly-debug-digest' }]
  },
  {
    name: 'Amazon CloudFront',
    category: 'CDN',
    headers: [{ name: 'x-amz-cf-id' }, { name: 'via', pattern: /cloudfront/i }]
  },
  {
    name: 'Akamai',
    category: 'CDN / WAF',
    headers: [{ name: 'x-akamai-transformed' }, { name: 'server', pattern: /akamaighost/i }]
  },
  {
    name: 'Vercel',
    category: 'Hosting / Edge',
    headers: [{ name: 'x-vercel-id' }, { name: 'server', pattern: /^vercel$/i }]
  },
  {
    name: 'Netlify',
    category: 'Hosting / Edge',
    headers: [{ name: 'x-nf-request-id' }, { name: 'server', pattern: /^netlify$/i }]
  },
  {
    name: 'GitHub Pages',
    category: 'Hosting',
    headers: [{ name: 'server', pattern: /^github\.com$/i }, { name: 'x-github-request-id' }]
  },
  {
    name: 'Nginx',
    category: 'Web Server',
    headers: [{ name: 'server', pattern: /nginx/i }]
  },
  {
    name: 'Apache HTTP Server',
    category: 'Web Server',
    headers: [{ name: 'server', pattern: /apache/i }]
  },
  {
    name: 'Caddy',
    category: 'Web Server',
    headers: [{ name: 'server', pattern: /^caddy/i }]
  },
  {
    name: 'Microsoft IIS',
    category: 'Web Server',
    headers: [{ name: 'server', pattern: /microsoft-iis/i }]
  },
  {
    name: 'Express',
    category: 'Backend Framework',
    headers: [{ name: 'x-powered-by', pattern: /^express$/i }]
  },
  {
    name: 'PHP',
    category: 'Runtime',
    headers: [{ name: 'x-powered-by', pattern: /php/i }],
    cookiePatterns: [/PHPSESSID=/i]
  },
  {
    name: 'ASP.NET',
    category: 'Backend Framework',
    headers: [{ name: 'x-powered-by', pattern: /asp\.net/i }, { name: 'x-aspnet-version' }]
  },
  {
    name: 'Next.js',
    category: 'Frontend Framework',
    headers: [{ name: 'x-powered-by', pattern: /next\.js/i }, { name: 'x-nextjs-cache' }],
    htmlPatterns: [/__NEXT_DATA__/, /\/_next\/static\//]
  },
  {
    name: 'Nuxt',
    category: 'Frontend Framework',
    htmlPatterns: [/__NUXT__/, /\/_nuxt\//]
  },
  {
    name: 'Astro',
    category: 'Frontend Framework',
    htmlPatterns: [/<meta[^>]+name=["']generator["'][^>]+Astro/i, /astro-island/i]
  },
  {
    name: 'WordPress',
    category: 'CMS',
    headers: [{ name: 'x-pingback', pattern: /xmlrpc\.php/i }],
    htmlPatterns: [/\/wp-content\//i, /\/wp-includes\//i, /<meta[^>]+name=["']generator["'][^>]+WordPress/i]
  },
  {
    name: 'Shopify',
    category: 'Ecommerce',
    headers: [{ name: 'x-shopid' }, { name: 'x-shopify-stage' }],
    htmlPatterns: [/cdn\.shopify\.com/i]
  },
  {
    name: 'Ghost',
    category: 'CMS',
    headers: [{ name: 'x-ghost-cache-status' }],
    htmlPatterns: [/<meta[^>]+name=["']generator["'][^>]+Ghost/i]
  },
  {
    name: 'Docusaurus',
    category: 'Documentation',
    htmlPatterns: [/<meta[^>]+name=["']generator["'][^>]+Docusaurus/i]
  },
  {
    name: 'GitBook',
    category: 'Documentation',
    headers: [{ name: 'x-gitbook-route' }],
    htmlPatterns: [/gitbook\.io/i]
  }
];

export function detectWebTechnologies(headers: Record<string, string>, htmlSnippet: string): WebTechMatch[] {
  const lowerHeaders: Record<string, string> = {};
  for (const [k, v] of Object.entries(headers)) {
    lowerHeaders[k.toLowerCase()] = v;
  }
  const setCookie = lowerHeaders['set-cookie'] ?? '';
  const matches: WebTechMatch[] = [];

  for (const rule of WEB_TECH_RULES) {
    let evidence: string | null = null;
    if (rule.headers) {
      for (const h of rule.headers) {
        const val = lowerHeaders[h.name.toLowerCase()];
        if (val !== undefined && (!h.pattern || h.pattern.test(val))) {
          evidence = h.pattern ? `header:${h.name}=${val.slice(0, 80)}` : `header:${h.name}`;
          break;
        }
      }
    }
    if (!evidence && rule.cookiePatterns) {
      for (const pattern of rule.cookiePatterns) {
        if (pattern.test(setCookie)) {
          evidence = `cookie:${pattern.source}`;
          break;
        }
      }
    }
    if (!evidence && rule.htmlPatterns && htmlSnippet) {
      for (const pattern of rule.htmlPatterns) {
        if (pattern.test(htmlSnippet)) {
          evidence = `html:${pattern.source}`;
          break;
        }
      }
    }
    if (evidence) {
      matches.push({ name: rule.name, category: rule.category, evidence });
    }
  }
  return matches;
}
