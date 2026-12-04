export interface MailProviderRule {
  name: string;
  mxPatterns: RegExp[];
  spfPatterns?: RegExp[];
}

export const MAIL_PROVIDER_RULES: readonly MailProviderRule[] = [
  {
    name: 'Google Workspace / Gmail',
    mxPatterns: [/\.google\.com$/i, /\.googlemail\.com$/i, /^smtp\.google\.com$/i],
    spfPatterns: [/_spf\.google\.com/i]
  },
  {
    name: 'Microsoft 365 / Exchange Online',
    mxPatterns: [/\.mail\.protection\.outlook\.com$/i, /\.olc\.protection\.outlook\.com$/i],
    spfPatterns: [/spf\.protection\.outlook\.com/i]
  },
  {
    name: 'Proton Mail',
    mxPatterns: [/\.protonmail\.ch$/i],
    spfPatterns: [/_spf\.protonmail\.ch/i]
  },
  {
    name: 'Fastmail',
    mxPatterns: [/\.messagingengine\.com$/i],
    spfPatterns: [/spf\.messagingengine\.com/i]
  },
  {
    name: 'Cloudflare Email Routing',
    mxPatterns: [/\.mx\.cloudflare\.net$/i],
    spfPatterns: [/_spf\.mx\.cloudflare\.net/i]
  },
  {
    name: 'Zoho Mail',
    mxPatterns: [/\.zoho\.(com|eu|in|com\.au|jp)$/i],
    spfPatterns: [/zoho\.(com|eu|in)/i]
  },
  {
    name: 'Amazon SES / WorkMail',
    mxPatterns: [/\.awsapps\.com$/i, /inbound-smtp\..+\.amazonaws\.com$/i],
    spfPatterns: [/amazonses\.com/i]
  },
  {
    name: 'Mimecast',
    mxPatterns: [/\.mimecast\.com$/i],
    spfPatterns: [/mimecast\.com/i]
  },
  {
    name: 'Proofpoint',
    mxPatterns: [/\.pphosted\.com$/i, /\.ppe-hosted\.com$/i],
    spfPatterns: [/pphosted\.com/i]
  },
  {
    name: 'Mailgun',
    mxPatterns: [/\.mailgun\.org$/i],
    spfPatterns: [/mailgun\.org/i]
  },
  {
    name: 'SendGrid',
    mxPatterns: [/\.sendgrid\.net$/i],
    spfPatterns: [/sendgrid\.net/i]
  },
  {
    name: 'Postmark',
    mxPatterns: [/\.mtasv\.net$/i],
    spfPatterns: [/spf\.mtasv\.net/i]
  },
  {
    name: 'iCloud Mail',
    mxPatterns: [/\.mail\.icloud\.com$/i],
    spfPatterns: [/icloud\.com/i]
  },
  {
    name: 'Yahoo / AOL Mail',
    mxPatterns: [/\.yahoodns\.net$/i, /\.am0\.yahoodns\.net$/i],
    spfPatterns: [/spf\.mail\.yahoo\.com/i]
  },
  {
    name: 'Yandex Mail',
    mxPatterns: [/mx\.yandex\.(net|ru)$/i],
    spfPatterns: [/_spf\.yandex\.net/i]
  },
  {
    name: 'Migadu',
    mxPatterns: [/\.migadu\.com$/i],
    spfPatterns: [/spf\.migadu\.com/i]
  },
  {
    name: 'ImprovMX',
    mxPatterns: [/\.improvmx\.com$/i],
    spfPatterns: [/spf\.improvmx\.com/i]
  },
  {
    name: 'Tuta Mail',
    mxPatterns: [/\.tutanota\.de$/i],
    spfPatterns: [/tutanota\.de/i]
  }
];

export function detectMailProviders(mxHosts: string[], spfRecord: string | null): string[] {
  const matched = new Set<string>();
  for (const rule of MAIL_PROVIDER_RULES) {
    if (mxHosts.some((host) => rule.mxPatterns.some((pattern) => pattern.test(host)))) {
      matched.add(rule.name);
      continue;
    }
    if (spfRecord && rule.spfPatterns?.some((pattern) => pattern.test(spfRecord))) {
      matched.add(rule.name);
    }
  }
  return Array.from(matched);
}
