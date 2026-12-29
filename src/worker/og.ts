import type { SecurityClassification } from '../shared/types.ts';

export interface OgMetaInput {
  title: string;
  description: string;
  author: string;
  url: string;
  tier: SecurityClassification;
}

const TIER_BADGE_TEXT: Record<SecurityClassification, string> = {
  safe: '纯安全脚本',
  privileged: '高权限本地工具',
  suspicious: '需人工复核',
  malicious: '高危隔离',
};

export function escapeHtmlAttr(input: string): string {
  return input
    .replace(/&/g, '&amp;')
    .replace(/"/g, '&quot;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
}

export function injectOgMeta(html: string, meta: OgMetaInput): string {
  const tierLabel = TIER_BADGE_TEXT[meta.tier] ?? 'AE脚本';
  const fullTitle = `${meta.title} [${tierLabel}] — AE Script Hub`;
  const desc = (meta.description || `作者：${meta.author} · 在线可视化预览与安全审计的 After Effects 脚本`).slice(0, 180);

  const safeTitle = escapeHtmlAttr(fullTitle);
  const safeDesc = escapeHtmlAttr(desc);
  const safeUrl = escapeHtmlAttr(meta.url);

  const ogBlock = [
    `<meta name="description" content="${safeDesc}" />`,
    `<meta property="og:type" content="website" />`,
    `<meta property="og:site_name" content="AE Script Hub" />`,
    `<meta property="og:title" content="${safeTitle}" />`,
    `<meta property="og:description" content="${safeDesc}" />`,
    `<meta property="og:url" content="${safeUrl}" />`,
    `<meta name="twitter:card" content="summary" />`,
    `<meta name="twitter:title" content="${safeTitle}" />`,
    `<meta name="twitter:description" content="${safeDesc}" />`,
  ].join('\n    ');

  let out = html.replace(/<title>[\s\S]*?<\/title>/i, () => `<title>${safeTitle}</title>`);
  if (out.includes('</head>')) {
    out = out.replace('</head>', () => `    ${ogBlock}\n  </head>`);
  }
  return out;
}
