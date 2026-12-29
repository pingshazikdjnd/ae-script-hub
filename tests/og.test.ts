import { describe, expect, it } from 'vitest';
import { escapeHtmlAttr, injectOgMeta } from '../src/worker/og.ts';

describe('Dynamic OG Meta injector', () => {
  it('escapes special HTML characters safely', () => {
    expect(escapeHtmlAttr(`A "B" <script>&</script>`)).toBe('A &quot;B&quot; &lt;script&gt;&amp;&lt;/script&gt;');
  });

  it('replaces title and injects Open Graph + Twitter tags into SPA HTML', () => {
    const baseHtml = `<!doctype html><html><head><title>AE Script Hub</title></head><body><div id="root"></div></body></html>`;
    const out = injectOgMeta(baseHtml, {
      title: '慢慢喜欢你 · 黑胶可视化',
      description: '自动生成黑胶唱片与57柱频谱',
      author: '奶绿',
      url: 'https://ae.example.com/s/123',
      tier: 'privileged',
    });
    expect(out).toContain('<title>慢慢喜欢你 · 黑胶可视化 [高权限本地工具] — AE Script Hub</title>');
    expect(out).toContain('property="og:title" content="慢慢喜欢你 · 黑胶可视化 [高权限本地工具] — AE Script Hub"');
    expect(out).toContain('property="og:description" content="自动生成黑胶唱片与57柱频谱"');
    expect(out).toContain('property="og:url" content="https://ae.example.com/s/123"');
    expect(out).toContain('name="twitter:card" content="summary"');
  });

  it('does not interpret $ replacement patterns ($&, $\', $`, $1) in title or description', () => {
    const baseHtml = `<!doctype html><html><head><title>AE Script Hub</title></head><body><div id="root"></div></body></html>`;
    const out = injectOgMeta(baseHtml, {
      title: "Price $& $' $` $1 $$",
      description: "Desc $' $& $$",
      author: 'tester',
      url: 'https://ae.example.com/s/123',
      tier: 'safe',
    });
    expect(out.match(/<head>/g)).toHaveLength(1);
    expect(out.match(/<\/head>/g)).toHaveLength(1);
    expect(out.match(/<body/g)).toHaveLength(1);
    expect(out).toContain(`<title>Price $&amp; $' $\` $1 $$ [纯安全脚本] — AE Script Hub</title>`);
    expect(out).toContain(`content="Desc $' $&amp; $$"`);
  });
});
