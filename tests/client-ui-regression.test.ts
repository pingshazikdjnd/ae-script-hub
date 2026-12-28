import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { SandboxSnapshot, VirtualAssetsInput } from '../src/shared/types.ts';
import { buildEmbedIframeSnippet, escapeIframeTitleAttr } from '../src/client/components/EmbedCodeModal.tsx';
import { ScriptUIRenderer } from '../src/client/components/ScriptUIRenderer.tsx';
import { encodeBoundedPosterBlob } from '../src/client/components/VfxUploadModal.tsx';
import { VirtualAssetsBar, type VirtualAssetsUpdater } from '../src/client/components/VirtualAssetsBar.tsx';
import { collectVirtualAssetWhitelist, sanitizeSnapshotAssets } from '../src/client/sandbox/sandbox-client.ts';
import {
  collectBlobUrls,
  computeClearedBundledSlots,
  extractUserAssetOverrides,
  mergeVirtualAssets,
  parseEmbedIdFromPath,
  parseScriptIdFromPath,
  revokeUnusedBlobUrls,
  type VirtualAssetSlot,
} from '../src/client/utils/bundle-assets.ts';
import { VFX_MAX_POSTER_BYTES } from '../src/shared/vfx-utils.ts';

describe('client UI components, routing, asset isolation & upload regression suite', () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it('handles malformed route path encodings cleanly', () => {
    expect(parseScriptIdFromPath('/s/%E0%A4%A')).toBeNull();
    expect(parseEmbedIdFromPath('/embed/%ZZ')).toBeNull();
    expect(parseScriptIdFromPath('/s/demo%20script')).toBe('demo script');
    expect(parseEmbedIdFromPath('/embed/script_1')).toBe('script_1');
  });

  it('isolates bundled vs user assets, tracks clearedBundledSlots, revokes unused blobs, and escapes Embed title', () => {
    const bundledA: VirtualAssetsInput = {
      coverDataUrl: 'data:image/png;base64,SCRIPT_A',
      coverName: 'a.png (包内自带)',
      coverWidth: 800,
      coverHeight: 800,
      lrcText: 'lyrics from A',
      lrcName: 'a.lrc (包内自带)',
      videos: {
        'fxA.mp4': { url: '/api/scripts/A/files/fxA.mp4', name: 'fxA', width: 1280, height: 720, duration: 4 },
      },
    };
    const bundledB: VirtualAssetsInput = {
      coverDataUrl: 'data:image/png;base64,COVER_B',
      coverName: 'cover_b.png (包内自带)',
      coverWidth: 1000,
      coverHeight: 1000,
    };
    const user: VirtualAssetsInput = {
      videoUrl: 'blob:https://app.example/user-vid',
      videoName: 'user.mp4',
      videos: {
        'user.mp4': { url: 'blob:https://app.example/user-vid', name: 'user.mp4', width: 1920, height: 1080, duration: 8 },
      },
    };
    const mergedA = mergeVirtualAssets(bundledA, user);
    expect(mergedA.coverDataUrl).toBe('data:image/png;base64,SCRIPT_A');
    expect(mergedA.lrcText).toBe('lyrics from A');
    expect(mergedA.videoUrl).toBe('blob:https://app.example/user-vid');
    expect(Object.keys(mergedA.videos ?? {})).toEqual(['fxA.mp4', 'user.mp4']);

    // Clear cover slot on Script A -> stays cleared without bouncing back
    let cleared = new Set<VirtualAssetSlot>();
    const afterClearCover: VirtualAssetsInput = {
      ...mergedA,
      coverDataUrl: undefined,
      coverName: undefined,
      coverWidth: undefined,
      coverHeight: undefined,
    };
    cleared = computeClearedBundledSlots(afterClearCover, bundledA, cleared);
    const nextUser = extractUserAssetOverrides(afterClearCover, bundledA, user);
    const mergedAfterClear = mergeVirtualAssets(bundledA, nextUser, cleared);
    expect(cleared.has('cover')).toBe(true);
    expect(mergedAfterClear.coverDataUrl).toBeUndefined();
    expect(mergedAfterClear.lrcText).toBe('lyrics from A');

    // Switch to Script B resets clearedBundledSlots and applies Script B's cover cleanly
    const mergedScriptB = mergeVirtualAssets(bundledB, nextUser, new Set<VirtualAssetSlot>());
    expect(mergedScriptB.coverDataUrl).toBe('data:image/png;base64,COVER_B');
    expect(mergedScriptB.lrcText).toBeUndefined();

    // Blob collection + selective revoke
    const blobs = collectBlobUrls(user);
    expect(blobs).toEqual(['blob:https://app.example/user-vid']);
    const revokeSpy = vi.fn();
    vi.stubGlobal('URL', { revokeObjectURL: revokeSpy });
    revokeUnusedBlobUrls(user, {});
    expect(revokeSpy).toHaveBeenCalledWith('blob:https://app.example/user-vid');

    // EmbedCodeModal title escaping
    const rawTitle = `A & B "test" 'xss'\n<script>\ralert(1)</script>`;
    const escaped = escapeIframeTitleAttr(rawTitle);
    expect(escaped).toBe('A &amp; B &quot;test&quot; &#39;xss&#39; &lt;script&gt; alert(1)&lt;/script&gt;');
    const snippet = buildEmbedIframeSnippet('https://example.com', 's1', rawTitle, 'both', 520);
    expect(snippet).not.toContain('<script>');
    expect(snippet).not.toContain('\n');
    expect(snippet).not.toContain('\r');
    expect(snippet).toContain('&lt;script&gt;');
  });

  it('renders sanitized ScriptUIRenderer trees safely even with malformed uiRoot inputs', () => {
    const wl = collectVirtualAssetWhitelist();

    const arrayRootSnap = sanitizeSnapshotAssets({ uiRoot: [] } as unknown as SandboxSnapshot, wl);
    expect(() =>
      renderToStaticMarkup(
        React.createElement(ScriptUIRenderer, { root: arrayRootSnap.uiRoot, onEvent: () => {} }),
      ),
    ).not.toThrow();

    const malformedUiSnap = sanitizeSnapshotAssets(
      {
        uiRoot: {
          id: '1',
          type: 'dropdownlist',
          visible: true,
          items: 123,
          children: [null, []],
        },
        comps: [],
        logs: [],
      } as unknown as SandboxSnapshot,
      wl,
    );
    const dropdownHtml = renderToStaticMarkup(
      React.createElement(ScriptUIRenderer, { root: malformedUiSnap.uiRoot, onEvent: () => {} }),
    );
    expect(dropdownHtml).toContain('<select');

    const listboxSnap = sanitizeSnapshotAssets(
      {
        uiRoot: {
          id: 'box-1',
          type: 'panel',
          visible: true,
          text: { evil: true },
          children: [
            { id: 'lb', type: 'listbox', visible: true, items: { bad: 1 } },
            { id: 'st', type: 'statictext', visible: true, text: 456 },
          ],
        },
      } as unknown as SandboxSnapshot,
      wl,
    );
    expect(() =>
      renderToStaticMarkup(
        React.createElement(ScriptUIRenderer, { root: listboxSnap.uiRoot, onEvent: () => {} }),
      ),
    ).not.toThrow();
  });

  it('exposes full raster accept list on VirtualAssetsBar, re-encodes oversized VFX posters, and keeps async clear ordering', async () => {
    const barHtml = renderToStaticMarkup(
      React.createElement(VirtualAssetsBar, {
        assets: {},
        onChange: () => {},
        onReset: () => {},
      }),
    );
    expect(barHtml).toContain(
      'accept="image/png,image/jpeg,image/webp,image/gif,image/bmp,image/avif"',
    );

    const mockCanvasFit = {
      toBlob: (cb: (b: Blob | null) => void, _type?: string, quality?: number) => {
        const size = (quality ?? 1) > 0.7 ? VFX_MAX_POSTER_BYTES + 100 : VFX_MAX_POSTER_BYTES - 10;
        cb(new Blob([new Uint8Array(size)], { type: 'image/jpeg' }));
      },
    };
    const fitted = await encodeBoundedPosterBlob(mockCanvasFit, VFX_MAX_POSTER_BYTES);
    expect(fitted).not.toBeNull();
    expect(fitted!.size).toBeLessThanOrEqual(VFX_MAX_POSTER_BYTES);

    const mockCanvasAlwaysBig = {
      toBlob: (cb: (b: Blob | null) => void) => {
        cb(new Blob([new Uint8Array(VFX_MAX_POSTER_BYTES + 50)], { type: 'image/jpeg' }));
      },
    };
    const dropped = await encodeBoundedPosterBlob(mockCanvasAlwaysBig, VFX_MAX_POSTER_BYTES);
    expect(dropped).toBeNull();

    // Real VirtualAssetsBar async picker + concurrent clear never restores cleared slot
    let finishCoverRead!: () => void;
    class MockFileReader {
      result: string | null = null;
      onload: (() => void) | null = null;
      onerror: (() => void) | null = null;
      readAsDataURL() {
        finishCoverRead = () => {
          this.result = 'data:image/png;base64,CCC=';
          this.onload?.();
        };
      }
    }
    class MockImage {
      naturalWidth = 640;
      naturalHeight = 640;
      onload: (() => void) | null = null;
      onerror: (() => void) | null = null;
      set src(_v: string) {
        this.onload?.();
      }
    }
    vi.stubGlobal('FileReader', MockFileReader);
    vi.stubGlobal('Image', MockImage);

    let state: VirtualAssetsInput = {
      videoUrl: 'blob:v-live',
      videoName: 'fx.mp4',
      videos: { 'fx.mp4': { url: 'blob:v-live', name: 'fx.mp4', width: 1280, height: 720, duration: 5 } },
    };
    const onChange = (updater: VirtualAssetsUpdater) => {
      state = typeof updater === 'function' ? updater(state) : updater;
    };

    const findElement = (
      node: unknown,
      pred: (el: { type: unknown; props: Record<string, unknown> }) => boolean,
    ): { type: unknown; props: Record<string, unknown> } | null => {
      if (!node || typeof node !== 'object') return null;
      if (Array.isArray(node)) {
        for (const item of node) {
          const hit = findElement(item, pred);
          if (hit) return hit;
        }
        return null;
      }
      const el = node as { type?: unknown; props?: Record<string, unknown> };
      if (el.props) {
        if (pred({ type: el.type, props: el.props })) return { type: el.type, props: el.props };
        if ('children' in el.props) return findElement(el.props.children, pred);
      }
      return null;
    };

    const vdom = (VirtualAssetsBar as unknown as (p: unknown) => unknown)({
      assets: state,
      onChange,
      onReset: () => {},
    });
    const coverInput = findElement(
      vdom,
      (el) => el.type === 'input' && String(el.props.accept || '').includes('image/png'),
    );
    const clearVideoBtn = findElement(
      vdom,
      (el) => el.type === 'button' && el.props.title === '清除特效短片',
    );
    expect(coverInput).not.toBeNull();
    expect(clearVideoBtn).not.toBeNull();

    const fakeCoverEv = {
      target: {
        files: [{ name: 'cover.png' }],
        value: 'x',
      },
    };
    const pickPromise = (coverInput!.props.onChange as (ev: typeof fakeCoverEv) => Promise<void>)(
      fakeCoverEv,
    );
    (clearVideoBtn!.props.onClick as () => void)();
    expect(state.videoUrl).toBeUndefined();

    finishCoverRead();
    await pickPromise;
    expect(state.coverDataUrl).toBe('data:image/png;base64,CCC=');
    expect(state.videoUrl).toBeUndefined();
    expect(state.videos).toBeUndefined();
  });
});
