import type {
  ScriptDetail,
  ScriptRecord,
  SecurityClassification,
  VirtualAssetsInput,
  VirtualVideoAssetMeta,
} from '../../shared/types.ts';

export function parseScriptIdFromPath(pathname: string): string | null {
  const m = pathname.match(/^\/s\/([^/?#]+)$/);
  if (!m) return null;
  try {
    return decodeURIComponent(m[1]);
  } catch {
    return null;
  }
}

export function parseEmbedIdFromPath(pathname: string): string | null {
  const m = pathname.match(/^\/embed\/([^/?#]+)$/);
  if (!m) return null;
  try {
    return decodeURIComponent(m[1]);
  } catch {
    return null;
  }
}

export function getTier(
  item: Pick<ScriptRecord, 'staticReport' | 'aiAudit' | 'riskLevel'>,
): SecurityClassification {
  if (item.aiAudit?.verdict) return item.aiAudit.verdict;
  if (item.staticReport?.classification) return item.staticReport.classification;
  if (item.riskLevel === 'critical') return 'malicious';
  if (item.riskLevel === 'high') return 'suspicious';
  if (item.riskLevel === 'medium') return 'privileged';
  return 'safe';
}

export type VirtualAssetSlot = 'cover' | 'lrc' | 'audio' | 'video';

export function computeClearedBundledSlots(
  next: VirtualAssetsInput,
  bundled: VirtualAssetsInput,
  prevCleared: ReadonlySet<VirtualAssetSlot>,
): Set<VirtualAssetSlot> {
  const nextCleared = new Set<VirtualAssetSlot>(prevCleared);
  if (next.coverDataUrl) nextCleared.delete('cover');
  else if (bundled.coverDataUrl) nextCleared.add('cover');

  if (next.lrcText) nextCleared.delete('lrc');
  else if (bundled.lrcText) nextCleared.add('lrc');

  if (next.audioName) nextCleared.delete('audio');
  else if (bundled.audioName) nextCleared.add('audio');

  const hasNextVideo = Boolean(
    next.videoUrl || (next.videos && Object.keys(next.videos).length > 0),
  );
  const hasBundledVideo = Boolean(
    bundled.videoUrl || (bundled.videos && Object.keys(bundled.videos).length > 0),
  );
  if (hasNextVideo) nextCleared.delete('video');
  else if (hasBundledVideo) nextCleared.add('video');

  return nextCleared;
}

export function extractUserAssetOverrides(
  next: VirtualAssetsInput,
  bundled: VirtualAssetsInput,
  prevUser: VirtualAssetsInput,
): VirtualAssetsInput {
  const user: VirtualAssetsInput = {};
  if (
    next.coverDataUrl !== undefined &&
    (prevUser.coverDataUrl !== undefined ||
      next.coverDataUrl !== bundled.coverDataUrl ||
      next.coverName !== bundled.coverName)
  ) {
    user.coverDataUrl = next.coverDataUrl;
    user.coverName = next.coverName;
    user.coverWidth = next.coverWidth;
    user.coverHeight = next.coverHeight;
  }
  if (
    next.lrcText !== undefined &&
    (prevUser.lrcText !== undefined ||
      next.lrcText !== bundled.lrcText ||
      next.lrcName !== bundled.lrcName)
  ) {
    user.lrcText = next.lrcText;
    user.lrcName = next.lrcName;
  }
  if (
    next.audioName !== undefined &&
    (prevUser.audioName !== undefined ||
      next.audioName !== bundled.audioName ||
      next.audioDuration !== bundled.audioDuration)
  ) {
    user.audioName = next.audioName;
    user.audioDuration = next.audioDuration;
  }
  if (
    next.videoUrl !== undefined &&
    (prevUser.videoUrl !== undefined ||
      next.videoUrl !== bundled.videoUrl ||
      next.videoName !== bundled.videoName)
  ) {
    user.videoUrl = next.videoUrl;
    user.videoName = next.videoName;
    user.videoWidth = next.videoWidth;
    user.videoHeight = next.videoHeight;
    user.videoDuration = next.videoDuration;
  }
  if (next.videos) {
    const userVideos: Record<string, NonNullable<VirtualAssetsInput['videos']>[string]> = {};
    for (const [k, v] of Object.entries(next.videos)) {
      if (prevUser.videos?.[k] !== undefined || bundled.videos?.[k]?.url !== v.url) {
        userVideos[k] = v;
      }
    }
    if (Object.keys(userVideos).length > 0) {
      user.videos = userVideos;
    }
  }
  return user;
}

export function mergeVirtualAssets(
  bundled: VirtualAssetsInput,
  user: VirtualAssetsInput,
  clearedBundledSlots?: ReadonlySet<VirtualAssetSlot>,
): VirtualAssetsInput {
  const effectiveBundled: VirtualAssetsInput = { ...bundled };
  if (clearedBundledSlots?.has('cover')) {
    delete effectiveBundled.coverDataUrl;
    delete effectiveBundled.coverName;
    delete effectiveBundled.coverWidth;
    delete effectiveBundled.coverHeight;
  }
  if (clearedBundledSlots?.has('lrc')) {
    delete effectiveBundled.lrcText;
    delete effectiveBundled.lrcName;
  }
  if (clearedBundledSlots?.has('audio')) {
    delete effectiveBundled.audioName;
    delete effectiveBundled.audioDuration;
  }
  if (clearedBundledSlots?.has('video')) {
    delete effectiveBundled.videoUrl;
    delete effectiveBundled.videoName;
    delete effectiveBundled.videoWidth;
    delete effectiveBundled.videoHeight;
    delete effectiveBundled.videoDuration;
    delete effectiveBundled.videos;
  }

  const merged: VirtualAssetsInput = { ...effectiveBundled };
  for (const [key, val] of Object.entries(user) as [keyof VirtualAssetsInput, unknown][]) {
    if (key === 'videos') continue;
    if (val !== undefined) {
      (merged as Record<string, unknown>)[key] = val;
    }
  }
  if (effectiveBundled.videos || user.videos) {
    merged.videos = {
      ...(effectiveBundled.videos ?? {}),
      ...(user.videos ?? {}),
    };
  }
  return merged;
}

export function collectBlobUrls(assets?: VirtualAssetsInput | null): string[] {
  if (!assets) return [];
  const urls = new Set<string>();
  if (assets.videoUrl && assets.videoUrl.startsWith('blob:')) {
    urls.add(assets.videoUrl);
  }
  if (assets.coverDataUrl && assets.coverDataUrl.startsWith('blob:')) {
    urls.add(assets.coverDataUrl);
  }
  if (assets.videos) {
    for (const meta of Object.values(assets.videos)) {
      if (meta?.url && meta.url.startsWith('blob:')) {
        urls.add(meta.url);
      }
    }
  }
  return Array.from(urls);
}

export function revokeUnusedBlobUrls(
  prevAssets?: VirtualAssetsInput | null,
  ...retainedAssets: (VirtualAssetsInput | null | undefined)[]
): void {
  if (typeof URL === 'undefined' || typeof URL.revokeObjectURL !== 'function') return;
  const keep = new Set<string>();
  for (const r of retainedAssets) {
    for (const url of collectBlobUrls(r)) {
      keep.add(url);
    }
  }
  for (const url of collectBlobUrls(prevAssets)) {
    if (!keep.has(url)) {
      URL.revokeObjectURL(url);
    }
  }
}

export async function loadBundledPreviewAssets(
  script: ScriptDetail,
  signal?: AbortSignal,
): Promise<VirtualAssetsInput> {
  const out: VirtualAssetsInput = {};
  const assets = (script.files ?? []).filter((f) => f.role === 'asset');
  if (assets.length === 0 || script.isSample || signal?.aborted) return out;

  const coverAsset = assets.find((f) => /\.(png|jpg|jpeg|webp|gif)$/i.test(f.name));
  const lrcAsset = assets.find((f) => /\.(lrc|srt)$/i.test(f.name));

  if (coverAsset) {
    try {
      const res = await fetch(
        `/api/scripts/${encodeURIComponent(script.id)}/files/${encodeURIComponent(coverAsset.name)}`,
        { signal },
      );
      if (res.ok && !signal?.aborted) {
        const blob = await res.blob();
        const dataUrl = await new Promise<string>((resolve, reject) => {
          const reader = new FileReader();
          reader.onload = () => resolve(String(reader.result || ''));
          reader.onerror = () => reject(new Error('read blob failed'));
          reader.readAsDataURL(blob);
        });
        const dims = await new Promise<{ w: number; h: number }>((resolve) => {
          const img = new Image();
          img.onload = () => resolve({ w: img.naturalWidth || 720, h: img.naturalHeight || 720 });
          img.onerror = () => resolve({ w: 720, h: 720 });
          img.src = dataUrl;
        });
        out.coverDataUrl = dataUrl;
        out.coverName = `${coverAsset.name} (包内自带)`;
        out.coverWidth = dims.w;
        out.coverHeight = dims.h;
      }
    } catch {
      // Non-fatal fallback
    }
  }

  if (lrcAsset && !signal?.aborted) {
    try {
      const res = await fetch(
        `/api/scripts/${encodeURIComponent(script.id)}/files/${encodeURIComponent(lrcAsset.name)}`,
        { signal },
      );
      if (res.ok && !signal?.aborted) {
        out.lrcText = await res.text();
        out.lrcName = `${lrcAsset.name} (包内自带)`;
      }
    } catch {
      // Non-fatal fallback
    }
  }

  const videoAssets = assets.filter((f) => /\.(mp4|webm|mov|m4v|ogv)$/i.test(f.name));
  if (videoAssets.length > 0 && typeof document !== 'undefined') {
    const videosMap: Record<string, VirtualVideoAssetMeta> = {};
    for (const vAsset of videoAssets) {
      if (signal?.aborted) break;
      const url = `/api/scripts/${encodeURIComponent(script.id)}/files/${encodeURIComponent(vAsset.name)}`;
      const fallbackMeta: VirtualVideoAssetMeta = {
        url,
        name: `${vAsset.name} (包内自带)`,
        width: 1920,
        height: 1080,
        duration: 6,
      };
      const meta = await new Promise<VirtualVideoAssetMeta>((resolve) => {
        const video = document.createElement('video');
        video.preload = 'metadata';
        video.muted = true;
        let settled = false;
        let timer: ReturnType<typeof setTimeout> | null = setTimeout(() => {
          finish(fallbackMeta);
        }, 4000);
        const onAbort = () => finish(fallbackMeta);
        const cleanup = () => {
          if (timer) {
            clearTimeout(timer);
            timer = null;
          }
          signal?.removeEventListener('abort', onAbort);
          video.onloadedmetadata = null;
          video.onerror = null;
          try {
            video.removeAttribute('src');
            video.load();
          } catch {
            // Ignore cleanup errors
          }
        };
        const finish = (result: VirtualVideoAssetMeta) => {
          if (settled) return;
          settled = true;
          cleanup();
          resolve(result);
        };
        if (signal?.aborted) {
          finish(fallbackMeta);
          return;
        }
        signal?.addEventListener('abort', onAbort, { once: true });
        video.onloadedmetadata = () =>
          finish({
            url,
            name: fallbackMeta.name,
            width: video.videoWidth || 1920,
            height: video.videoHeight || 1080,
            duration: Number.isFinite(video.duration) && video.duration > 0 ? video.duration : 6,
          });
        video.onerror = () => finish(fallbackMeta);
        video.src = url;
      });
      videosMap[vAsset.name] = meta;
    }
    out.videos = videosMap;
    const first = videosMap[videoAssets[0].name];
    if (first) {
      out.videoUrl = first.url;
      out.videoName = first.name;
      out.videoWidth = first.width;
      out.videoHeight = first.height;
      out.videoDuration = first.duration;
    }
  }

  return out;
}
