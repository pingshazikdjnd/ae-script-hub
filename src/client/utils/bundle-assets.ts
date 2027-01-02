import type {
  ScriptDetail,
  ScriptRecord,
  SecurityClassification,
  VirtualAssetsInput,
  VirtualVideoAssetMeta,
} from '../../shared/types.ts';

const VIDEO_METADATA_PROBE_TIMEOUT_MS = 5000;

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

async function probeVideoAssetMeta(
  url: string,
  assetName: string,
  timeoutMs = VIDEO_METADATA_PROBE_TIMEOUT_MS,
): Promise<VirtualVideoAssetMeta> {
  const fallbackMeta: VirtualVideoAssetMeta = {
    url,
    name: `${assetName} (包内自带)`,
    width: 1920,
    height: 1080,
    duration: 6,
  };
  const video = document.createElement('video');
  video.preload = 'metadata';
  video.muted = true;
  let timer: ReturnType<typeof setTimeout> | null = null;
  try {
    return await new Promise<VirtualVideoAssetMeta>((resolve) => {
      let settled = false;
      const finish = (meta: VirtualVideoAssetMeta) => {
        if (settled) return;
        settled = true;
        resolve(meta);
      };
      timer = setTimeout(() => finish(fallbackMeta), timeoutMs);
      video.onloadedmetadata = () =>
        finish({
          url,
          name: `${assetName} (包内自带)`,
          width: video.videoWidth || 1920,
          height: video.videoHeight || 1080,
          duration: Number.isFinite(video.duration) && video.duration > 0 ? video.duration : 6,
        });
      video.onerror = () => finish(fallbackMeta);
      try {
        video.src = url;
      } catch {
        finish(fallbackMeta);
      }
    });
  } finally {
    if (timer !== null) {
      clearTimeout(timer);
      timer = null;
    }
    video.onloadedmetadata = null;
    video.onerror = null;
    try {
      video.pause();
    } catch {
      // Ignore pause errors on detached/mock video elements
    }
    video.removeAttribute('src');
    try {
      video.load();
    } catch {
      // Ignore load errors on detached/mock video elements
    }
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

export async function loadBundledPreviewAssets(script: ScriptDetail): Promise<VirtualAssetsInput> {
  const out: VirtualAssetsInput = {};
  const assets = (script.files ?? []).filter((f) => f.role === 'asset');
  if (assets.length === 0 || script.isSample) return out;

  const coverAsset = assets.find((f) => /\.(png|jpg|jpeg|webp|gif)$/i.test(f.name));
  const lrcAsset = assets.find((f) => /\.(lrc|srt)$/i.test(f.name));

  if (coverAsset) {
    try {
      const res = await fetch(
        `/api/scripts/${encodeURIComponent(script.id)}/files/${encodeURIComponent(coverAsset.name)}`,
      );
      if (res.ok) {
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

  if (lrcAsset) {
    try {
      const res = await fetch(
        `/api/scripts/${encodeURIComponent(script.id)}/files/${encodeURIComponent(lrcAsset.name)}`,
      );
      if (res.ok) {
        out.lrcText = await res.text();
        out.lrcName = `${lrcAsset.name} (包内自带)`;
      }
    } catch {
      // Non-fatal fallback
    }
  }

  const videoAssets = assets.filter((f) => /\.(mp4|webm|mov|m4v|ogv)$/i.test(f.name));
  if (videoAssets.length > 0 && typeof document !== 'undefined') {
    const entries = await Promise.all(
      videoAssets.map(async (vAsset) => {
        const url = `/api/scripts/${encodeURIComponent(script.id)}/files/${encodeURIComponent(vAsset.name)}`;
        const meta = await probeVideoAssetMeta(url, vAsset.name);
        return [vAsset.name, meta] as const;
      }),
    );
    const videosMap: Record<string, VirtualVideoAssetMeta> = {};
    for (const [name, meta] of entries) {
      videosMap[name] = meta;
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
