import type {
  ScriptDetail,
  ScriptRecord,
  SecurityClassification,
  VirtualAssetsInput,
  VirtualVideoAssetMeta,
} from '../../shared/types.ts';

export function parseScriptIdFromPath(pathname: string): string | null {
  const m = pathname.match(/^\/s\/([^/?#]+)$/);
  return m ? decodeURIComponent(m[1]) : null;
}

export function parseEmbedIdFromPath(pathname: string): string | null {
  const m = pathname.match(/^\/embed\/([^/?#]+)$/);
  return m ? decodeURIComponent(m[1]) : null;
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
    const videosMap: Record<string, VirtualVideoAssetMeta> = {};
    for (const vAsset of videoAssets) {
      const url = `/api/scripts/${encodeURIComponent(script.id)}/files/${encodeURIComponent(vAsset.name)}`;
      const meta = await new Promise<VirtualVideoAssetMeta>((resolve) => {
        const video = document.createElement('video');
        video.preload = 'metadata';
        video.muted = true;
        const done = () =>
          resolve({
            url,
            name: `${vAsset.name} (包内自带)`,
            width: video.videoWidth || 1920,
            height: video.videoHeight || 1080,
            duration: Number.isFinite(video.duration) && video.duration > 0 ? video.duration : 6,
          });
        video.onloadedmetadata = done;
        video.onerror = () =>
          resolve({
            url,
            name: `${vAsset.name} (包内自带)`,
            width: 1920,
            height: 1080,
            duration: 6,
          });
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
