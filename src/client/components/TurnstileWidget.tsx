import React, { useEffect, useRef } from 'react';
import { ShieldCheck } from 'lucide-react';

declare global {
  interface Window {
    turnstile?: {
      render: (
        el: HTMLElement,
        opts: {
          sitekey: string;
          theme?: 'dark' | 'light' | 'auto';
          callback?: (token: string) => void;
          'expired-callback'?: () => void;
          'error-callback'?: () => void;
        },
      ) => string;
      remove?: (widgetId: string) => void;
    };
  }
}

interface TurnstileWidgetProps {
  siteKey: string;
  onToken: (token: string) => void;
}

const SCRIPT_ID = 'cf-turnstile-api-script';

export const TurnstileWidget: React.FC<TurnstileWidgetProps> = ({ siteKey, onToken }) => {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const widgetIdRef = useRef<string | null>(null);
  const onTokenRef = useRef(onToken);
  onTokenRef.current = onToken;

  useEffect(() => {
    if (!siteKey) return;

    const mountWidget = () => {
      if (!containerRef.current || !window.turnstile) return;
      if (widgetIdRef.current && window.turnstile.remove) {
        window.turnstile.remove(widgetIdRef.current);
      }
      widgetIdRef.current = window.turnstile.render(containerRef.current, {
        sitekey: siteKey,
        theme: 'dark',
        callback: (token) => onTokenRef.current(token),
        'expired-callback': () => onTokenRef.current(''),
        'error-callback': () => onTokenRef.current(''),
      });
    };

    if (window.turnstile) {
      mountWidget();
    } else {
      let script = document.getElementById(SCRIPT_ID) as HTMLScriptElement | null;
      if (!script) {
        script = document.createElement('script');
        script.id = SCRIPT_ID;
        script.src = 'https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit';
        script.async = true;
        script.defer = true;
        document.head.appendChild(script);
      }
      script.addEventListener('load', mountWidget);
      return () => {
        script?.removeEventListener('load', mountWidget);
      };
    }

    return () => {
      if (widgetIdRef.current && window.turnstile?.remove) {
        window.turnstile.remove(widgetIdRef.current);
        widgetIdRef.current = null;
      }
    };
  }, [siteKey]);

  if (!siteKey) {
    return (
      <div className="rounded-lg border border-[#2a2a36] bg-[#14141a] px-3 py-2 flex items-center gap-2 text-[11px] text-[#88889d]">
        <ShieldCheck className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
        <span>
          已启用 IP 限流保护（10 分钟内最多 5 次投稿）；部署到 Cloudflare 并填入{' '}
          <code className="text-[#9cb8ff]">TURNSTILE_SITE_KEY</code> 后将自动开启人机验证。
        </span>
      </div>
    );
  }

  return (
    <div className="rounded-lg border border-[#2c2c38] bg-[#14141a] p-3 flex flex-col gap-2">
      <span className="text-[11px] text-[#9c9cb0]">Cloudflare Turnstile 人机验证：</span>
      <div ref={containerRef} />
    </div>
  );
};
