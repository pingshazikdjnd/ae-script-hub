import { afterEach, describe, expect, it, vi } from 'vitest';

interface HookState {
  refs: Array<{ current: unknown }>;
  effects: Array<{
    deps?: unknown[];
    create: () => void | (() => void);
    cleanup?: () => void;
    pending: boolean;
  }>;
  refIdx: number;
  effectIdx: number;
}

const hookState: HookState = {
  refs: [],
  effects: [],
  refIdx: 0,
  effectIdx: 0,
};

function depsChanged(prev?: unknown[], next?: unknown[]): boolean {
  if (!prev || !next || prev.length !== next.length) return true;
  for (let i = 0; i < prev.length; i++) {
    if (!Object.is(prev[i], next[i])) return true;
  }
  return false;
}

vi.mock('react', () => ({
  default: {},
  useRef: (initial: unknown) => {
    const idx = hookState.refIdx++;
    if (!(idx in hookState.refs)) {
      hookState.refs[idx] = { current: initial };
    }
    return hookState.refs[idx];
  },
  useEffect: (create: () => void | (() => void), deps?: unknown[]) => {
    const idx = hookState.effectIdx++;
    const prev = hookState.effects[idx];
    if (!prev || depsChanged(prev.deps, deps)) {
      hookState.effects[idx] = {
        deps,
        create,
        cleanup: prev?.cleanup,
        pending: true,
      };
    }
  },
}));

import { TurnstileWidget } from '../src/client/components/TurnstileWidget.tsx';

function renderWidget(props: { siteKey: string; resetKey?: number; onToken: (t: string) => void }) {
  hookState.refIdx = 0;
  hookState.effectIdx = 0;
  TurnstileWidget(props);
  // Populate containerRef (hookState.refs[0]) before flushing mount/update effects
  if (!hookState.refs[0].current) {
    hookState.refs[0].current = { id: 'mock-turnstile-container' };
  }
  for (const eff of hookState.effects) {
    if (eff.pending) {
      eff.pending = false;
      eff.cleanup?.();
      const nextCleanup = eff.create();
      eff.cleanup = typeof nextCleanup === 'function' ? nextCleanup : undefined;
    }
  }
}

function unmountWidget() {
  for (const eff of hookState.effects) {
    eff.cleanup?.();
    eff.cleanup = undefined;
  }
  hookState.refs = [];
  hookState.effects = [];
}

describe('TurnstileWidget resetKey lifecycle', () => {
  afterEach(() => {
    unmountWidget();
    vi.unstubAllGlobals();
  });

  it('calls window.turnstile.reset and clears token when resetKey increments', () => {
    const renderSpy = vi.fn(() => 'widget-99');
    const resetSpy = vi.fn();
    const removeSpy = vi.fn();
    const onTokenSpy = vi.fn();

    vi.stubGlobal('window', {
      turnstile: {
        render: renderSpy,
        reset: resetSpy,
        remove: removeSpy,
      },
    });

    // Initial render with resetKey = 0 mounts widget but must NOT reset
    renderWidget({ siteKey: 'site-key-123', resetKey: 0, onToken: onTokenSpy });
    expect(renderSpy).toHaveBeenCalledTimes(1);
    expect(resetSpy).not.toHaveBeenCalled();
    expect(onTokenSpy).not.toHaveBeenCalled();

    // Incrementing resetKey -> triggers window.turnstile.reset(widgetId) and onToken('')
    renderWidget({ siteKey: 'site-key-123', resetKey: 1, onToken: onTokenSpy });
    expect(resetSpy).toHaveBeenCalledTimes(1);
    expect(resetSpy).toHaveBeenCalledWith('widget-99');
    expect(onTokenSpy).toHaveBeenCalledTimes(1);
    expect(onTokenSpy).toHaveBeenCalledWith('');

    // Unmount cleans up rendered widget
    unmountWidget();
    expect(removeSpy).toHaveBeenCalledWith('widget-99');
  });
});
