import React, { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import './index.css';
import { App } from './App.tsx';

interface RootErrorBoundaryState {
  hasError: boolean;
  message: string;
}

class RootErrorBoundary extends React.Component<
  { children: React.ReactNode },
  RootErrorBoundaryState
> {
  state: RootErrorBoundaryState = { hasError: false, message: '' };

  static getDerivedStateFromError(error: unknown): RootErrorBoundaryState {
    return {
      hasError: true,
      message: error instanceof Error ? error.message : '页面渲染发生未知错误',
    };
  }

  componentDidCatch(error: unknown, info: React.ErrorInfo): void {
    console.error('[AE Script Hub] Uncaught render error:', error, info.componentStack);
  }

  render() {
    if (this.state.hasError) {
      return (
        <div className="min-h-screen bg-[#131317] text-[#e5e5ec] flex items-center justify-center p-6">
          <div className="max-w-md w-full rounded-xl border border-rose-500/35 bg-[#1a1a22] p-6 space-y-4 shadow-2xl">
            <h1 className="text-base font-semibold text-white">页面渲染出现异常</h1>
            <p className="text-xs text-[#a0a0b4] leading-relaxed">
              工作台遇到未捕获的界面错误，可尝试恢复或刷新页面。
            </p>
            {this.state.message && (
              <pre className="rounded bg-[#111116] border border-[#2c2c38] p-2.5 text-[11px] font-mono text-rose-300 whitespace-pre-wrap break-all">
                {this.state.message}
              </pre>
            )}
            <div className="flex items-center gap-2 pt-1">
              <button
                type="button"
                onClick={() => this.setState({ hasError: false, message: '' })}
                className="px-3.5 py-2 rounded-md border border-[#343442] bg-[#22222c] hover:bg-[#2d2d3a] text-xs text-[#d6d6e4] cursor-pointer"
              >
                尝试恢复
              </button>
              <button
                type="button"
                onClick={() => window.location.reload()}
                className="px-3.5 py-2 rounded-md bg-[#4f7cff] hover:bg-[#3f6ef7] text-xs font-medium text-white cursor-pointer"
              >
                刷新页面
              </button>
            </div>
          </div>
        </div>
      );
    }
    return this.props.children;
  }
}

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <RootErrorBoundary>
      <App />
    </RootErrorBoundary>
  </StrictMode>,
);
