import React, { useEffect, useRef } from 'react';
import { basicSetup } from 'codemirror';
import { javascript } from '@codemirror/lang-javascript';
import { oneDark } from '@codemirror/theme-one-dark';
import { Compartment, EditorState, RangeSetBuilder, StateEffect, StateField } from '@codemirror/state';
import { Decoration, type DecorationSet, EditorView } from '@codemirror/view';
import type { RiskLevel } from '../../shared/types.ts';

export interface HighlightedLine {
  line: number;
  severity: RiskLevel;
}

export interface JumpRequest {
  line: number;
  nonce: number;
}

interface CodeEditorProps {
  value: string;
  onChange?: (next: string) => void;
  readOnly?: boolean;
  highlightedLines?: HighlightedLine[];
  jumpRequest?: JumpRequest | null;
}

const setHighlightsEffect = StateEffect.define<HighlightedLine[]>();

const dangerLineDeco = Decoration.line({ class: 'cm-ae-risk-danger' });
const warnLineDeco = Decoration.line({ class: 'cm-ae-risk-warn' });

const riskHighlightField = StateField.define<DecorationSet>({
  create() {
    return Decoration.none;
  },
  update(decos, tr) {
    for (const eff of tr.effects) {
      if (eff.is(setHighlightsEffect)) {
        const builder = new RangeSetBuilder<Decoration>();
        const sorted = [...eff.value]
          .filter((item) => item.line >= 1 && item.line <= tr.state.doc.lines)
          .sort((a, b) => a.line - b.line);
        const seen = new Set<number>();
        for (const item of sorted) {
          if (seen.has(item.line)) continue;
          seen.add(item.line);
          const lineInfo = tr.state.doc.line(item.line);
          const isDanger = item.severity === 'critical' || item.severity === 'high';
          builder.add(lineInfo.from, lineInfo.from, isDanger ? dangerLineDeco : warnLineDeco);
        }
        return builder.finish();
      }
    }
    return decos.map(tr.changes);
  },
  provide: (f) => EditorView.decorations.from(f),
});

const studioTheme = EditorView.theme({
  '&': {
    height: '360px',
    fontSize: '12px',
    backgroundColor: '#101014',
    borderRadius: '0.5rem',
    border: '1px solid #2a2a36',
    overflow: 'hidden',
  },
  '.cm-scroller': {
    fontFamily: 'ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace',
    lineHeight: '1.55',
  },
  '.cm-gutters': {
    backgroundColor: '#14141a',
    borderRight: '1px solid #252530',
    color: '#636378',
  },
  '.cm-activeLineGutter': {
    backgroundColor: '#1e2233',
    color: '#9db8ff',
  },
  '.cm-activeLine': {
    backgroundColor: 'rgba(79, 124, 255, 0.08)',
  },
  '.cm-ae-risk-danger': {
    backgroundColor: 'rgba(244, 63, 94, 0.16)',
    borderLeft: '2px solid rgba(244, 63, 94, 0.8)',
  },
  '.cm-ae-risk-warn': {
    backgroundColor: 'rgba(245, 158, 11, 0.13)',
    borderLeft: '2px solid rgba(245, 158, 11, 0.75)',
  },
});

export const CodeEditor: React.FC<CodeEditorProps> = ({
  value,
  onChange,
  readOnly = false,
  highlightedLines = [],
  jumpRequest,
}) => {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const viewRef = useRef<EditorView | null>(null);
  const readOnlyComp = useRef(new Compartment());
  const syncingExternalRef = useRef(false);
  const onChangeRef = useRef(onChange);
  onChangeRef.current = onChange;

  useEffect(() => {
    if (!containerRef.current) return;

    const state = EditorState.create({
      doc: value,
      extensions: [
        basicSetup,
        javascript(),
        oneDark,
        studioTheme,
        riskHighlightField,
        readOnlyComp.current.of(EditorState.readOnly.of(readOnly)),
        EditorView.updateListener.of((update) => {
          if (update.docChanged && !syncingExternalRef.current && onChangeRef.current) {
            onChangeRef.current(update.state.doc.toString());
          }
        }),
      ],
    });

    const view = new EditorView({
      state,
      parent: containerRef.current,
    });
    viewRef.current = view;

    return () => {
      view.destroy();
      viewRef.current = null;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // Sync readOnly changes
  useEffect(() => {
    const view = viewRef.current;
    if (!view) return;
    view.dispatch({
      effects: readOnlyComp.current.reconfigure(EditorState.readOnly.of(readOnly)),
    });
  }, [readOnly]);

  // Sync external document changes (e.g. switching scripts/files)
  useEffect(() => {
    const view = viewRef.current;
    if (!view) return;
    const current = view.state.doc.toString();
    if (current !== value) {
      syncingExternalRef.current = true;
      try {
        view.dispatch({
          changes: { from: 0, to: current.length, insert: value },
        });
      } finally {
        syncingExternalRef.current = false;
      }
    }
  }, [value]);

  // Apply AST risk-line highlights
  useEffect(() => {
    const view = viewRef.current;
    if (!view) return;
    view.dispatch({
      effects: setHighlightsEffect.of(highlightedLines),
    });
  }, [highlightedLines, value]);

  // Jump & scroll smoothly to a requested line
  useEffect(() => {
    const view = viewRef.current;
    if (!view || !jumpRequest) return;
    const totalLines = view.state.doc.lines;
    const targetLine = Math.max(1, Math.min(totalLines, jumpRequest.line));
    const lineInfo = view.state.doc.line(targetLine);
    view.dispatch({
      selection: { anchor: lineInfo.from, head: lineInfo.to },
      effects: EditorView.scrollIntoView(lineInfo.from, { y: 'center' }),
    });
    view.focus();
  }, [jumpRequest]);

  return <div ref={containerRef} className="w-full" />;
};
