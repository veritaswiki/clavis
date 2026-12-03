/**
 * Runtime-guarded browser & URL display utilities with zero DOM or Node
 * import-time dependencies so `@clavis/shared` remains pure across all runtimes.
 */

interface MinimalTextarea {
  value: string;
  style: { position: string; opacity: string };
  select: () => void;
  remove: () => void;
}

interface BrowserRuntimeGlobals {
  window?: {
    matchMedia?: (query: string) => { matches: boolean };
  };
  navigator?: {
    clipboard?: {
      writeText?: (text: string) => Promise<void>;
    };
  };
  document?: {
    createElement?: (tag: string) => MinimalTextarea;
    body?: { appendChild: (node: unknown) => void } | null;
    documentElement?: { appendChild: (node: unknown) => void } | null;
    execCommand?: (commandId: string) => boolean;
  };
}

/** Returns true when the active browser environment prefers reduced motion. */
export function prefersReducedMotion(): boolean {
  const g = globalThis as unknown as BrowserRuntimeGlobals;
  return (
    typeof g.window !== 'undefined' &&
    typeof g.window.matchMedia === 'function' &&
    Boolean(g.window.matchMedia('(prefers-reduced-motion: reduce)').matches)
  );
}

/**
 * Copy text to the system clipboard using the async Clipboard API when
 * available, falling back to a temporary `<textarea>` + `execCommand('copy')`
 * for unfocused frames or restricted permissions contexts.
 */
export async function copyToClipboard(text: string): Promise<void> {
  const g = globalThis as unknown as BrowserRuntimeGlobals;
  if (typeof g.navigator?.clipboard?.writeText === 'function') {
    try {
      await g.navigator.clipboard.writeText(text);
      return;
    } catch {
      // Fall back to execCommand when Clipboard API rejects (e.g. unfocused frame).
    }
  }
  const doc = g.document;
  const host = doc?.body ?? doc?.documentElement;
  if (
    !doc ||
    typeof doc.createElement !== 'function' ||
    !host ||
    typeof doc.execCommand !== 'function'
  ) {
    throw new Error('Clipboard API is unavailable in this environment');
  }
  const textarea = doc.createElement('textarea');
  textarea.value = text;
  textarea.style.position = 'fixed';
  textarea.style.opacity = '0';
  host.appendChild(textarea);
  try {
    textarea.select();
    doc.execCommand('copy');
  } finally {
    textarea.remove();
  }
}

/** Strip leading `http(s)://` scheme and `www.` prefix for compact host display. */
export function stripUrlSchemeAndWww(value: string): string {
  return value.replace(/^https?:\/\//i, '').replace(/^www\./i, '');
}
