/**
 * Canonical pure-data SVG icon geometry shared across Web Console, Chrome
 * Extension React components, and Shadow DOM HTML templates.
 *
 * Zero React or DOM dependencies so `@clavis/shared` remains runtime-pure.
 */

export type IconElementDef =
  | { readonly tag: 'path'; readonly d: string }
  | { readonly tag: 'circle'; readonly cx: number; readonly cy: number; readonly r: number }
  | {
      readonly tag: 'rect';
      readonly x: number;
      readonly y: number;
      readonly width: number;
      readonly height: number;
      readonly rx?: number;
    };

export const ICON_VIEWBOX = '0 0 24 24';

export const ICON_KEY_PATHS: readonly IconElementDef[] = [
  { tag: 'circle', cx: 7.5, cy: 15.5, r: 4 },
  { tag: 'path', d: 'M10.5 12.5 20 3m-4 0h4v4M15 8l2 2' },
];

export const ICON_SHIELD_OUTLINE_PATHS: readonly IconElementDef[] = [
  { tag: 'path', d: 'M12 3 5 6v5.5c0 4.3 2.9 7.8 7 9.5 4.1-1.7 7-5.2 7-9.5V6l-7-3Z' },
];

export const SHARED_ICON_PATHS = {
  key: ICON_KEY_PATHS,
  lock: [
    { tag: 'rect', x: 5, y: 10, width: 14, height: 10, rx: 2 },
    { tag: 'path', d: 'M8 10V7a4 4 0 0 1 8 0v3M12 14v2' },
  ],
  unlock: [
    { tag: 'rect', x: 5, y: 10, width: 14, height: 10, rx: 2 },
    { tag: 'path', d: 'M8 10V7a4 4 0 0 1 7.5-2M12 14v2' },
  ],
  shield: [
    { tag: 'path', d: 'M12 3 5 6v5.5c0 4.3 2.9 7.8 7 9.5 4.1-1.7 7-5.2 7-9.5V6l-7-3Z' },
    { tag: 'path', d: 'm9 12 2 2 4-4' },
  ],
  shieldOutline: ICON_SHIELD_OUTLINE_PATHS,
  chrome: [
    { tag: 'circle', cx: 12, cy: 12, r: 9 },
    { tag: 'circle', cx: 12, cy: 12, r: 3.4 },
    { tag: 'path', d: 'M12 3h8.5M4.4 8.5 8.5 15M19.6 8.5 15.5 15' },
  ],
  copy: [
    { tag: 'rect', x: 9, y: 9, width: 11, height: 11, rx: 2 },
    { tag: 'path', d: 'M15 9V6a2 2 0 0 0-2-2H6a2 2 0 0 0-2 2v7a2 2 0 0 0 2 2h3' },
  ],
  check: [{ tag: 'path', d: 'm4.5 12.5 4.5 4.5L19.5 6.5' }],
  arrowUpRight: [{ tag: 'path', d: 'M7 17 17 7M9 7h8v8' }],
  refresh: [
    {
      tag: 'path',
      d: 'M20 11a8 8 0 0 0-14.9-4M4 5v5h5M4 13a8 8 0 0 0 14.9 4M20 19v-5h-5',
    },
  ],
  settings: [
    { tag: 'circle', cx: 12, cy: 12, r: 3 },
    {
      tag: 'path',
      d: 'M19.4 15a1.7 1.7 0 0 0 .3 1.9l.1.1-2.8 2.8-.1-.1a1.7 1.7 0 0 0-1.9-.3 1.7 1.7 0 0 0-1 1.5V21h-4v-.1a1.7 1.7 0 0 0-1-1.5 1.7 1.7 0 0 0-1.9.3l-.1.1L4.2 17l.1-.1a1.7 1.7 0 0 0 .3-1.9 1.7 1.7 0 0 0-1.5-1H3v-4h.1a1.7 1.7 0 0 0 1.5-1 1.7 1.7 0 0 0-.3-1.9L4.2 7 7 4.2l.1.1A1.7 1.7 0 0 0 9 4.6a1.7 1.7 0 0 0 1-1.5V3h4v.1a1.7 1.7 0 0 0 1 1.5 1.7 1.7 0 0 0 1.9-.3l.1-.1L19.8 7l-.1.1a1.7 1.7 0 0 0-.3 1.9 1.7 1.7 0 0 0 1.5 1h.1v4h-.1a1.7 1.7 0 0 0-1.5 1Z',
    },
  ],
  globe: [
    { tag: 'circle', cx: 12, cy: 12, r: 9 },
    {
      tag: 'path',
      d: 'M3 12h18M12 3c2.5 2.5 3.8 5.6 3.8 9S14.5 18.5 12 21c-2.5-2.5-3.8-5.6-3.8-9S9.5 5.5 12 3Z',
    },
  ],
  vault: [
    { tag: 'rect', x: 4, y: 3, width: 16, height: 18, rx: 2.5 },
    { tag: 'circle', cx: 12, cy: 12, r: 3.2 },
    { tag: 'path', d: 'M12 8.8V6.5M15.2 12H17.5M12 15.2v2.3M8.8 12H6.5' },
  ],
} as const satisfies Record<string, readonly IconElementDef[]>;

export type SharedIconName = keyof typeof SHARED_ICON_PATHS;

export interface RenderSharedIconOptions {
  size?: number;
  strokeWidth?: number;
  roundCaps?: boolean;
}

function serializeIconElement(el: IconElementDef): string {
  if (el.tag === 'path') {
    return `<path d="${el.d}"/>`;
  }
  if (el.tag === 'circle') {
    return `<circle cx="${el.cx}" cy="${el.cy}" r="${el.r}"/>`;
  }
  const rxAttr = el.rx !== undefined ? ` rx="${el.rx}"` : '';
  return `<rect x="${el.x}" y="${el.y}" width="${el.width}" height="${el.height}"${rxAttr}/>`;
}

/**
 * Render a pure SVG string from an explicit `IconElementDef[]` list so
 * size-sensitive bundles (such as extension content scripts) only retain
 * the icons they render.
 */
export function renderIconElementsSvg(
  elements: readonly IconElementDef[],
  options: RenderSharedIconOptions = {},
): string {
  const size = options.size ?? 16;
  const strokeWidth = options.strokeWidth ?? 1.8;
  const caps =
    options.roundCaps === false ? '' : ' stroke-linecap="round" stroke-linejoin="round"';
  const body = elements.map(serializeIconElement).join('');
  return `<svg width="${size}" height="${size}" viewBox="${ICON_VIEWBOX}" fill="none" stroke="currentColor" stroke-width="${strokeWidth}"${caps} aria-hidden="true">${body}</svg>`;
}

/**
 * Render a pure SVG string for Shadow DOM / non-React templates from the
 * canonical `SHARED_ICON_PATHS` geometry.
 */
export function renderSharedIconSvg(
  name: SharedIconName,
  options: RenderSharedIconOptions = {},
): string {
  return renderIconElementsSvg(SHARED_ICON_PATHS[name], options);
}
