/**
 * Defense-in-depth email HTML sanitizer.
 *
 * The primary boundary is the UI: sanitized HTML is rendered in a sandboxed
 * iframe with no scripts and a restrictive CSP. This pass removes active
 * content, neutralizes every link (links become inert `data-clavis-href`
 * attributes; the UI only opens extracted magic links after a user click), and
 * blocks remote images unless the user explicitly asks for them.
 */

import { isIpAddress, isPrivateOrReservedHost } from '@clavis/shared';

const REMOVE_TAGS = [
  'script',
  'style',
  'noscript',
  'iframe',
  'frame',
  'frameset',
  'object',
  'embed',
  'form',
  'input',
  'button',
  'textarea',
  'select',
  'option',
  'link',
  'meta',
  'base',
  'svg',
  'math',
  'video',
  'audio',
  'source',
  'track',
  'template',
  'portal',
  'applet',
];

const URL_ATTRIBUTES = new Set(['href', 'xlink:href']);
const RESOURCE_ATTRIBUTES = new Set(['src', 'srcset', 'poster', 'background', 'data']);
const DROP_ATTRIBUTES = new Set([
  'srcdoc',
  'action',
  'formaction',
  'form',
  'popover',
  'popovertarget',
  'autofocus',
  'ping',
  'nonce',
  'integrity',
  'crossorigin',
  'target',
  'http-equiv',
]);

const ASCII_CONTROL_CHAR_RE = /[\u0000-\u001f\u007f]/;
const UNSAFE_STYLE_RE =
  /url\s*\(|expression\s*\(|@import|behavior\s*:|-moz-binding|image-set|src\s*\(|position\s*:\s*(?:fixed|sticky)/i;

export interface SanitizeOptions {
  allowRemoteImages?: boolean;
}

export async function sanitizeEmailHtml(html: string, options: SanitizeOptions = {}): Promise<string> {
  const allowRemoteImages = options.allowRemoteImages === true;
  const rewriter = new HTMLRewriter();

  for (const tag of REMOVE_TAGS) {
    rewriter.on(tag, {
      element(element) {
        element.remove();
      },
    });
  }

  rewriter.on('*', {
    element(element) {
      const tag = element.tagName.toLowerCase();
      const names = [...element.attributes].map(([name]) => name);

      for (const name of names) {
        if (name.toLowerCase().startsWith('data-clavis-')) {
          element.removeAttribute(name);
        }
      }

      for (const name of names) {
        const lower = name.toLowerCase();
        if (lower.startsWith('data-clavis-')) continue;

        const value = element.getAttribute(name) ?? '';

        if (lower.startsWith('on') || DROP_ATTRIBUTES.has(lower)) {
          element.removeAttribute(name);
          continue;
        }

        if (URL_ATTRIBUTES.has(lower)) {
          const trimmed = value.trim();
          if (isSafeHttpUrl(trimmed)) element.setAttribute('data-clavis-href', trimmed);
          element.removeAttribute(name);
          continue;
        }

        if (RESOURCE_ATTRIBUTES.has(lower)) {
          const trimmed = value.trim();
          const remote = tag === 'img' && lower === 'src' && isSafeRemoteImageUrl(trimmed);
          if (remote && allowRemoteImages) {
            element.setAttribute('src', trimmed);
            element.setAttribute('referrerpolicy', 'no-referrer');
            element.setAttribute('loading', 'lazy');
          } else {
            if (remote) {
              element.setAttribute('data-clavis-blocked-src', trimmed);
            }
            element.removeAttribute(name);
          }
          continue;
        }

        if (lower === 'style') {
          const safe = sanitizeStyle(value);
          if (safe) element.setAttribute('style', safe);
          else element.removeAttribute(name);
        }
      }

      if (tag === 'a') {
        element.setAttribute('rel', 'noopener noreferrer nofollow');
        element.removeAttribute('target');
      }
      if (tag === 'img') {
        element.setAttribute('referrerpolicy', 'no-referrer');
      }
    },
  });

  const transformed = await rewriter.transform(new Response(html)).text();
  return wrapDocument(transformed, allowRemoteImages);
}

function sanitizeStyle(style: string): string {
  if (
    style.includes('\\') ||
    style.includes('/*') ||
    style.includes('*/') ||
    ASCII_CONTROL_CHAR_RE.test(style) ||
    UNSAFE_STYLE_RE.test(style)
  ) {
    return '';
  }
  return style.slice(0, 2000);
}

function isSafeHttpUrl(value: string): boolean {
  const trimmed = value.trim();
  if (!trimmed || ASCII_CONTROL_CHAR_RE.test(trimmed) || !/^https?:\/\//i.test(trimmed)) {
    return false;
  }
  try {
    const url = new URL(trimmed);
    return (
      (url.protocol === 'https:' || url.protocol === 'http:') &&
      !url.username &&
      !url.password
    );
  } catch {
    return false;
  }
}

function isSafeRemoteImageUrl(value: string): boolean {
  const trimmed = value.trim();
  if (!trimmed || ASCII_CONTROL_CHAR_RE.test(trimmed) || !/^https:\/\//i.test(trimmed)) {
    return false;
  }
  try {
    const url = new URL(trimmed);
    if (url.protocol !== 'https:') return false;
    if (url.username || url.password) return false;
    const hostname = url.hostname.toLowerCase().replace(/\.$/, '');
    if (!hostname) return false;
    if (isIpAddress(hostname) || isPrivateOrReservedHost(hostname)) return false;
    return true;
  } catch {
    return false;
  }
}

function wrapDocument(body: string, allowRemoteImages: boolean): string {
  const imgSrc = allowRemoteImages ? 'https:' : "'none'";
  return `<!doctype html>
<html>
<head>
<meta charset="utf-8">
<meta name="referrer" content="no-referrer">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'none'; connect-src 'none'; font-src 'none'; media-src 'none'; form-action 'none'; base-uri 'none'; img-src ${imgSrc}; style-src 'unsafe-inline'">
<style>
  html, body { margin: 0; padding: 0; background: #ffffff; }
  body { padding: 20px; color: #17181c; font: 14px/1.55 -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; word-break: break-word; }
  img { max-width: 100%; height: auto; }
  table { max-width: 100%; border-collapse: collapse; }
  td, th { max-width: 100%; }
  a { color: #0b57d0; }
  pre { white-space: pre-wrap; }
  blockquote { margin: 0 0 0 12px; padding-left: 12px; border-left: 3px solid #e5e5e5; color: #555; }
</style>
</head>
<body>${body}</body>
</html>`;
}
