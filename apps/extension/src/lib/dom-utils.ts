export interface DetectedFields {
  email: HTMLInputElement | null;
  secret: HTMLInputElement | null;
  otp: HTMLInputElement | null;
  anchor: HTMLInputElement | null;
}

export function prefersReducedMotion(): boolean {
  return (
    typeof window !== 'undefined' &&
    typeof window.matchMedia === 'function' &&
    window.matchMedia('(prefers-reduced-motion: reduce)').matches
  );
}

export function isVisible(element: Element): boolean {
  if (!(element instanceof HTMLElement)) return false;
  if (element.hidden || element.getAttribute('aria-hidden') === 'true') return false;
  const style = window.getComputedStyle(element);
  if (style.display === 'none' || style.visibility === 'hidden' || Number(style.opacity) === 0) {
    return false;
  }
  const rect = element.getBoundingClientRect();
  return rect.width > 4 && rect.height > 4;
}

function fieldHint(input: HTMLInputElement): string {
  return [input.name, input.id, input.placeholder, input.getAttribute('aria-label')]
    .filter(Boolean)
    .join(' ');
}

export function findFields(): DetectedFields {
  const inputs = [...document.querySelectorAll('input')].filter(isVisible) as HTMLInputElement[];
  const email =
    inputs.find((input) => input.type === 'email') ??
    inputs.find((input) => /username|email/i.test(input.autocomplete)) ??
    inputs.find((input) => /e-?mail|username|login/i.test(fieldHint(input))) ??
    null;
  const secret =
    inputs.find((input) => input.type === 'password' && input.autocomplete !== 'new-password') ??
    inputs.find((input) => input.type === 'password') ??
    null;
  const otp =
    inputs.find((input) => /one-time-code/i.test(input.autocomplete)) ??
    inputs.find(
      (input) =>
        /otp|one.?time|verification|security.?code|2fa|mfa|passcode/i.test(fieldHint(input)) &&
        input.type !== 'email' &&
        input.type !== 'password',
    ) ??
    null;
  const anchor = email ?? otp ?? secret;
  return { email, secret, otp, anchor };
}

export function fillInput(input: HTMLInputElement, value: string): void {
  input.focus({ preventScroll: true });
  const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')?.set;
  if (setter) setter.call(input, value);
  else input.value = value;
  input.dispatchEvent(new Event('input', { bubbles: true }));
  input.dispatchEvent(new Event('change', { bubbles: true }));
  input.blur();
}

export async function copyToClipboard(value: string): Promise<void> {
  try {
    await navigator.clipboard.writeText(value);
  } catch {
    const textarea = document.createElement('textarea');
    textarea.value = value;
    textarea.style.position = 'fixed';
    textarea.style.opacity = '0';
    document.documentElement.appendChild(textarea);
    textarea.select();
    document.execCommand('copy');
    textarea.remove();
  }
}

export function shortHost(value: string): string {
  return value.replace(/^https?:\/\//, '').replace(/^www\./, '');
}
