import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from 'react';
import { prefersReducedMotion } from '@clavis/shared/browser';

export type ThemeMode = 'dark' | 'light' | 'gemini-neon';
export type ThemePreference = 'system' | ThemeMode;

interface ThemeValue {
  theme: ThemeMode;
  preference: ThemePreference;
  setPreference: (next: ThemePreference) => void;
  cycleTheme: () => void;
}

export const THEME_STORAGE_KEY = 'clavis:theme';
const THEME_COLOR_DARK = '#07080b';
const THEME_COLOR_LIGHT = '#f7f6f2';
const THEME_COLOR_NEON = '#04060e';
const ThemeContext = createContext<ThemeValue | null>(null);

export function resolveThemeMode(
  preference: ThemePreference,
  systemPrefersLight: boolean,
): ThemeMode {
  if (preference === 'light' || preference === 'dark' || preference === 'gemini-neon') {
    return preference;
  }
  return systemPrefersLight ? 'light' : 'dark';
}

function readPreference(): ThemePreference {
  if (typeof window === 'undefined') return 'system';
  try {
    const stored = window.localStorage.getItem(THEME_STORAGE_KEY);
    if (stored === 'light' || stored === 'dark' || stored === 'gemini-neon') return stored;
  } catch {
    // ignore storage errors
  }
  return 'system';
}

function readSystemLight(): boolean {
  return Boolean(
    typeof window !== 'undefined' && window.matchMedia?.('(prefers-color-scheme: light)').matches,
  );
}

/**
 * Applies the resolved `'light' | 'dark' | 'gemini-neon'` theme attribute to `<html>`
 * so `styles.css` keeps a single `[data-theme]` source of truth (ADR-005).
 */
export function applyResolvedThemeToDom(theme: ThemeMode): void {
  if (typeof document === 'undefined') return;
  const root = document.documentElement;
  root.dataset.theme = theme;
  root.style.colorScheme = theme === 'light' ? 'light' : 'dark';
  const metaTheme = document.querySelector<HTMLMetaElement>('meta[name="theme-color"]');
  if (metaTheme) {
    metaTheme.content =
      theme === 'light'
        ? THEME_COLOR_LIGHT
        : theme === 'gemini-neon'
          ? THEME_COLOR_NEON
          : THEME_COLOR_DARK;
  }
}

export function ThemeProvider({ children }: { children: ReactNode }) {
  const [preference, setPreferenceState] = useState<ThemePreference>(readPreference);
  const [systemPrefersLight, setSystemPrefersLight] = useState<boolean>(readSystemLight);
  const transitionTimer = useRef<number | null>(null);
  const mountedRef = useRef(false);

  useEffect(() => {
    if (typeof window === 'undefined' || !window.matchMedia) return;
    const mq = window.matchMedia('(prefers-color-scheme: light)');
    const onChange = () => setSystemPrefersLight(mq.matches);
    mq.addEventListener('change', onChange);
    return () => mq.removeEventListener('change', onChange);
  }, []);

  const theme = resolveThemeMode(preference, systemPrefersLight);

  const triggerThemeCrossfade = useCallback(() => {
    if (typeof document === 'undefined' || prefersReducedMotion()) return;
    const root = document.documentElement;
    root.classList.add('theme-transitioning');
    if (transitionTimer.current !== null) window.clearTimeout(transitionTimer.current);
    transitionTimer.current = window.setTimeout(() => {
      root.classList.remove('theme-transitioning');
      transitionTimer.current = null;
    }, 220);
  }, []);

  useEffect(() => {
    return () => {
      if (transitionTimer.current !== null) {
        window.clearTimeout(transitionTimer.current);
        document.documentElement.classList.remove('theme-transitioning');
      }
    };
  }, []);

  useEffect(() => {
    if (mountedRef.current) triggerThemeCrossfade();
    mountedRef.current = true;
    applyResolvedThemeToDom(theme);

    try {
      if (preference === 'system') window.localStorage.removeItem(THEME_STORAGE_KEY);
      else window.localStorage.setItem(THEME_STORAGE_KEY, preference);
    } catch {
      // ignore
    }
  }, [preference, theme, triggerThemeCrossfade]);

  const setPreference = useCallback((next: ThemePreference) => {
    setPreferenceState(next);
  }, []);

  const cycleTheme = useCallback(() => {
    setPreferenceState((prev) =>
      prev === 'system'
        ? 'light'
        : prev === 'light'
          ? 'dark'
          : prev === 'dark'
            ? 'gemini-neon'
            : 'system',
    );
  }, []);

  const value = useMemo(
    () => ({ theme, preference, setPreference, cycleTheme }),
    [theme, preference, setPreference, cycleTheme],
  );
  return <ThemeContext.Provider value={value}>{children}</ThemeContext.Provider>;
}

export function useTheme(): ThemeValue {
  const value = useContext(ThemeContext);
  if (!value) throw new Error('useTheme must be used inside ThemeProvider');
  return value;
}
