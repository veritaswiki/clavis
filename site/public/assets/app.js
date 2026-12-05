// Clavis static site progressive enhancement (zero dependencies, CSP script-src 'self').
(() => {
  const STORAGE_KEY = 'clavis_site_theme';
  const root = document.documentElement;
  const isZh = (root.lang || '').toLowerCase().startsWith('zh');

  const i18n = isZh
    ? {
        toDark: '切换至深色主题',
        toLight: '切换至浅色主题',
        lightOn: '已切换至浅色主题',
        darkOn: '已切换至深色主题',
        copied: '已复制',
        copyFailed: '复制失败',
        copiedAnnounce: '已复制到剪贴板',
        copyFailedAnnounce: '复制到剪贴板失败',
      }
    : {
        toDark: 'Switch to dark theme',
        toLight: 'Switch to light theme',
        lightOn: 'Light theme enabled',
        darkOn: 'Dark theme enabled',
        copied: 'Copied',
        copyFailed: 'Copy failed',
        copiedAnnounce: 'Copied to clipboard',
        copyFailedAnnounce: 'Failed to copy to clipboard',
      };

  const liveRegion = document.createElement('div');
  liveRegion.className = 'sr-only';
  liveRegion.setAttribute('aria-live', 'polite');
  liveRegion.setAttribute('aria-atomic', 'true');
  document.body.appendChild(liveRegion);

  function announce(message) {
    liveRegion.textContent = '';
    window.requestAnimationFrame(() => {
      liveRegion.textContent = message;
    });
  }

  // --- Theme toggle ---
  function getTheme() {
    return root.dataset.theme === 'light' ? 'light' : 'dark';
  }

  function syncThemeControls(theme) {
    const isLight = theme === 'light';
    const label = isLight ? i18n.toDark : i18n.toLight;
    document.querySelectorAll('[data-theme-toggle]').forEach((btn) => {
      btn.setAttribute('aria-pressed', String(isLight));
      btn.setAttribute('aria-label', label);
      btn.setAttribute('title', label);
    });
    const meta = document.querySelector('meta[name="theme-color"]');
    if (meta) {
      meta.setAttribute('content', isLight ? '#f7f6f2' : '#07080b');
    }
  }

  function applyTheme(next) {
    root.classList.add('theme-transitioning');
    root.dataset.theme = next;
    try {
      window.localStorage.setItem(STORAGE_KEY, next);
    } catch {
      // Ignore storage errors.
    }
    syncThemeControls(next);
    announce(next === 'light' ? i18n.lightOn : i18n.darkOn);
    window.setTimeout(() => {
      root.classList.remove('theme-transitioning');
    }, 240);
  }

  syncThemeControls(getTheme());
  document.querySelectorAll('[data-theme-toggle]').forEach((btn) => {
    btn.addEventListener('click', () => {
      applyTheme(getTheme() === 'light' ? 'dark' : 'light');
    });
  });

  // --- Copy-to-clipboard ---
  async function copyText(text) {
    if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
      try {
        await navigator.clipboard.writeText(text);
        return true;
      } catch {
        // Fall back below.
      }
    }
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.setAttribute('readonly', '');
    ta.className = 'copy-fallback';
    document.body.appendChild(ta);
    ta.select();
    let ok = false;
    try {
      ok = document.execCommand('copy');
    } catch {
      ok = false;
    }
    document.body.removeChild(ta);
    return ok;
  }

  document.querySelectorAll('[data-copy-target], [data-copy-text]').forEach((btn) => {
    const labelEl = btn.querySelector('[data-copy-label]');
    const defaultLabel = labelEl ? labelEl.textContent : btn.textContent;
    let resetTimer = null;

    btn.addEventListener('click', async () => {
      let text = btn.getAttribute('data-copy-text') || '';
      const targetId = btn.getAttribute('data-copy-target');
      if (!text && targetId) {
        const el = document.getElementById(targetId);
        if (el) text = el.textContent || '';
      }
      text = text.trim();
      if (!text) return;

      const ok = await copyText(text);
      if (resetTimer) window.clearTimeout(resetTimer);
      btn.setAttribute('data-copied', ok ? 'true' : 'error');
      const feedback = ok ? i18n.copied : i18n.copyFailed;
      if (labelEl) {
        labelEl.textContent = feedback;
      } else {
        btn.textContent = feedback;
      }
      announce(ok ? i18n.copiedAnnounce : i18n.copyFailedAnnounce);

      resetTimer = window.setTimeout(() => {
        btn.removeAttribute('data-copied');
        if (labelEl) {
          labelEl.textContent = defaultLabel;
        } else {
          btn.textContent = defaultLabel;
        }
      }, 1800);
    });
  });

  // --- Mobile navigation drawer ---
  const navToggle = document.getElementById('nav-toggle');
  const mobileDrawer = document.getElementById('mobile-drawer');
  const drawerBackdrop = document.getElementById('mobile-drawer-backdrop');

  function setDrawerOpen(open) {
    if (!navToggle || !mobileDrawer) return;
    navToggle.setAttribute('aria-expanded', String(open));
    mobileDrawer.hidden = !open;
    if (drawerBackdrop) drawerBackdrop.hidden = !open;
    document.body.classList.toggle('drawer-open', open);
    if (open) {
      const firstLink = mobileDrawer.querySelector('a, button');
      if (firstLink instanceof HTMLElement) firstLink.focus();
    }
  }

  if (navToggle && mobileDrawer) {
    navToggle.addEventListener('click', () => {
      const open = navToggle.getAttribute('aria-expanded') === 'true';
      setDrawerOpen(!open);
    });
    if (drawerBackdrop) {
      drawerBackdrop.addEventListener('click', () => setDrawerOpen(false));
    }
    mobileDrawer.querySelectorAll('a').forEach((link) => {
      link.addEventListener('click', () => setDrawerOpen(false));
    });
    document.addEventListener('keydown', (e) => {
      if (e.key === 'Escape' && navToggle.getAttribute('aria-expanded') === 'true') {
        setDrawerOpen(false);
        navToggle.focus();
      }
    });
  }

  // --- Accessible tabs (MCP clients, etc.) ---
  document.querySelectorAll('[data-tabs]').forEach((container) => {
    const tabs = Array.from(container.querySelectorAll('[role="tab"]'));
    const panels = Array.from(container.querySelectorAll('[role="tabpanel"]'));

    function activate(tab) {
      const panelId = tab.getAttribute('aria-controls');
      tabs.forEach((t) => {
        const selected = t === tab;
        t.setAttribute('aria-selected', String(selected));
        t.tabIndex = selected ? 0 : -1;
      });
      panels.forEach((p) => {
        p.hidden = p.id !== panelId;
      });
    }

    tabs.forEach((tab, index) => {
      tab.addEventListener('click', () => activate(tab));
      tab.addEventListener('keydown', (e) => {
        let next = null;
        if (e.key === 'ArrowRight' || e.key === 'ArrowLeft') {
          const dir = e.key === 'ArrowRight' ? 1 : -1;
          next = tabs[(index + dir + tabs.length) % tabs.length];
        } else if (e.key === 'Home') {
          next = tabs[0];
        } else if (e.key === 'End') {
          next = tabs[tabs.length - 1];
        }
        if (next) {
          e.preventDefault();
          activate(next);
          next.focus();
        }
      });
    });
  });

  // --- Docs active section spy ---
  const tocLinks = Array.from(document.querySelectorAll('.docs-toc a[href^="#"]'));
  if (tocLinks.length > 0 && 'IntersectionObserver' in window) {
    const sections = tocLinks
      .map((a) => {
        const id = a.getAttribute('href')?.slice(1);
        return id ? document.getElementById(id) : null;
      })
      .filter((el) => el !== null);

    const setActive = (id) => {
      tocLinks.forEach((link) => {
        const match = link.getAttribute('href') === `#${id}`;
        link.classList.toggle('is-active', match);
        if (match) {
          link.setAttribute('aria-current', 'location');
        } else {
          link.removeAttribute('aria-current');
        }
      });
    };

    const observer = new IntersectionObserver(
      (entries) => {
        const visible = entries
          .filter((entry) => entry.isIntersecting)
          .sort((a, b) => a.boundingClientRect.top - b.boundingClientRect.top);
        if (visible.length > 0 && visible[0].target.id) {
          setActive(visible[0].target.id);
        }
      },
      { rootMargin: '-88px 0px -65% 0px', threshold: 0 },
    );

    sections.forEach((sec) => observer.observe(sec));
  }
})();
