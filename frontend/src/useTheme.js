import { useCallback, useEffect, useState } from 'react'

const STORAGE_KEY = 'soc-theme'

/** Returns the theme that should be applied right now. Falls back to system
 *  preference when the user hasn't chosen one yet. */
export function getInitialTheme() {
  if (typeof window === 'undefined') return 'dark'
  try {
    const stored = window.localStorage.getItem(STORAGE_KEY)
    if (stored === 'light' || stored === 'dark') return stored
  } catch (_) { /* ignore */ }
  if (window.matchMedia?.('(prefers-color-scheme: light)').matches) return 'light'
  return 'dark'
}

/** Imperatively apply a theme to the <html> element. Safe to call before React
 *  mounts (used by the inline boot script in index.html to avoid a flash). */
export function applyTheme(theme) {
  if (typeof document === 'undefined') return
  const root = document.documentElement
  root.classList.toggle('light', theme === 'light')
  root.classList.toggle('dark', theme !== 'light')
}

/** React hook: returns [theme, toggleTheme, setTheme]. */
export function useTheme() {
  const [theme, setThemeState] = useState(getInitialTheme)

  useEffect(() => {
    applyTheme(theme)
    try { window.localStorage.setItem(STORAGE_KEY, theme) } catch (_) { /* ignore */ }
  }, [theme])

  const setTheme = useCallback((next) => {
    setThemeState(next === 'light' ? 'light' : 'dark')
  }, [])

  const toggleTheme = useCallback(() => {
    setThemeState(t => (t === 'light' ? 'dark' : 'light'))
  }, [])

  return [theme, toggleTheme, setTheme]
}
