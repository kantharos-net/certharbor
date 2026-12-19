import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import {
  applyTheme,
  isThemePreference,
  resolveTheme,
  storedThemePreference,
  THEME_STORAGE_KEY,
  watchSystemTheme,
} from './theme'

function stubMatchMedia(matches: boolean) {
  const listeners = new Set<() => void>()
  const query = {
    matches,
    addEventListener: vi.fn((_: string, l: () => void) => listeners.add(l)),
    removeEventListener: vi.fn((_: string, l: () => void) => listeners.delete(l)),
  }
  vi.stubGlobal(
    'matchMedia',
    vi.fn(() => query),
  )
  return { query, listeners, fire: () => listeners.forEach((l) => l()) }
}

beforeEach(() => {
  localStorage.clear()
  document.documentElement.removeAttribute('data-theme')
})
afterEach(() => {
  vi.unstubAllGlobals()
  vi.restoreAllMocks()
})

describe('theme preference', () => {
  it('accepts only the known preferences', () => {
    expect(isThemePreference('blue')).toBe(true)
    expect(isThemePreference('purple')).toBe(false)
    expect(isThemePreference(1)).toBe(false)
  })

  it('resolves auto against the system and passes explicit choices through', () => {
    expect(resolveTheme('auto', true)).toBe('light')
    expect(resolveTheme('auto', false)).toBe('dark')
    expect(resolveTheme('blue', true)).toBe('blue')
  })

  it('reads a stored preference, defaulting to auto for missing or invalid values', () => {
    expect(storedThemePreference()).toBe('auto')
    localStorage.setItem(THEME_STORAGE_KEY, 'blue')
    expect(storedThemePreference()).toBe('blue')
    localStorage.setItem(THEME_STORAGE_KEY, 'junk')
    expect(storedThemePreference()).toBe('auto')
  })

  it('falls back to auto when storage throws', () => {
    expect(
      storedThemePreference({
        getItem: () => {
          throw new Error('denied')
        },
      }),
    ).toBe('auto')
  })
})

describe('applyTheme', () => {
  it('sets data-theme from the system for auto and persists the preference', () => {
    stubMatchMedia(true)
    applyTheme('auto')
    expect(document.documentElement.getAttribute('data-theme')).toBe('light')
    expect(localStorage.getItem(THEME_STORAGE_KEY)).toBe('auto')
  })

  it('applies an explicit theme to a given root', () => {
    stubMatchMedia(true)
    const root = document.createElement('div')
    applyTheme('blue', root)
    expect(root.getAttribute('data-theme')).toBe('blue')
  })

  it('still applies the theme when storage is unavailable', () => {
    stubMatchMedia(false)
    vi.spyOn(Storage.prototype, 'setItem').mockImplementation(() => {
      throw new Error('quota')
    })
    expect(() => applyTheme('auto')).not.toThrow()
    expect(document.documentElement.getAttribute('data-theme')).toBe('dark')
  })
})

describe('watchSystemTheme', () => {
  it('follows system changes while the preference is auto', () => {
    const mm = stubMatchMedia(false)
    const stop = watchSystemTheme()
    expect(mm.query.addEventListener).toHaveBeenCalledWith('change', expect.any(Function))

    mm.query.matches = true
    mm.fire()

    expect(document.documentElement.getAttribute('data-theme')).toBe('light')
    stop()
  })

  it('leaves an explicit preference alone when the system changes', () => {
    const mm = stubMatchMedia(false)
    localStorage.setItem(THEME_STORAGE_KEY, 'blue')
    document.documentElement.setAttribute('data-theme', 'blue')
    watchSystemTheme()

    mm.query.matches = true
    mm.fire()

    expect(document.documentElement.getAttribute('data-theme')).toBe('blue')
  })

  it('removes the same listener it added when stopped', () => {
    const mm = stubMatchMedia(false)
    const stop = watchSystemTheme()
    const added = mm.query.addEventListener.mock.calls[0]![1]
    stop()
    expect(mm.query.removeEventListener).toHaveBeenCalledWith('change', added)
    expect(mm.listeners.size).toBe(0)
  })
})
