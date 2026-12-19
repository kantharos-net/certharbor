import { describe, expect, it, vi } from 'vitest'
import { installPreloadErrorReload } from './preloadError'

function setup(stored: string | null, nowMs: number) {
  let handler!: (e: Event) => void
  const target = { addEventListener: vi.fn((_: string, h: (e: Event) => void) => (handler = h)) }
  const store = new Map<string, string>(stored === null ? [] : [['certharbor-preload-reload', stored]])
  const storage = {
    getItem: (k: string) => store.get(k) ?? null,
    setItem: vi.fn((k: string, v: string) => void store.set(k, v)),
  }
  const reload = vi.fn()
  installPreloadErrorReload(target, storage, reload, () => nowMs)
  const event = { preventDefault: vi.fn() } as unknown as Event
  return { target, handler: () => handler(event), event, storage, reload }
}

describe('preload error reload', () => {
  it('listens for vite:preloadError', () => {
    const s = setup(null, 1000)
    expect(s.target.addEventListener).toHaveBeenCalledWith('vite:preloadError', expect.any(Function))
  })

  it('reloads once and records the time on the first failure', () => {
    const s = setup(null, 100_000)
    s.handler()
    expect(s.event.preventDefault).toHaveBeenCalled()
    expect(s.storage.setItem).toHaveBeenCalledWith('certharbor-preload-reload', '100000')
    expect(s.reload).toHaveBeenCalledOnce()
  })

  it('does not reload again within 30 seconds, so a missing chunk cannot loop', () => {
    const s = setup('90000', 100_000)
    s.handler()
    expect(s.event.preventDefault).not.toHaveBeenCalled()
    expect(s.storage.setItem).not.toHaveBeenCalled()
    expect(s.reload).not.toHaveBeenCalled()
  })

  it('reloads again once the interval has passed', () => {
    const s = setup('60000', 100_000)
    s.handler()
    expect(s.reload).toHaveBeenCalledOnce()
  })

  it('defaults to the real window and sessionStorage', () => {
    const add = vi.spyOn(window, 'addEventListener')
    installPreloadErrorReload()
    expect(add).toHaveBeenCalledWith('vite:preloadError', expect.any(Function))
    add.mockRestore()
  })
})
