import { act, renderHook } from '@testing-library/react'
import { afterEach, describe, expect, it } from 'vitest'
import { clearSessionExpiry, getSessionExpiry, recordSessionExpiry, useSessionExpiry } from './sessionExpiry'

afterEach(() => clearSessionExpiry())

describe('session expiry store', () => {
  it('records a valid header and notifies a subscribed hook', () => {
    const { result } = renderHook(() => useSessionExpiry())
    expect(result.current).toBeUndefined()

    act(() => recordSessionExpiry('2030-01-01T00:00:00Z'))

    expect(result.current?.toISOString()).toBe('2030-01-01T00:00:00.000Z')
    expect(getSessionExpiry()).toEqual(result.current)
  })

  it('ignores a missing or unparseable header and keeps the last good value', () => {
    recordSessionExpiry('2030-01-01T00:00:00Z')
    recordSessionExpiry(null)
    recordSessionExpiry('')
    recordSessionExpiry('not a date')
    expect(getSessionExpiry()?.toISOString()).toBe('2030-01-01T00:00:00.000Z')
  })

  it('clears the value and notifies subscribers', () => {
    const { result } = renderHook(() => useSessionExpiry())
    act(() => recordSessionExpiry('2030-01-01T00:00:00Z'))

    act(() => clearSessionExpiry())

    expect(result.current).toBeUndefined()
  })

  it('stops notifying a hook after it unmounts', () => {
    let renders = 0
    const { unmount } = renderHook(() => {
      renders++
      return useSessionExpiry()
    })
    unmount()
    const before = renders
    recordSessionExpiry('2031-01-01T00:00:00Z')
    expect(renders).toBe(before)
  })
})
