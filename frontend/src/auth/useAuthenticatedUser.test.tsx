import { renderHook } from '@testing-library/react'
import type { ReactNode } from 'react'
import { describe, expect, it, vi } from 'vitest'
import { AuthenticatedUserContext, useAuthenticatedUser } from './useAuthenticatedUser'

describe('useAuthenticatedUser', () => {
  it('returns the user the gate supplied', () => {
    const user = { id: 1, username: 'alice', role: 'admin' }
    const wrapper = ({ children }: { children: ReactNode }) => (
      <AuthenticatedUserContext.Provider value={user}>{children}</AuthenticatedUserContext.Provider>
    )
    expect(renderHook(() => useAuthenticatedUser(), { wrapper }).result.current).toBe(user)
  })

  it('throws when used outside the gate', () => {
    vi.spyOn(console, 'error').mockImplementation(() => {})
    expect(() => renderHook(() => useAuthenticatedUser())).toThrow(
      'useAuthenticatedUser used outside <AuthGate>',
    )
    vi.restoreAllMocks()
  })
})
