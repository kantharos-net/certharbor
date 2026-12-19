import { QueryClient } from '@tanstack/react-query'
import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { installClient } from '../api/client'
import { installFakeApi, type FakeManagedUser } from '../test/fakeApi'
import { renderRoutes } from '../test/render'
import { appRoutes } from './appRoutes'

const noRetry = () => new QueryClient({ defaultOptions: { queries: { retry: false } } })

const manyUsers = (n: number): FakeManagedUser[] =>
  Array.from({ length: n }, (_, i) => ({
    id: i + 1,
    username: i === 0 ? 'alice' : `user${String(i + 1).padStart(2, '0')}`,
    role: i === 0 ? 'admin' : 'viewer',
    isActive: true,
    createdAt: '2026-01-01T00:00:00Z',
    lastLogin: '2026-02-01T00:00:00Z',
    lastIp: '203.0.113.7',
    failCount24h: 0,
  }))

describe('users page: failures and detail rows', () => {
  let eject: () => void
  beforeEach(() => {
    eject = installClient({ clearCache: vi.fn(), redirectToLogin: vi.fn() })
    vi.spyOn(window, 'confirm').mockReturnValue(true)
    vi.spyOn(window, 'prompt').mockReturnValue('new-password')
  })
  afterEach(() => {
    eject()
    vi.restoreAllMocks()
  })

  it('shows the server reason inline when creating a user fails', async () => {
    const api = installFakeApi({ session: 'authenticated' })
    api.failWith('POST /api/v1/users', 422, 'username already taken')
    renderRoutes(appRoutes, ['/admin/users'])

    await screen.findByText('bob')
    await userEvent.type(screen.getByLabelText('Username'), 'bob')
    await userEvent.type(screen.getByLabelText('Password'), 'super-secret')
    await userEvent.click(screen.getByRole('button', { name: 'Create user' }))

    expect(await screen.findByTestId('create-user-error')).toHaveTextContent('username already taken')
    expect(screen.getByLabelText('Username')).toHaveValue('bob')
  })

  it.each([
    ['changing a role', 'PATCH /api/v1/users/2', 'Role updated.'],
    ['disabling a user', 'PATCH /api/v1/users/2', 'User disabled.'],
    ['deleting a user', 'DELETE /api/v1/users/2', 'bob deleted.'],
    ['resetting a password', 'POST /api/v1/users/2/password-reset', "bob's password was reset."],
  ] as const)('reports the server reason when %s fails', async (action, operation, successText) => {
    const api = installFakeApi({ session: 'authenticated' })
    api.failWith(operation, 500, 'backend exploded')
    renderRoutes(appRoutes, ['/admin/users'])

    const bobRow = (await screen.findByText('bob')).closest('tr')!
    if (action === 'changing a role') {
      await userEvent.selectOptions(within(bobRow).getByLabelText('Role for bob'), 'admin')
    } else if (action === 'disabling a user') {
      await userEvent.click(within(bobRow).getByRole('button', { name: 'Disable' }))
    } else if (action === 'deleting a user') {
      await userEvent.click(within(bobRow).getByRole('button', { name: 'Delete' }))
    } else {
      await userEvent.click(within(bobRow).getByRole('button', { name: 'Reset password' }))
    }

    expect(await screen.findByText('backend exploded')).toBeInTheDocument()
    expect(screen.queryByText(successText)).toBeNull()
  })

  it('does not call the API when the delete confirmation is declined', async () => {
    vi.spyOn(window, 'confirm').mockReturnValue(false)
    const api = installFakeApi({ session: 'authenticated' })
    renderRoutes(appRoutes, ['/admin/users'])

    const bobRow = (await screen.findByText('bob')).closest('tr')!
    await userEvent.click(within(bobRow).getByRole('button', { name: 'Delete' }))

    expect(api.calls.some((c) => c.method === 'DELETE')).toBe(false)
  })

  it('does not call the API when the password prompt is cancelled', async () => {
    vi.spyOn(window, 'prompt').mockReturnValue(null)
    const api = installFakeApi({ session: 'authenticated' })
    renderRoutes(appRoutes, ['/admin/users'])

    const bobRow = (await screen.findByText('bob')).closest('tr')!
    await userEvent.click(within(bobRow).getByRole('button', { name: 'Reset password' }))

    expect(api.calls.some((c) => c.path.endsWith('/password-reset'))).toBe(false)
  })

  it('expands and collapses a row to show the profile detail', async () => {
    installFakeApi({ session: 'authenticated' })
    renderRoutes(appRoutes, ['/admin/users'])

    const bobRow = (await screen.findByText('bob')).closest('tr')!
    await userEvent.click(within(bobRow).getByRole('button', { name: 'View details' }))

    expect(await screen.findByText('bob@example.test')).toBeInTheDocument()
    expect(screen.getByText('not blocked')).toBeInTheDocument()

    await userEvent.click(within(bobRow).getByRole('button', { name: 'Hide details' }))
    await waitFor(() => expect(screen.queryByText('bob@example.test')).toBeNull())
  })

  it('shows an error inside the detail row when the profile fetch fails', async () => {
    const api = installFakeApi({ session: 'authenticated' })
    api.failWith('GET /api/v1/users/2', 500, 'detail unavailable')
    renderRoutes(appRoutes, ['/admin/users'], noRetry())

    const bobRow = (await screen.findByText('bob')).closest('tr')!
    await userEvent.click(within(bobRow).getByRole('button', { name: 'View details' }))

    expect(await screen.findByText('detail unavailable')).toBeInTheDocument()
  })

  it('pages through a long user list', async () => {
    installFakeApi({ session: 'authenticated', users: manyUsers(30) })
    renderRoutes(appRoutes, ['/admin/users'])

    expect(await screen.findByText('Page 1 of 2')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Previous' })).toBeDisabled()

    await userEvent.click(screen.getByRole('button', { name: 'Next' }))

    expect(await screen.findByText('Page 2 of 2')).toBeInTheDocument()
    expect(await screen.findByText('user30')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Next' })).toBeDisabled()

    await userEvent.click(screen.getByRole('button', { name: 'Previous' }))
    expect(await screen.findByText('Page 1 of 2')).toBeInTheDocument()
  })
})
