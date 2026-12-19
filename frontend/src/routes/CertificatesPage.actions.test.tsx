import { QueryClient } from '@tanstack/react-query'
import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { installClient } from '../api/client'
import { installFakeApi, type FakeCertificate } from '../test/fakeApi'
import { renderRoutes } from '../test/render'
import { appRoutes } from './appRoutes'

const downloadBlob = vi.hoisted(() => vi.fn())
vi.mock('../api/downloadBlob', () => ({ downloadBlob }))

const noRetry = () => new QueryClient({ defaultOptions: { queries: { retry: false } } })

const manyCerts = (n: number): FakeCertificate[] =>
  Array.from({ length: n }, (_, i) => ({
    id: i + 1,
    name: `cert${String(i + 1).padStart(2, '0')}`,
    domain: `c${i + 1}.test`,
    status: 'active',
    keyType: 'EC:P-256',
    serial: `S${i + 1}`,
    expiryStatus: 'ok',
    issuedAt: '2026-01-01T00:00:00Z',
    expiresAt: '2027-01-01T00:00:00Z',
  }))

describe('certificates page: downloads, failures and paging', () => {
  let eject: () => void
  beforeEach(() => {
    eject = installClient({ clearCache: vi.fn(), redirectToLogin: vi.fn() })
    downloadBlob.mockReset()
  })
  afterEach(() => {
    eject()
    vi.restoreAllMocks()
  })

  it('downloads the CA root, intermediate and chain for an admin', async () => {
    installFakeApi({ session: 'authenticated' })
    renderRoutes(appRoutes, ['/certificates'])

    const panel = await screen.findByTestId('ca-panel')
    for (const name of ['Download Root', 'Download Intermediate', 'Download Chain']) {
      await userEvent.click(await within(panel).findByRole('button', { name }))
    }

    await waitFor(() => expect(downloadBlob).toHaveBeenCalledTimes(3))
  })

  it('reports a failed CA download', async () => {
    const api = installFakeApi({ session: 'authenticated' })
    api.failWith('GET /api/v1/ca/root', 500, 'ca offline')
    renderRoutes(appRoutes, ['/certificates'])

    await userEvent.click(await screen.findByRole('button', { name: 'Download Root' }))

    expect(await screen.findByText('ca offline')).toBeInTheDocument()
    expect(downloadBlob).not.toHaveBeenCalled()
  })

  it('shows an error in the CA panel when CA info cannot be loaded', async () => {
    const api = installFakeApi({ session: 'authenticated' })
    api.failWith('GET /api/v1/ca', 500, 'ca info unavailable')
    renderRoutes(appRoutes, ['/certificates'], noRetry())

    const panel = await screen.findByTestId('ca-panel')
    expect(await within(panel).findByTestId('error-state')).toBeInTheDocument()
  })

  it('downloads the certificate and key of a row', async () => {
    installFakeApi({ session: 'authenticated', user: { id: 3, username: 'mgr', role: 'manager' } })
    renderRoutes(appRoutes, ['/certificates'])

    await userEvent.click(await screen.findByRole('button', { name: 'CRT' }))
    await userEvent.click(screen.getByRole('button', { name: 'KEY' }))

    await waitFor(() => expect(downloadBlob).toHaveBeenCalledTimes(2))
  })

  it('reports a failed key download', async () => {
    const api = installFakeApi({
      session: 'authenticated',
      user: { id: 3, username: 'mgr', role: 'manager' },
    })
    api.failWith('GET /api/v1/certificates/1/key', 500, 'key unavailable')
    renderRoutes(appRoutes, ['/certificates'])

    await userEvent.click(await screen.findByRole('button', { name: 'KEY' }))

    expect(await screen.findByText('key unavailable')).toBeInTheDocument()
  })

  it('reports a failed certificate download', async () => {
    const api = installFakeApi({
      session: 'authenticated',
      user: { id: 3, username: 'mgr', role: 'manager' },
    })
    api.failWith('GET /api/v1/certificates/1/certificate', 500, 'crt unavailable')
    renderRoutes(appRoutes, ['/certificates'])

    await userEvent.click(await screen.findByRole('button', { name: 'CRT' }))

    expect(await screen.findByText('crt unavailable')).toBeInTheDocument()
  })

  it('reports a failed renew', async () => {
    const api = installFakeApi({
      session: 'authenticated',
      user: { id: 3, username: 'mgr', role: 'manager' },
    })
    api.failWith('POST /api/v1/certificates/1/renew', 500, 'renew refused')
    renderRoutes(appRoutes, ['/certificates'])

    await userEvent.click(await screen.findByRole('button', { name: 'Renew' }))

    expect(await screen.findByText('renew refused')).toBeInTheDocument()
    expect(screen.queryByText('example renewed.')).toBeNull()
  })

  it('shows a success toast when revoking and a failure toast when revoke fails', async () => {
    vi.spyOn(window, 'confirm').mockReturnValue(true)
    const api = installFakeApi({ session: 'authenticated' })
    renderRoutes(appRoutes, ['/certificates'])

    await userEvent.click(await screen.findByRole('button', { name: 'Revoke' }))
    expect(await screen.findByText('example revoked.')).toBeInTheDocument()
    expect(api.state.certificates[0]?.status).toBe('revoked')
  })

  it('reports a failed revoke', async () => {
    vi.spyOn(window, 'confirm').mockReturnValue(true)
    const api = installFakeApi({ session: 'authenticated' })
    api.failWith('POST /api/v1/certificates/1/revoke', 500, 'revoke refused')
    renderRoutes(appRoutes, ['/certificates'])

    await userEvent.click(await screen.findByRole('button', { name: 'Revoke' }))

    expect(await screen.findByText('revoke refused')).toBeInTheDocument()
  })

  it('does not revoke when the confirmation is declined', async () => {
    vi.spyOn(window, 'confirm').mockReturnValue(false)
    const api = installFakeApi({ session: 'authenticated' })
    renderRoutes(appRoutes, ['/certificates'])

    await userEvent.click(await screen.findByRole('button', { name: 'Revoke' }))

    expect(api.calls.some((c) => c.path.endsWith('/revoke'))).toBe(false)
  })

  it('filters by status', async () => {
    const api = installFakeApi({ session: 'authenticated' })
    renderRoutes(appRoutes, ['/certificates'])

    await screen.findByText('example')
    await userEvent.selectOptions(screen.getByLabelText('Status'), 'revoked')

    expect(await screen.findByTestId('empty-state')).toBeInTheDocument()
    expect(api.calls.some((c) => c.path === '/api/v1/certificates')).toBe(true)
  })

  it('shows an error state when the list fails', async () => {
    const api = installFakeApi({ session: 'authenticated' })
    api.failWith('GET /api/v1/certificates', 500, 'list unavailable')
    renderRoutes(appRoutes, ['/certificates'], noRetry())

    expect(await screen.findByText('list unavailable')).toBeInTheDocument()
  })

  it('pages through a long list', async () => {
    installFakeApi({ session: 'authenticated', certificates: manyCerts(3) })
    renderRoutes(appRoutes, ['/certificates?page=2&pageSize=2'])

    expect(await screen.findByText('cert03')).toBeInTheDocument()
  })
})
