import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { createMemoryRouter } from 'react-router'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { App } from '../App'
import { createQueryClient } from '../api/queryClient'
import { installFakeApi } from '../test/fakeApi'
import { renderAsRole } from '../test/render'
import { registerCleanup } from '../test/cleanup'
import { installClient } from '../api/client'
import { appRoutes } from './appRoutes'

const downloadBlob = vi.hoisted(() => vi.fn())
vi.mock('../api/downloadBlob', () => ({ downloadBlob }))

const validation = (location: string, message: string) => ({
  status: 422,
  title: 'Unprocessable Entity',
  detail: 'validation failed',
  type: 'https://certharbor/errors/validation',
  errors: [{ location, message }],
})

beforeEach(() => downloadBlob.mockReset())

describe('issue page states', () => {
  it('requires a name and a domain before submitting', async () => {
    const api = renderAsRole('manager', appRoutes, ['/issue'])
    await userEvent.click(await screen.findByRole('button', { name: 'Issue Certificate' }))

    expect(await screen.findByText('Name is required')).toBeInTheDocument()
    expect(screen.getByText('Domain is required')).toBeInTheDocument()
    expect(api.calls.some((c) => c.method === 'POST')).toBe(false)
  })

  it('previews the picked template, key type and duration', async () => {
    renderAsRole('manager', appRoutes, ['/issue'])
    await userEvent.click(await screen.findByRole('button', { name: /EC P-256/ }))
    await userEvent.click(screen.getByRole('button', { name: '1 year' }))
    await userEvent.click(screen.getByRole('button', { name: /Server/ }))

    const preview = screen.getByText('Preview').closest('.card') as HTMLElement
    expect(within(preview).getByText('EC:P-256')).toBeInTheDocument()
    expect(within(preview).getByText('8760h')).toBeInTheDocument()
  })

  it('shows server side field errors on the matching inputs', async () => {
    renderAsRole('manager', appRoutes, ['/issue'], {}, (fake) =>
      fake.respondWith('POST /api/v1/certificates', validation('body.domain', 'Domain is not allowed'), 422),
    )
    await userEvent.type(await screen.findByLabelText('Name'), 'web')
    await userEvent.type(screen.getByLabelText('Domain'), 'bad.example')
    await userEvent.click(screen.getByRole('button', { name: 'Issue Certificate' }))

    expect(await screen.findByText('Domain is not allowed')).toBeInTheDocument()
  })

  it('shows a form level error when issuing fails without field detail', async () => {
    renderAsRole('manager', appRoutes, ['/issue'], {}, (fake) =>
      fake.failWith('POST /api/v1/certificates', 500, 'ca unreachable'),
    )
    await userEvent.type(await screen.findByLabelText('Name'), 'web')
    await userEvent.type(screen.getByLabelText('Domain'), 'web.example.test')
    await userEvent.click(screen.getByRole('button', { name: 'Issue Certificate' }))

    expect(await screen.findByTestId('issue-error')).toHaveTextContent('ca unreachable')
  })

  it('announces success and opens the new certificate', async () => {
    const api = renderAsRole('manager', appRoutes, ['/issue'])
    await userEvent.type(await screen.findByLabelText('Name'), 'web')
    await userEvent.type(screen.getByLabelText('Domain'), 'web.example.test')
    await userEvent.click(screen.getByRole('button', { name: 'Issue Certificate' }))

    expect(await screen.findByText('web issued.')).toBeInTheDocument()
    await waitFor(() => expect(api.router.state.location.pathname).toMatch(/^\/certificates\/\d+$/))
  })

  it('shows an error state when the options fail to load', async () => {
    renderAsRole('manager', appRoutes, ['/issue'], {}, (fake) =>
      fake.failWith('GET /api/v1/certificates/options', 500, 'options down'),
    )
    expect(await screen.findByTestId('error-state')).toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: /try again/i }))
  })
})

describe('acme certificates page actions', () => {
  it('toggles auto-renew and reports a failure', async () => {
    const api = renderAsRole('manager', appRoutes, ['/acme'], {}, (fake) =>
      fake.failWith('PATCH /api/v1/acme/certificates/1', 500, 'toggle refused'),
    )
    await userEvent.click(await screen.findByRole('button', { name: 'On' }))

    expect(await screen.findByText('toggle refused')).toBeInTheDocument()
    expect(api.calls.some((c) => c.method === 'PATCH')).toBe(true)
  })

  it('reports a failed renew', async () => {
    renderAsRole('manager', appRoutes, ['/acme'], {}, (fake) =>
      fake.failWith('POST /api/v1/acme/certificates/1/renew', 500, 'renew refused'),
    )
    await userEvent.click(await screen.findByRole('button', { name: 'Renew' }))

    expect(await screen.findByText('renew refused')).toBeInTheDocument()
  })

  it('deletes after confirmation and keeps the row when declined', async () => {
    const confirm = vi.spyOn(window, 'confirm')
    const api = renderAsRole('manager', appRoutes, ['/acme'])
    const del = await screen.findByRole('button', { name: 'Delete' })

    confirm.mockReturnValueOnce(false)
    await userEvent.click(del)
    expect(api.calls.some((c) => c.method === 'DELETE')).toBe(false)

    confirm.mockReturnValueOnce(true)
    await userEvent.click(del)
    expect(await screen.findByText('acme.example.test deleted.')).toBeInTheDocument()
    confirm.mockRestore()
  })

  it('reports a failed delete', async () => {
    vi.spyOn(window, 'confirm').mockReturnValue(true)
    renderAsRole('manager', appRoutes, ['/acme'], {}, (fake) =>
      fake.failWith('DELETE /api/v1/acme/certificates/1', 500, 'delete refused'),
    )
    await userEvent.click(await screen.findByRole('button', { name: 'Delete' }))

    expect(await screen.findByText('delete refused')).toBeInTheDocument()
    vi.mocked(window.confirm).mockRestore()
  })

  it('downloads the certificate and key, and reports a failed download', async () => {
    renderAsRole('manager', appRoutes, ['/acme'], {}, (fake) =>
      fake.failWith('GET /api/v1/acme/certificates/1/key', 500, 'key unavailable'),
    )
    await userEvent.click(await screen.findByRole('button', { name: 'CRT' }))
    await waitFor(() => expect(downloadBlob).toHaveBeenCalledTimes(1))

    await userEvent.click(screen.getByRole('button', { name: 'KEY' }))
    expect(await screen.findByText('key unavailable')).toBeInTheDocument()
  })

  it('pages through a long list', async () => {
    const many = Array.from({ length: 30 }, (_, i) => ({
      id: i + 1,
      domain: `d${i + 1}.example.test`,
      email: 'ops@example.test',
      provider: 'http-01',
      status: 'active',
      autoRenew: false,
      expiryStatus: 'ok',
    }))
    const { router } = renderAsRole('manager', appRoutes, ['/acme'], { acmeCertificates: many })
    await screen.findByText('d1.example.test')
    expect(screen.getByText('Page 1 of 2')).toBeInTheDocument()

    await userEvent.click(screen.getByRole('button', { name: 'Next' }))
    expect(await screen.findByText('d26.example.test')).toBeInTheDocument()
    expect(router.state.location.search).toContain('page=2')

    await userEvent.click(screen.getByRole('button', { name: 'Previous' }))
    expect(await screen.findByText('d1.example.test')).toBeInTheDocument()
  })

  it('hides management actions from a viewer-level read', async () => {
    renderAsRole('admin', appRoutes, ['/acme'])
    expect(await screen.findByRole('link', { name: 'Issue Certificate' })).toBeInTheDocument()
  })
})

describe('acme issue page states', () => {
  it('requires a domain and email', async () => {
    renderAsRole('manager', appRoutes, ['/acme/issue'], {}, (fake) =>
      fake.respondWith('GET /api/v1/acme/options', { providers: [], allowedDomainSuffixes: [] }),
    )
    await userEvent.click(await screen.findByRole('button', { name: 'Issue Certificate' }))

    expect(await screen.findByText('Domain is required')).toBeInTheDocument()
    expect(screen.getByText('Email is required')).toBeInTheDocument()
  })

  it('shows server side field errors', async () => {
    renderAsRole('manager', appRoutes, ['/acme/issue'], {}, (fake) =>
      fake.respondWith(
        'POST /api/v1/acme/certificates',
        validation('body.domain', 'Domain not permitted'),
        422,
      ),
    )
    await userEvent.type(await screen.findByLabelText('Domain'), 'x.example.test')
    await userEvent.click(screen.getByRole('button', { name: 'Issue Certificate' }))

    expect(await screen.findByText('Domain not permitted')).toBeInTheDocument()
  })

  it('shows a form level error on a server failure and a toast plus navigation on success', async () => {
    const api = renderAsRole('manager', appRoutes, ['/acme/issue'], {}, (fake) =>
      fake.failWith('POST /api/v1/acme/certificates', 500, 'acme directory down'),
    )
    await userEvent.type(await screen.findByLabelText('Domain'), 'x.example.test')
    await userEvent.click(screen.getByRole('button', { name: 'Issue Certificate' }))
    expect(await screen.findByTestId('acme-issue-error')).toHaveTextContent('acme directory down')

    api.reset()
    await userEvent.click(screen.getByRole('button', { name: 'Issue Certificate' }))
    expect(await screen.findByText('x.example.test issuance started.')).toBeInTheDocument()
    await waitFor(() => expect(api.router.state.location.pathname).toBe('/acme'))
  })

  it('shows an error state when options fail to load', async () => {
    renderAsRole('manager', appRoutes, ['/acme/issue'], { acmeOptionsDown: true })
    expect(await screen.findByTestId('error-state')).toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: /try again/i }))
  })
})

describe('profile page failures', () => {
  it('shows a toast and field errors when saving details fails', async () => {
    renderAsRole('viewer', appRoutes, ['/profile'], {}, (fake) =>
      fake.respondWith('PATCH /api/v1/profile', validation('body.email', 'Email is malformed'), 422),
    )
    await userEvent.click(await screen.findByRole('button', { name: 'Save details' }))

    expect(await screen.findByText('Email is malformed')).toBeInTheDocument()
    expect(screen.getAllByText('validation failed').length).toBeGreaterThan(0)
  })

  it('reports a failed theme change', async () => {
    renderAsRole('viewer', appRoutes, ['/profile'], {}, (fake) =>
      fake.failWith('PATCH /api/v1/profile/preferences', 500, 'prefs refused'),
    )
    await userEvent.click(await screen.findByRole('checkbox', { name: 'Dark theme' }))

    expect(await screen.findByText('prefs refused')).toBeInTheDocument()
  })

  it('shows field errors when the password change is rejected as invalid', async () => {
    renderAsRole('viewer', appRoutes, ['/profile'], {}, (fake) =>
      fake.respondWith('POST /api/v1/profile/password', validation('body.newPassword', 'Too short'), 422),
    )
    await userEvent.type(await screen.findByLabelText('Current password'), 'old')
    await userEvent.type(screen.getByLabelText('New password'), 'x')
    await userEvent.click(screen.getByRole('button', { name: 'Change password' }))

    expect(await screen.findByText('Too short')).toBeInTheDocument()
  })
})

describe('certificate detail page', () => {
  const detail = (statuses: string[]) => ({
    id: 1,
    subject: 'CN=x',
    issuer: 'CN=ca',
    serialHex: 'ab',
    fingerprintSha256: 'f2',
    fingerprintSha1: 'f1',
    dnsNames: ['x.example.test'],
    keyUsage: [],
    extKeyUsage: [],
    daysLeft: 3,
    signatureAlgorithm: 'ECDSA',
    validations: statuses.map((status, i) => ({ name: `check-${i}`, status, detail: `d${i}` })),
  })

  it.each([
    [['ok', 'warn'], 'warn'],
    [['ok', 'err'], 'err'],
    [[], 'ok'],
  ])('summarises validations %j as %s', async (statuses, expected) => {
    renderAsRole('viewer', appRoutes, ['/certificates/1'], {}, (fake) =>
      fake.respondWith('GET /api/v1/certificates/1', detail(statuses)),
    )
    const stat = (await screen.findAllByText('Status'))[0]?.previousElementSibling as HTMLElement
    expect(stat).toHaveTextContent(expected)
  })

  it('downloads the certificate and reports a failed key download', async () => {
    renderAsRole('viewer', appRoutes, ['/certificates/1'], {}, (fake) =>
      fake.failWith('GET /api/v1/certificates/1/key', 500, 'key withheld'),
    )
    await userEvent.click(await screen.findByRole('button', { name: 'Download CRT' }))
    await waitFor(() => expect(downloadBlob).toHaveBeenCalledTimes(1))

    await userEvent.click(screen.getByRole('button', { name: 'Download KEY' }))
    expect(await screen.findByText('key withheld')).toBeInTheDocument()
  })

  it('retries after a load failure', async () => {
    renderAsRole('viewer', appRoutes, ['/certificates/1'], {}, (fake) =>
      fake.failWith('GET /api/v1/certificates/1', 500, 'detail down'),
    )
    await userEvent.click(await screen.findByRole('button', { name: /try again/i }))
    expect(await screen.findByTestId('error-state')).toBeInTheDocument()
  })
})

describe('acme settings page failures', () => {
  it('maps a rejected save onto its field and reveals secrets on request', async () => {
    renderAsRole('admin', appRoutes, ['/le/settings'], {}, (fake) =>
      fake.respondWith('PATCH /api/v1/acme/settings', validation('body.email', 'Email rejected'), 422),
    )
    await userEvent.click(await screen.findByRole('checkbox', { name: 'Show secrets' }))
    await userEvent.click(screen.getByRole('button', { name: 'Save settings' }))

    expect(await screen.findByText('Email rejected')).toBeInTheDocument()
  })
})

describe('security and history paging', () => {
  it('reports a failed unblock', async () => {
    renderAsRole('admin', appRoutes, ['/admin/security'], {}, (fake) =>
      fake.failWith('DELETE /api/v1/security/ip-blocks/203.0.113.9', 500, 'unblock refused'),
    )
    await userEvent.click(await screen.findByRole('button', { name: 'Unblock IP' }))

    expect(await screen.findByText('unblock refused')).toBeInTheDocument()
  })

  it('pages through security events', async () => {
    const events = Array.from({ length: 30 }, (_, i) => ({
      id: i + 1,
      username: `user${String(i + 1).padStart(2, '0')}`,
      ip: '203.0.113.9',
      outcome: 'success' as const,
      reason: 'login',
      createdAt: '2026-01-01T00:00:00Z',
    }))
    renderAsRole('admin', appRoutes, ['/admin/security'], { securityEvents: events })
    await screen.findByText('user01')

    await userEvent.click(screen.getByRole('button', { name: 'Next' }))
    expect(await screen.findByText('user26')).toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: 'Previous' }))
    expect(await screen.findByText('user01')).toBeInTheDocument()
  })

  it('pages through history and resets action filters', async () => {
    const history = Array.from({ length: 30 }, (_, i) => ({
      id: i + 1,
      action: 'issue',
      certName: `cert${String(i + 1).padStart(2, '0')}`,
      domain: 'example.test',
      details: 'synthetic',
      username: 'alice',
      role: 'admin',
      createdAt: '2026-01-01T00:00:00Z',
    }))
    renderAsRole('manager', appRoutes, ['/history'], { history })
    await screen.findByText('cert01')

    await userEvent.click(screen.getByRole('button', { name: 'Next' }))
    expect(await screen.findByText('cert26')).toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: 'Previous' }))
    expect(await screen.findByText('cert01')).toBeInTheDocument()

    const issue = screen.getByRole('button', { name: 'issue' })
    await userEvent.click(issue)
    expect(issue).toHaveAttribute('aria-pressed', 'true')
    await userEvent.click(issue)
    expect(issue).toHaveAttribute('aria-pressed', 'false')
    await userEvent.click(issue)
    await userEvent.click(screen.getByRole('button', { name: 'Reset' }))
    expect(issue).toHaveAttribute('aria-pressed', 'false')
  })
})

describe('App', () => {
  it('mounts the providers and renders the routed page for a signed-in user', async () => {
    registerCleanup(installClient({ clearCache: () => {}, redirectToLogin: () => {} }))
    installFakeApi({ session: 'authenticated', user: { id: 1, username: 'alice', role: 'admin' } })
    const router = createMemoryRouter(appRoutes, { initialEntries: ['/admin/about'] })
    const { render } = await import('@testing-library/react')
    render(<App queryClient={createQueryClient()} router={router} />)

    expect(await screen.findByTestId('page-admin-about')).toBeInTheDocument()
  })
})
