import { screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { navigateToBackupDownload } from '../api/backups'
import { renderAsRole } from '../test/render'
import { appRoutes } from './appRoutes'

// The real helper assigns window.location, which jsdom cannot navigate. The
// URL-shape guard is covered against the real function in api/backups tests.
vi.mock('../api/backups', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../api/backups')>()),
  navigateToBackupDownload: vi.fn(),
}))

const PATH = ['/admin/backup']

describe('backups page', () => {
  beforeEach(() => vi.mocked(navigateToBackupDownload).mockReset())

  it('shows a loading skeleton, then the backups with human sizes and download links', async () => {
    renderAsRole('admin', appRoutes, PATH, { delayMs: 400 })

    expect(
      await screen.findByRole('status', { name: 'Loading backups' }, { timeout: 5000 }),
    ).toBeInTheDocument()
    const row = (await screen.findByText('bk-1')).closest('tr')!
    expect(within(row).getByText('2.0 KB')).toBeInTheDocument()
    expect(within(row).getByRole('link', { name: 'Download' })).toHaveAttribute(
      'href',
      '/api/v1/admin/backups/bk-1/download',
    )
  })

  it.each([
    [512, '512 B'],
    [5 * 1024 * 1024, '5.0 MB'],
    [3 * 1024 ** 3, '3.0 GB'],
    [2 * 1024 ** 4, '2.0 TB'],
    [5000 * 1024 ** 4, '5000.0 TB'],
  ])('formats %i bytes as %s', async (sizeBytes, label) => {
    renderAsRole('admin', appRoutes, PATH, {
      backups: [{ id: 'big', createdAt: '2026-01-01T00:00:00Z', sizeBytes, downloadUrl: '/x' }],
    })

    expect(await screen.findByText(label)).toBeInTheDocument()
  })

  it('shows the empty state when there are no backups', async () => {
    renderAsRole('admin', appRoutes, PATH, {}, (fake) =>
      fake.respondEmpty('GET /api/v1/admin/backups', 'list'),
    )

    expect(await screen.findByText('No backups yet')).toBeInTheDocument()
    expect(screen.queryByRole('table')).not.toBeInTheDocument()
  })

  it('shows an error state and recovers on retry', async () => {
    const user = userEvent.setup()
    const view = renderAsRole('admin', appRoutes, PATH, {}, (fake) =>
      fake.failWith('GET /api/v1/admin/backups'),
    )

    expect(await screen.findByTestId('error-state')).toBeInTheDocument()
    view.reset()
    await user.click(screen.getByRole('button', { name: 'Try again' }))

    expect(await screen.findByText('bk-1')).toBeInTheDocument()
  })

  it('shows the forbidden message when the list is refused', async () => {
    renderAsRole('admin', appRoutes, PATH, {}, (fake) => fake.forbid('GET /api/v1/admin/backups'))

    expect(await screen.findByTestId('error-state')).toHaveTextContent('insufficient role')
  })

  it.each(['viewer', 'manager'] as const)('refuses the page to a %s', async (role) => {
    renderAsRole(role, appRoutes, PATH)

    expect(await screen.findByText('Access denied')).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Create backup' })).not.toBeInTheDocument()
  })

  it('creates a backup, lists it and starts its download', async () => {
    const user = userEvent.setup()
    const view = renderAsRole('admin', appRoutes, PATH)

    await user.click(await screen.findByRole('button', { name: 'Create backup' }))

    expect(await screen.findByText('Backup created. Download starting…')).toBeInTheDocument()
    expect(await screen.findByText('bk-2')).toBeInTheDocument()
    expect(navigateToBackupDownload).toHaveBeenCalledWith('/api/v1/admin/backups/bk-2/download')
    expect(view.calls.find((c) => c.method === 'POST' && c.path === '/api/v1/admin/backups')?.csrf).toBe(
      'csrf-token',
    )
  })

  it('reports a failed backup and starts no download', async () => {
    const user = userEvent.setup()
    renderAsRole('admin', appRoutes, PATH, {}, (fake) =>
      fake.failWith('POST /api/v1/admin/backups', 500, 'pg_dump failed'),
    )

    await user.click(await screen.findByRole('button', { name: 'Create backup' }))

    expect(await screen.findByText('pg_dump failed')).toBeInTheDocument()
    expect(navigateToBackupDownload).not.toHaveBeenCalled()
  })
})
