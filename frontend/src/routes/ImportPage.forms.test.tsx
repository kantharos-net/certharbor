/// <reference types="node" />
import { File as NodeFile } from 'node:buffer'
import { fireEvent, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { installClient } from '../api/client'
import { installFakeApi } from '../test/fakeApi'
import { renderRoutes } from '../test/render'
import { appRoutes } from './appRoutes'

const manager = { id: 3, username: 'mgr', role: 'manager' }

describe('import page: forms', () => {
  let eject: () => void
  beforeEach(() => {
    eject = installClient({ clearCache: vi.fn(), redirectToLogin: vi.fn() })
  })
  afterEach(() => eject())

  // jsdom Files stall undici's multipart body reader, so hand the inputs Node Files.
  const attach = (label: string, name: string) =>
    fireEvent.change(screen.getByLabelText(label), {
      target: { files: [new NodeFile(['data'], name, { type: 'application/x-pem-file' })] },
    })

  it('requires a name and a domain on the upload form', async () => {
    const api = installFakeApi({ session: 'authenticated', user: manager })
    renderRoutes(appRoutes, ['/import'])

    await userEvent.click(await screen.findByRole('button', { name: 'Import' }))

    expect(await screen.findByText('Name is required')).toBeInTheDocument()
    expect(screen.getByText('Domain is required')).toBeInTheDocument()
    expect(api.calls.some((c) => c.path.endsWith('/import/upload'))).toBe(false)
  })

  it('asks for both files before uploading', async () => {
    const api = installFakeApi({ session: 'authenticated', user: manager })
    renderRoutes(appRoutes, ['/import'])

    await userEvent.type(await screen.findByLabelText('Name'), 'site')
    await userEvent.type(screen.getByLabelText('Domain'), 'site.test')
    attach('Certificate file', 'site.crt')
    await userEvent.click(screen.getByRole('button', { name: 'Import' }))

    expect(await screen.findByText('Select both a certificate and a key file.')).toBeInTheDocument()
    expect(api.calls.some((c) => c.path.endsWith('/import/upload'))).toBe(false)
  })

  it('uploads a certificate and key and resets the form', async () => {
    const api = installFakeApi({ session: 'authenticated', user: manager })
    renderRoutes(appRoutes, ['/import'])

    await userEvent.type(await screen.findByLabelText('Name'), 'site')
    await userEvent.type(screen.getByLabelText('Domain'), 'site.test')
    attach('Certificate file', 'site.crt')
    attach('Key file', 'site.key')
    expect(screen.getByText('site.crt')).toBeInTheDocument()
    expect(screen.getByText('site.key')).toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: 'Import' }))

    expect(await screen.findByText('site imported.')).toBeInTheDocument()
    expect(api.state.certificates.some((c) => c.name === 'site' && c.domain === 'site.test')).toBe(true)
    await waitFor(() => expect(screen.queryByText('site.crt')).toBeNull())
    expect(screen.getByLabelText('Name')).toHaveValue('')
  })

  it('reports an upload the server rejects and keeps the form filled', async () => {
    const api = installFakeApi({ session: 'authenticated', user: manager })
    api.failWith('POST /api/v1/certificates/import/upload', 422, 'key does not match certificate')
    renderRoutes(appRoutes, ['/import'])

    await userEvent.type(await screen.findByLabelText('Name'), 'site')
    await userEvent.type(screen.getByLabelText('Domain'), 'site.test')
    attach('Certificate file', 'site.crt')
    attach('Key file', 'site.key')
    await userEvent.click(screen.getByRole('button', { name: 'Import' }))

    expect(await screen.findByText('key does not match certificate')).toBeInTheDocument()
    expect(screen.getByLabelText('Name')).toHaveValue('site')
  })

  it('shows the empty state when there are no candidates', async () => {
    installFakeApi({ session: 'authenticated', user: manager, importCandidates: [] })
    renderRoutes(appRoutes, ['/import'])

    await userEvent.click(await screen.findByRole('button', { name: 'Candidates' }))

    expect(await screen.findByText('No unregistered certificates were found on disk.')).toBeInTheDocument()
  })

  it('shows an error state when candidates cannot be listed', async () => {
    const api = installFakeApi({ session: 'authenticated', user: manager })
    api.failWith('GET /api/v1/certificates/import-candidates', 500, 'scan failed')
    renderRoutes(appRoutes, ['/import'])

    await userEvent.click(await screen.findByRole('button', { name: 'Candidates' }))

    expect(await screen.findByText('scan failed', {}, { timeout: 8000 })).toBeInTheDocument()
  }, 15000)

  it('toasts a success when a candidate imports', async () => {
    installFakeApi({ session: 'authenticated', user: manager })
    renderRoutes(appRoutes, ['/import'])

    await userEvent.click(await screen.findByRole('button', { name: 'Candidates' }))
    await screen.findByText('orphan')
    await userEvent.click(screen.getByRole('button', { name: 'Import' }))

    expect(await screen.findByText('orphan imported.')).toBeInTheDocument()
  })

  it('surfaces a per-item error result for a candidate', async () => {
    installFakeApi({
      session: 'authenticated',
      user: manager,
      importPathsError: 'certificate already registered',
    })
    renderRoutes(appRoutes, ['/import'])

    await userEvent.click(await screen.findByRole('button', { name: 'Candidates' }))
    await screen.findByText('orphan')
    await userEvent.click(screen.getByRole('button', { name: 'Import' }))

    expect(await screen.findByText('certificate already registered')).toBeInTheDocument()
    expect(screen.queryByText('orphan imported.')).toBeNull()
  })

  it('surfaces a request failure when importing a candidate', async () => {
    const api = installFakeApi({ session: 'authenticated', user: manager })
    api.failWith('POST /api/v1/certificates/import/paths', 500, 'import crashed')
    renderRoutes(appRoutes, ['/import'])

    await userEvent.click(await screen.findByRole('button', { name: 'Candidates' }))
    await screen.findByText('orphan')
    await userEvent.click(screen.getByRole('button', { name: 'Import' }))

    expect(await screen.findByText('import crashed')).toBeInTheDocument()
  })

  it('validates the manual form fields', async () => {
    const api = installFakeApi({ session: 'authenticated', user: manager })
    renderRoutes(appRoutes, ['/import'])

    await userEvent.click(await screen.findByRole('button', { name: 'Manual' }))
    await userEvent.click(screen.getByRole('button', { name: 'Import' }))

    expect(await screen.findByText('Name is required')).toBeInTheDocument()
    expect(screen.getByText('Domain is required')).toBeInTheDocument()
    expect(screen.getByText('Certificate path is required')).toBeInTheDocument()
    expect(api.calls.some((c) => c.path.endsWith('/import/paths'))).toBe(false)
  })

  it('imports by path with a key path and resets the form', async () => {
    const api = installFakeApi({ session: 'authenticated', user: manager })
    renderRoutes(appRoutes, ['/import'])

    await userEvent.click(await screen.findByRole('button', { name: 'Manual' }))
    await userEvent.type(screen.getByLabelText('Name'), 'manual')
    await userEvent.type(screen.getByLabelText('Domain'), 'manual.test')
    await userEvent.type(screen.getByLabelText('Certificate path'), '/c/m.crt')
    await userEvent.type(screen.getByLabelText('Key path'), '/c/m.key')
    await userEvent.click(screen.getByRole('button', { name: 'Import' }))

    expect(await screen.findByText('manual imported.')).toBeInTheDocument()
    expect(api.calls.find((c) => c.path.endsWith('/import/paths'))?.body).toEqual([
      { name: 'manual', domain: 'manual.test', certPath: '/c/m.crt', keyPath: '/c/m.key' },
    ])
    expect(screen.getByLabelText('Name')).toHaveValue('')
  })

  it('surfaces a per-item error from a manual import', async () => {
    installFakeApi({ session: 'authenticated', user: manager, importPathsError: 'file not found' })
    renderRoutes(appRoutes, ['/import'])

    await userEvent.click(await screen.findByRole('button', { name: 'Manual' }))
    await userEvent.type(screen.getByLabelText('Name'), 'manual')
    await userEvent.type(screen.getByLabelText('Domain'), 'manual.test')
    await userEvent.type(screen.getByLabelText('Certificate path'), '/c/m.crt')
    await userEvent.click(screen.getByRole('button', { name: 'Import' }))

    expect(await screen.findByText('file not found')).toBeInTheDocument()
    expect(screen.getByLabelText('Name')).toHaveValue('manual')
  })

  it('surfaces a request failure from a manual import', async () => {
    const api = installFakeApi({ session: 'authenticated', user: manager })
    api.failWith('POST /api/v1/certificates/import/paths', 500, 'import crashed')
    renderRoutes(appRoutes, ['/import'])

    await userEvent.click(await screen.findByRole('button', { name: 'Manual' }))
    await userEvent.type(screen.getByLabelText('Name'), 'manual')
    await userEvent.type(screen.getByLabelText('Domain'), 'manual.test')
    await userEvent.type(screen.getByLabelText('Certificate path'), '/c/m.crt')
    await userEvent.click(screen.getByRole('button', { name: 'Import' }))

    expect(await screen.findByText('import crashed')).toBeInTheDocument()
  })
})
