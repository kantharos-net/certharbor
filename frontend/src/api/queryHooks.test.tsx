import { client } from '@kantharos-net/certharbor-client/client'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { renderHook, waitFor } from '@testing-library/react'
import type { ReactNode } from 'react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import {
  useAcmeCertificates,
  useAcmeEvents,
  useAcmeOptions,
  useAcmeSettings,
  downloadAcmeCrt,
  downloadAcmeKey,
} from './acme'
import { useBackups, navigateToBackupDownload } from './backups'
import {
  downloadCaChain,
  downloadCaIntermediate,
  downloadCaRoot,
  downloadCertificateCrt,
  downloadCertificateKey,
  useCaInfo,
  useCertificate,
  useCertificateOptions,
  useCertificates,
  useImportCandidates,
} from './certificates'
import { useMfaEnrollmentQr, useMfaStatus } from './mfa'
import { useNotificationSettings } from './notifications'
import { useTemporaryUsers, useUser, useUsers } from './users'

const downloadBlob = vi.hoisted(() => vi.fn())
vi.mock('./downloadBlob', () => ({ downloadBlob }))

let requests: URL[] = []
let reply: () => Response

beforeEach(() => {
  requests = []
  downloadBlob.mockReset()
  reply = () => new Response('{}', { status: 200, headers: { 'Content-Type': 'application/json' } })
  client.setConfig({
    baseUrl: 'http://localhost',
    fetch: async (input: URL | RequestInfo, init?: RequestInit) => {
      const req = input instanceof Request ? input : new Request(input, init)
      requests.push(new URL(req.url))
      return reply()
    },
  })
})

function wrapper({ children }: { children: ReactNode }) {
  const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return <QueryClientProvider client={queryClient}>{children}</QueryClientProvider>
}

async function lastRequest(hook: () => { isSuccess: boolean }) {
  const { result } = renderHook(hook, { wrapper })
  await waitFor(() => expect(result.current.isSuccess).toBe(true))
  return requests.at(-1)!
}

describe('query hooks request the operation they wrap', () => {
  it.each([
    ['useBackups', () => useBackups(), '/api/v1/admin/backups'],
    ['useCaInfo', () => useCaInfo(), '/api/v1/ca'],
    ['useCertificateOptions', () => useCertificateOptions(), '/api/v1/certificates/options'],
    ['useCertificate', () => useCertificate(7), '/api/v1/certificates/7'],
    ['useImportCandidates', () => useImportCandidates(), '/api/v1/certificates/import-candidates'],
    ['useAcmeOptions', () => useAcmeOptions(), '/api/v1/acme/options'],
    ['useAcmeSettings', () => useAcmeSettings(), '/api/v1/acme/settings'],
    ['useNotificationSettings', () => useNotificationSettings(), '/api/v1/admin/notifications'],
    ['useMfaStatus', () => useMfaStatus(), '/api/v1/profile/mfa'],
    ['useTemporaryUsers', () => useTemporaryUsers(), '/api/v1/temporary-users'],
    ['useUser (enabled)', () => useUser(3, true), '/api/v1/users/3'],
    ['useMfaEnrollmentQr (enabled)', () => useMfaEnrollmentQr(true), '/api/v1/profile/mfa/enrollment/qr'],
  ])('%s', async (_name, hook, path) => {
    expect((await lastRequest(hook)).pathname).toBe(path)
  })

  it('does not fetch a gated query while disabled', async () => {
    renderHook(() => useUser(3, false), { wrapper })
    renderHook(() => useMfaEnrollmentQr(false), { wrapper })
    await new Promise((r) => setTimeout(r, 20))
    expect(requests).toHaveLength(0)
  })

  it('sends the certificate list filters and drops an empty search', async () => {
    const full = await lastRequest(() => useCertificates({ page: 2, pageSize: 10, q: 'web' }, 'active'))
    expect(full.searchParams.get('page')).toBe('2')
    expect(full.searchParams.get('pageSize')).toBe('10')
    expect(full.searchParams.get('q')).toBe('web')
    expect(full.searchParams.get('status')).toBe('active')

    const bare = await lastRequest(() => useCertificates({ page: 1, pageSize: 25, q: '' }))
    expect(bare.searchParams.has('q')).toBe(false)
    expect(bare.searchParams.has('status')).toBe(false)
  })

  it('sends the user list search and drops it when empty', async () => {
    expect((await lastRequest(() => useUsers({ page: 1, pageSize: 25 }, 'bo'))).searchParams.get('q')).toBe(
      'bo',
    )
    expect((await lastRequest(() => useUsers({ page: 1, pageSize: 25 }, ''))).searchParams.has('q')).toBe(
      false,
    )
  })

  it('sends the acme list and the event domain filter, dropping an empty domain', async () => {
    const list = await lastRequest(() => useAcmeCertificates({ page: 3, pageSize: 5 }))
    expect(list.searchParams.get('page')).toBe('3')
    expect(
      (await lastRequest(() => useAcmeEvents({ page: 1, pageSize: 25 }, 'a.test'))).searchParams.get(
        'domain',
      ),
    ).toBe('a.test')
    expect(
      (await lastRequest(() => useAcmeEvents({ page: 1, pageSize: 25 }, ''))).searchParams.has('domain'),
    ).toBe(false)
  })
})

describe('downloads', () => {
  it.each([
    [
      'certificate crt',
      () => downloadCertificateCrt(4, 'web'),
      '/api/v1/certificates/4/certificate',
      'web.crt',
    ],
    ['certificate key', () => downloadCertificateKey(4, 'web'), '/api/v1/certificates/4/key', 'web.key'],
    ['CA root', () => downloadCaRoot(), '/api/v1/ca/root', 'root_ca.crt'],
    ['CA intermediate', () => downloadCaIntermediate(), '/api/v1/ca/intermediate', 'intermediate_ca.crt'],
    ['CA chain', () => downloadCaChain(), '/api/v1/ca/chain', 'ca_chain.pem'],
    ['acme crt', () => downloadAcmeCrt(2, 'a.test'), '/api/v1/acme/certificates/2/certificate', 'a.test.crt'],
    ['acme key', () => downloadAcmeKey(2, 'a.test'), '/api/v1/acme/certificates/2/key', 'a.test.key'],
  ])('%s fetches the right path and names the file', async (_name, run, path, filename) => {
    reply = () => new Response('pem', { status: 200, headers: { 'Content-Type': 'application/x-pem-file' } })
    await run()
    expect(requests.at(-1)?.pathname).toBe(path)
    expect(downloadBlob).toHaveBeenCalledOnce()
    expect(downloadBlob.mock.calls[0]![0]).toBeInstanceOf(Blob)
    expect(downloadBlob.mock.calls[0]![1]).toBe(filename)
  })

  it('throws the problem body and downloads nothing when the server refuses', async () => {
    reply = () =>
      new Response('{"status":403,"title":"Forbidden"}', {
        status: 403,
        headers: { 'Content-Type': 'application/problem+json' },
      })
    await expect(downloadCertificateKey(4, 'web')).rejects.toMatchObject({ status: 403 })
    await expect(downloadAcmeKey(2, 'a.test')).rejects.toMatchObject({ status: 403 })
    expect(downloadBlob).not.toHaveBeenCalled()
  })

  it('throws a generic error when the response has no body', async () => {
    reply = () => new Response(null, { status: 204 })
    await expect(downloadCaRoot()).rejects.toThrow('Download failed')
    await expect(downloadAcmeCrt(2, 'a.test')).rejects.toThrow('Download failed')
    expect(downloadBlob).not.toHaveBeenCalled()
  })
})

describe('navigateToBackupDownload', () => {
  const assign = vi.fn()
  beforeEach(() => {
    assign.mockReset()
    vi.stubGlobal('location', { assign })
    return () => void vi.unstubAllGlobals()
  })

  it('navigates to a backup download path', () => {
    navigateToBackupDownload('/api/v1/admin/backups/abc_1-2/download')
    expect(assign).toHaveBeenCalledWith('/api/v1/admin/backups/abc_1-2/download')
  })

  it.each([
    'https://evil.test/api/v1/admin/backups/a/download',
    '/api/v1/admin/backups/../x/download',
    '/index.html',
    '',
  ])('refuses %j without navigating', (url) => {
    expect(() => navigateToBackupDownload(url)).toThrow('Unexpected backup download URL shape.')
    expect(assign).not.toHaveBeenCalled()
  })
})
