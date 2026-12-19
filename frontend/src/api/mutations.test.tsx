import { client } from '@kantharos-net/certharbor-client/client'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act, renderHook, waitFor } from '@testing-library/react'
import type { ReactNode } from 'react'
import { beforeEach, describe, expect, it } from 'vitest'
import {
  useCreateAcmeCertificate,
  useDeleteAcmeCertificate,
  usePatchAcmeCertificateAutoRenew,
  usePatchAcmeSettings,
  useRenewAcmeCertificate,
} from './acme'
import { useCreateBackup } from './backups'
import {
  useCreateCertificate,
  useImportCertificatesByPaths,
  useImportCertificateUpload,
  useRenewCertificate,
  useRevokeCertificate,
} from './certificates'
import { operationsFor, type Tag } from './invalidation'
import { useConfirmMfaEnrollment, useDisableMfa, useStartMfaEnrollment } from './mfa'
import { usePatchNotifications, useTestNotifications } from './notifications'
import {
  useCreateTemporaryUser,
  useCreateUser,
  useDeleteTemporaryUser,
  useDeleteUser,
  useResetUserPassword,
  useUpdateUser,
} from './users'

// Every mutation answers 200 {} so onSuccess always runs; what is under test
// is which cached queries each mutation marks stale.
const requests: { method: string; path: string }[] = []

beforeEach(() => {
  requests.length = 0
  client.setConfig({
    baseUrl: 'http://localhost',
    fetch: async (input: URL | RequestInfo, init?: RequestInit) => {
      const req = input instanceof Request ? input : new Request(input, init)
      requests.push({ method: req.method, path: new URL(req.url).pathname })
      return new Response('{}', { status: 200, headers: { 'Content-Type': 'application/json' } })
    },
  })
})

function seeded(tag: Tag) {
  const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  const own = [{ _id: operationsFor(tag)[0] }]
  const foreign = [{ _id: 'getSession' }]
  queryClient.setQueryData(own, 1)
  queryClient.setQueryData(foreign, 1)
  const wrapper = ({ children }: { children: ReactNode }) => (
    <QueryClientProvider client={queryClient}>{children}</QueryClientProvider>
  )
  return { queryClient, own, foreign, wrapper }
}

const cases: [string, () => { mutateAsync: (v: never) => Promise<unknown> }, Tag][] = [
  ['useCreateCertificate', useCreateCertificate, 'certificates'],
  ['useRenewCertificate', useRenewCertificate, 'certificates'],
  ['useRevokeCertificate', useRevokeCertificate, 'certificates'],
  ['useImportCertificateUpload', useImportCertificateUpload, 'certificates'],
  ['useImportCertificatesByPaths', useImportCertificatesByPaths, 'certificates'],
  ['useCreateAcmeCertificate', useCreateAcmeCertificate, 'acme'],
  ['useRenewAcmeCertificate', useRenewAcmeCertificate, 'acme'],
  ['useDeleteAcmeCertificate', useDeleteAcmeCertificate, 'acme'],
  ['usePatchAcmeCertificateAutoRenew', usePatchAcmeCertificateAutoRenew, 'acme'],
  ['usePatchAcmeSettings', usePatchAcmeSettings, 'acme'],
  ['useCreateBackup', useCreateBackup, 'admin'],
  ['usePatchNotifications', usePatchNotifications, 'admin'],
  ['useStartMfaEnrollment', useStartMfaEnrollment, 'profile'],
  ['useConfirmMfaEnrollment', useConfirmMfaEnrollment, 'profile'],
  ['useDisableMfa', useDisableMfa, 'profile'],
  ['useCreateUser', useCreateUser, 'users'],
  ['useUpdateUser', useUpdateUser, 'users'],
  ['useDeleteUser', useDeleteUser, 'users'],
  ['useCreateTemporaryUser', useCreateTemporaryUser, 'users'],
  ['useDeleteTemporaryUser', useDeleteTemporaryUser, 'users'],
]

describe('mutation cache invalidation', () => {
  it.each(cases)('%s marks only the %s tag queries stale', async (_name, hook, tag) => {
    const { queryClient, own, foreign, wrapper } = seeded(tag)
    const { result } = renderHook(hook, { wrapper })

    await act(() => result.current.mutateAsync({ path: { id: 1 }, body: {} } as never))

    expect(requests).toHaveLength(1)
    await waitFor(() => expect(queryClient.getQueryState(own)?.isInvalidated).toBe(true))
    expect(queryClient.getQueryState(foreign)?.isInvalidated).toBe(false)
  })

  it('useResetUserPassword sends its request and invalidates nothing', async () => {
    const { queryClient, own, wrapper } = seeded('users')
    const { result } = renderHook(useResetUserPassword, { wrapper })

    await act(() => result.current.mutateAsync({ path: { id: 1 }, body: {} } as never))

    expect(requests).toHaveLength(1)
    expect(queryClient.getQueryState(own)?.isInvalidated).toBe(false)
  })

  it('useTestNotifications sends its request and invalidates nothing', async () => {
    const { queryClient, own, wrapper } = seeded('admin')
    const { result } = renderHook(useTestNotifications, { wrapper })

    await act(() => result.current.mutateAsync({} as never))

    expect(requests).toHaveLength(1)
    expect(queryClient.getQueryState(own)?.isInvalidated).toBe(false)
  })

  it('does not invalidate when the mutation fails', async () => {
    client.setConfig({
      fetch: async () =>
        new Response('{"status":500}', {
          status: 500,
          headers: { 'Content-Type': 'application/problem+json' },
        }),
    })
    const { queryClient, own, wrapper } = seeded('certificates')
    const { result } = renderHook(useCreateCertificate, { wrapper })

    await act(() => result.current.mutateAsync({ body: {} } as never).catch(() => undefined))

    expect(queryClient.getQueryState(own)?.isInvalidated).toBe(false)
  })
})
