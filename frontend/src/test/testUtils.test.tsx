import { screen, within } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import { client } from '@kantharos-net/certharbor-client/client'
import { appRoutes } from '../routes/appRoutes'
import { runCleanups } from './cleanup'
import { installFakeApi } from './fakeApi'
import { renderAsRole, ROLE_USERS } from './render'

// The generated client consumes the body, so read the parsed result instead.
async function get(path: string) {
  const result = await client.get({ url: path })
  return {
    status: result.response!.status,
    contentType: result.response!.headers.get('Content-Type'),
    body: result.error ?? result.data,
  }
}

async function sidebar() {
  return within(await screen.findByRole('complementary'))
}

describe('renderAsRole', () => {
  it('signs a viewer in and hides the admin link', async () => {
    const { state } = renderAsRole('viewer', appRoutes, ['/'])
    expect(state.user.role).toBe('viewer')
    expect(state.session).toBe('authenticated')
    const nav = await sidebar()
    expect(await nav.findByRole('link', { name: 'All Certificates' })).toBeInTheDocument()
    expect(nav.queryByText('Admin Panel')).toBeNull()
  })

  it('signs a manager in and shows the Local CA group but no admin link', async () => {
    renderAsRole('manager', appRoutes, ['/'])
    const nav = await sidebar()
    expect(await nav.findByText('Local CA')).toBeInTheDocument()
    expect(nav.queryByText('Admin Panel')).toBeNull()
  })

  it('signs an admin in and shows the admin link', async () => {
    renderAsRole('admin', appRoutes, ['/'])
    const nav = await sidebar()
    expect(await nav.findByRole('link', { name: 'Admin Panel' })).toBeInTheDocument()
  })

  it('denies a viewer an admin route through the real RequireRole gate', async () => {
    renderAsRole('viewer', appRoutes, ['/admin/users'])
    expect(await screen.findByText('Access denied')).toBeInTheDocument()
  })

  it('passes api overrides through to the fake', () => {
    const { state } = renderAsRole('admin', appRoutes, ['/history'], { history: [] })
    expect(state.history).toEqual([])
    expect(ROLE_USERS.admin.username).toBe('alice')
  })

  it('ejects the client interceptors after the test', () => {
    renderAsRole('admin', appRoutes, ['/'])
    expect(client.interceptors.request.fns.some(Boolean)).toBe(true)
    runCleanups()
    expect(client.interceptors.request.fns.some(Boolean)).toBe(false)
  })
})

describe('fakeApi operation helpers', () => {
  it('failWith answers one operation with a problem and leaves others alone', async () => {
    const api = installFakeApi({ session: 'authenticated' })
    api.failWith('GET /api/v1/history', 503, 'history is down')

    const failed = await get('/api/v1/history')
    expect(failed.status).toBe(503)
    expect(failed.contentType).toBe('application/problem+json')
    expect(failed.body).toMatchObject({ status: 503, detail: 'history is down' })

    expect((await get('/api/v1/provisioners')).status).toBe(200)
  })

  it('failWith defaults to 500', async () => {
    const api = installFakeApi({ session: 'authenticated' })
    api.failWith('GET /api/v1/history')
    expect((await get('/api/v1/history')).status).toBe(500)
  })

  it('forbid answers 403 with the forbidden problem type', async () => {
    const api = installFakeApi({ session: 'authenticated' })
    api.forbid('GET /api/v1/users')

    const res = await get('/api/v1/users')
    expect(res.status).toBe(403)
    expect(res.body).toMatchObject({ type: 'https://certharbor/errors/forbidden' })
  })

  it('respondEmpty answers an empty page envelope by default', async () => {
    const api = installFakeApi({ session: 'authenticated' })
    api.respondEmpty('GET /api/v1/certificates')

    const res = await get('/api/v1/certificates')
    expect(res.status).toBe(200)
    expect(res.body).toEqual({ items: [], page: 1, pageSize: 25, total: 0, totalPages: 1 })
  })

  it('respondEmpty answers a bare empty array for list endpoints', async () => {
    const api = installFakeApi({ session: 'authenticated' })
    api.respondEmpty('GET /api/v1/provisioners', 'list')
    expect((await get('/api/v1/provisioners')).body).toEqual([])
  })

  it('reset restores the built-in replies', async () => {
    const api = installFakeApi({ session: 'authenticated' })
    api.failWith('GET /api/v1/provisioners')
    expect((await get('/api/v1/provisioners')).status).toBe(500)
    api.reset()
    expect((await get('/api/v1/provisioners')).status).toBe(200)
  })

  it('an overridden operation is still recorded in calls', async () => {
    const api = installFakeApi({ session: 'authenticated' })
    api.forbid('GET /api/v1/users')
    await get('/api/v1/users')
    expect(api.calls.map((c) => `${c.method} ${c.path}`)).toContain('GET /api/v1/users')
  })

  it('surfaces a forced failure in the page that calls it', async () => {
    renderAsRole('admin', appRoutes, ['/provisioners'], {}, (api) =>
      api.failWith('GET /api/v1/provisioners', 500, 'provisioners unavailable'),
    )
    expect(await screen.findByTestId('error-state')).toBeInTheDocument()
  })
})
