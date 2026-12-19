import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { render } from '@testing-library/react'
import type { ReactElement } from 'react'
import { createMemoryRouter, type RouteObject } from 'react-router'
import { RouterProvider } from 'react-router/dom'
import { ToastProvider } from '../components/Toast'
import { installClient } from '../api/client'
import { createQueryClient } from '../api/queryClient'
import type { Role } from '../navigation'
import { registerCleanup } from './cleanup'
import { installFakeApi, type FakeApiState, type FakeUser } from './fakeApi'

export function renderWithProviders(ui: ReactElement, queryClient: QueryClient = createQueryClient()) {
  return {
    queryClient,
    ...render(
      <QueryClientProvider client={queryClient}>
        <ToastProvider>{ui}</ToastProvider>
      </QueryClientProvider>,
    ),
  }
}

export function renderRoutes(
  routes: RouteObject[],
  initialEntries: string[],
  queryClient: QueryClient = createQueryClient(),
) {
  const router = createMemoryRouter(routes, { initialEntries })
  return {
    router,
    ...renderWithProviders(<RouterProvider router={router} />, queryClient),
  }
}

// The same users the navigation tests sign in as.
export const ROLE_USERS: Record<Role, Pick<FakeUser, 'id' | 'username' | 'role'>> = {
  viewer: { id: 2, username: 'bob', role: 'viewer' },
  manager: { id: 3, username: 'mia', role: 'manager' },
  admin: { id: 1, username: 'alice', role: 'admin' },
}

// Signs a user of the given role in against the fake API and renders the
// routes in the real providers. The generated client's interceptors are
// installed (and ejected after the test) so a 401 gets the app's own handling.
// installClient runs first: it resets the client config that installFakeApi
// then points at the fake.
export function renderAsRole(
  role: Role,
  routes: RouteObject[],
  initialEntries: string[] = ['/'],
  api: Partial<Omit<FakeApiState, 'user' | 'session'>> = {},
  // Runs before the first render, which is the only point an operation
  // override (failWith, forbid, respondEmpty) can beat the page's first fetch.
  configure?: (fake: ReturnType<typeof installFakeApi>) => void,
) {
  registerCleanup(installClient({ clearCache: () => {}, redirectToLogin: () => {} }))
  const fake = installFakeApi({ ...api, session: 'authenticated', user: ROLE_USERS[role] })
  configure?.(fake)
  // No retry: the default client backs off in real time on 5xx, which
  // outlasts a test's assertion timeout and hides error states.
  const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return { ...fake, ...renderRoutes(routes, initialEntries, queryClient) }
}
