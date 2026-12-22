import { screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { describe, expect, it } from 'vitest'
import type { RouteObject } from 'react-router'
import { AuthGate } from '../auth/AuthGate'
import type { Role } from '../navigation'
import { renderAsRole } from '../test/render'
import { RequireRole } from './RequireRole'

function routesFor(role: Role, standalone: boolean): RouteObject[] {
  return [
    {
      Component: AuthGate,
      children: [
        { path: '/', element: <div>home page</div> },
        {
          element: <RequireRole role={role} standalone={standalone} />,
          children: [{ path: '/guarded', element: <div>guarded content</div> }],
        },
      ],
    },
  ]
}

describe('RequireRole', () => {
  it.each([
    ['viewer', 'viewer'],
    ['manager', 'viewer'],
    ['manager', 'manager'],
    ['admin', 'manager'],
    ['admin', 'admin'],
  ] as const)('lets a %s into a %s page', async (have, need) => {
    renderAsRole(have, routesFor(need, false), ['/guarded'])

    expect(await screen.findByText('guarded content')).toBeInTheDocument()
  })

  it.each([
    ['viewer', 'manager'],
    ['viewer', 'admin'],
    ['manager', 'admin'],
  ] as const)('shows access denied to a %s on a %s page', async (have, need) => {
    renderAsRole(have, routesFor(need, false), ['/guarded'])

    expect(await screen.findByText('Access denied')).toBeInTheDocument()
    expect(screen.getByText('Your role cannot open this page.')).toBeInTheDocument()
    expect(screen.queryByText('guarded content')).not.toBeInTheDocument()
  })

  it('shows a loading skeleton until the role levels have loaded', async () => {
    renderAsRole('admin', routesFor('admin', false), ['/guarded'], { delayMs: 40 })

    expect(await screen.findByRole('status', { name: 'Loading' })).toBeInTheDocument()
    expect(await screen.findByText('guarded content')).toBeInTheDocument()
  })

  it('offers a way back when the denial is standalone', async () => {
    const user = userEvent.setup()
    renderAsRole('viewer', routesFor('admin', true), ['/guarded'])

    expect(await screen.findByText('Access denied')).toBeInTheDocument()
    await user.click(screen.getByRole('link', { name: 'Back to the application' }))

    expect(await screen.findByText('home page')).toBeInTheDocument()
  })

  it('does not offer the way back link when the denial is inline', async () => {
    renderAsRole('viewer', routesFor('admin', false), ['/guarded'])

    expect(await screen.findByText('Access denied')).toBeInTheDocument()
    expect(screen.queryByRole('link', { name: 'Back to the application' })).not.toBeInTheDocument()
  })
})
