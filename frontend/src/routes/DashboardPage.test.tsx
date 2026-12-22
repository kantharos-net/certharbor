import { screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { describe, expect, it } from 'vitest'
import type { FakeCertificate } from '../test/fakeApi'
import { renderAsRole } from '../test/render'
import { appRoutes } from './appRoutes'

const cert = (id: number, expiryStatus: string): FakeCertificate => ({
  id,
  name: `c${id}`,
  domain: `c${id}.test`,
  status: 'active',
  keyType: 'EC:P-256',
  serial: `0${id}`,
  expiryStatus,
  issuedAt: '2026-01-01T00:00:00Z',
  expiresAt: '2027-01-01T00:00:00Z',
})

describe('dashboard page', () => {
  it('greets the signed-in user after a loading state', async () => {
    renderAsRole('manager', appRoutes, ['/'], { delayMs: 400 })

    expect(
      await screen.findByRole('status', { name: 'Loading dashboard' }, { timeout: 5000 }),
    ).toBeInTheDocument()
    expect(await screen.findByRole('heading', { name: 'Welcome, mia' })).toBeInTheDocument()
  })

  it('summarises certificate counts by status and a reachable CA', async () => {
    renderAsRole('viewer', appRoutes, ['/'], {
      certificates: [cert(1, 'ok'), cert(2, 'ok'), cert(3, 'warning'), cert(4, 'expired')],
    })

    const certs = await screen.findByTestId('dashboard-certificates')
    expect(within(certs).getByText('4')).toBeInTheDocument()
    expect(within(certs).getByText('2 ok')).toBeInTheDocument()
    expect(within(certs).getByText('1 warning')).toBeInTheDocument()
    expect(within(certs).getByText('1 expired')).toBeInTheDocument()
    const ca = screen.getByTestId('dashboard-ca')
    expect(within(ca).getByText('reachable')).toBeInTheDocument()
    expect(within(ca).getByText('CN=Fake Root CA')).toBeInTheDocument()
  })

  it('shows zero counts when there are no certificates and treats missing statuses as zero', async () => {
    renderAsRole('admin', appRoutes, ['/'], { certificates: [] })

    const certs = await screen.findByTestId('dashboard-certificates')
    expect(within(certs).getByText('0 ok')).toBeInTheDocument()
    expect(within(certs).getByText('0 warning')).toBeInTheDocument()
    expect(within(certs).getByText('0 expired')).toBeInTheDocument()
  })

  it('shows an error state and recovers on retry', async () => {
    const user = userEvent.setup()
    const view = renderAsRole('admin', appRoutes, ['/'], { dashboardDown: true })

    expect(await screen.findByTestId('error-state')).toHaveTextContent('dashboard unavailable')
    view.state.dashboardDown = false
    await user.click(screen.getByRole('button', { name: 'Try again' }))

    expect(await screen.findByTestId('dashboard-certificates')).toBeInTheDocument()
  })

  it('shows the forbidden message when the dashboard is refused', async () => {
    renderAsRole('viewer', appRoutes, ['/'], {}, (fake) => fake.forbid('GET /api/v1/dashboard'))

    expect(await screen.findByTestId('error-state')).toHaveTextContent('insufficient role')
    expect(screen.getByRole('heading', { name: 'Welcome, bob' })).toBeInTheDocument()
  })
})
