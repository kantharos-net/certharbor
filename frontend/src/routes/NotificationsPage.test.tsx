import { screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { describe, expect, it } from 'vitest'
import { renderAsRole } from '../test/render'
import { appRoutes } from './appRoutes'

const PATH = ['/admin/notifications']

describe('notifications page', () => {
  it('shows a loading skeleton, then the stored settings with a blank password', async () => {
    renderAsRole('admin', appRoutes, PATH, { delayMs: 400 })

    expect(
      await screen.findByRole('status', { name: 'Loading notification settings' }, { timeout: 5000 }),
    ).toBeInTheDocument()
    expect(await screen.findByLabelText('Webhook URL')).toHaveValue('https://hooks.example.test/certharbor')
    expect(screen.getByLabelText('Expiry warning (days)')).toHaveValue(14)
    expect(screen.getByLabelText('Host')).toHaveValue('smtp.example.test')
    expect(screen.getByLabelText('Port')).toHaveValue(587)
    expect(screen.getByLabelText('Security')).toHaveValue('starttls')
    expect(screen.getByLabelText('Password')).toHaveValue('')
  })

  it('falls back to empty optional fields and STARTTLS when the server omits them', async () => {
    const view = renderAsRole('admin', appRoutes, PATH, {}, (fake) => {
      fake.state.notifications = {
        ...fake.state.notifications,
        webhookUrl: undefined as unknown as string,
        smtpHost: undefined as unknown as string,
        smtpSecurity: undefined as unknown as 'tls',
        smtpUsername: undefined as unknown as string,
        smtpFrom: undefined as unknown as string,
      }
    })

    expect(await screen.findByLabelText('Webhook URL')).toHaveValue('')
    expect(screen.getByLabelText('Host')).toHaveValue('')
    expect(screen.getByLabelText('Security')).toHaveValue('starttls')
    expect(screen.getByLabelText('Username')).toHaveValue('')
    expect(view.state.notifications.smtpPort).toBe(587)
  })

  it('shows an error state and recovers on retry', async () => {
    const user = userEvent.setup()
    const view = renderAsRole('admin', appRoutes, PATH, {}, (fake) =>
      fake.failWith('GET /api/v1/admin/notifications'),
    )

    expect(await screen.findByTestId('error-state')).toBeInTheDocument()
    view.reset()
    await user.click(screen.getByRole('button', { name: 'Try again' }))

    expect(await screen.findByLabelText('Webhook URL')).toBeInTheDocument()
  })

  it('shows the forbidden message when the data fetch is refused', async () => {
    renderAsRole('admin', appRoutes, PATH, {}, (fake) => fake.forbid('GET /api/v1/admin/notifications'))

    expect(await screen.findByTestId('error-state')).toHaveTextContent('insufficient role')
  })

  it.each(['viewer', 'manager'] as const)('refuses the page to a %s', async (role) => {
    renderAsRole(role, appRoutes, PATH)

    expect(await screen.findByText('Access denied')).toBeInTheDocument()
    expect(screen.queryByTestId('notifications-form')).not.toBeInTheDocument()
  })

  it('saves edited settings and leaves the stored password alone when it is blank', async () => {
    const user = userEvent.setup()
    const view = renderAsRole('admin', appRoutes, PATH)

    const url = await screen.findByLabelText('Webhook URL')
    await user.clear(url)
    await user.type(url, 'https://new.example.test/hook')
    await user.selectOptions(screen.getByLabelText('Security'), 'tls')
    await user.click(screen.getByRole('checkbox', { name: 'Notify on certificate operation failures' }))
    await user.click(screen.getByRole('button', { name: 'Save settings' }))

    expect(await screen.findByText('Notification settings saved.')).toBeInTheDocument()
    const patch = view.calls.find((c) => c.method === 'PATCH' && c.path === '/api/v1/admin/notifications')
    expect(patch?.body).toMatchObject({
      webhookUrl: 'https://new.example.test/hook',
      smtpSecurity: 'tls',
      notifyFailures: true,
      expiryDays: 14,
      smtpPort: 587,
    })
    expect(patch?.body).not.toHaveProperty('smtpPassword')
    expect(patch?.csrf).toBe('csrf-token')
  })

  it('sends a typed password once, clears the field and can reveal it while typing', async () => {
    const user = userEvent.setup()
    const view = renderAsRole('admin', appRoutes, PATH)

    const password = await screen.findByLabelText('Password')
    expect(password).toHaveAttribute('type', 'password')
    await user.type(password, 's3cret')
    await user.click(screen.getByRole('checkbox', { name: 'Show password' }))
    expect(password).toHaveAttribute('type', 'text')
    await user.click(screen.getByRole('button', { name: 'Save settings' }))

    await screen.findByText('Notification settings saved.')
    expect(view.state.notifications.smtpPassword).toBe('s3cret')
    await waitFor(() => expect(screen.getByLabelText('Password')).toHaveValue(''))
  })

  it('maps server validation errors onto the webhook and SMTP fields', async () => {
    const user = userEvent.setup()
    renderAsRole('admin', appRoutes, PATH, {
      notificationsPatchErrors: [
        { location: 'body.webhookUrl', message: 'must be an https URL' },
        { location: 'body.smtpHost', message: 'host is required' },
        { location: 'body.smtpFrom', message: 'not an email address' },
        { location: 'query.page', message: 'ignored: not a body field' },
      ],
    })

    await screen.findByLabelText('Webhook URL')
    await user.click(screen.getByRole('button', { name: 'Save settings' }))

    expect(await screen.findByText('must be an https URL')).toBeInTheDocument()
    expect(screen.getByText('host is required')).toBeInTheDocument()
    expect(screen.getByText('not an email address')).toBeInTheDocument()
    expect(screen.queryByText('ignored: not a body field')).not.toBeInTheDocument()
  })

  it('reports a failed save without field errors', async () => {
    const user = userEvent.setup()
    renderAsRole('admin', appRoutes, PATH, {}, (fake) =>
      fake.failWith('PATCH /api/v1/admin/notifications', 500, 'database is down'),
    )

    await screen.findByLabelText('Webhook URL')
    await user.click(screen.getByRole('button', { name: 'Save settings' }))

    expect(await screen.findByText('database is down')).toBeInTheDocument()
    expect(screen.queryByText('Notification settings saved.')).not.toBeInTheDocument()
  })

  it('sends a test notification and confirms it', async () => {
    const user = userEvent.setup()
    const view = renderAsRole('admin', appRoutes, PATH)

    await user.click(await screen.findByRole('button', { name: 'Send test notification' }))

    expect(await screen.findByText('Test notification sent.')).toBeInTheDocument()
    expect(view.calls.some((c) => c.method === 'POST' && c.path === '/api/v1/admin/notifications/test')).toBe(
      true,
    )
  })

  it('shows the failure when the webhook test is rejected', async () => {
    const user = userEvent.setup()
    renderAsRole('admin', appRoutes, PATH, {}, (fake) =>
      fake.failWith('POST /api/v1/admin/notifications/test', 502, 'webhook returned 502'),
    )

    await user.click(await screen.findByRole('button', { name: 'Send test notification' }))

    expect(await screen.findByText('webhook returned 502')).toBeInTheDocument()
  })
})
