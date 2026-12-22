import { screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { describe, expect, it } from 'vitest'
import { renderAsRole } from '../test/render'
import { appRoutes } from './appRoutes'

describe('not found page', () => {
  it('renders for an unknown address inside the app shell', async () => {
    renderAsRole('viewer', appRoutes, ['/definitely/not/a/page'])

    const page = await screen.findByTestId('page-not-found')
    expect(page).toHaveTextContent('Page not found')
  })

  it('links back to the dashboard', async () => {
    const user = userEvent.setup()
    const view = renderAsRole('viewer', appRoutes, ['/nope'])

    await user.click(await screen.findByRole('link', { name: 'Back to the dashboard' }))

    expect(await screen.findByTestId('page-dashboard')).toBeInTheDocument()
    expect(view.router.state.location.pathname).toBe('/')
  })
})
