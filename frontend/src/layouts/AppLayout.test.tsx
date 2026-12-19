import { screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, describe, expect, it } from 'vitest'
import { appRoutes } from '../routes/appRoutes'
import { renderAsRole } from '../test/render'

afterEach(() => {
  document.body.className = ''
})

describe('app layout sidebar', () => {
  it('shows a loading placeholder in place of the navigation until the config arrives', async () => {
    renderAsRole('manager', appRoutes, ['/'])

    expect(await screen.findByRole('status', { name: 'Loading navigation' })).toBeInTheDocument()
    expect(await screen.findByRole('button', { name: /Certificates/ })).toBeInTheDocument()
    expect(screen.queryByRole('status', { name: 'Loading navigation' })).toBeNull()
  })

  it('toggles a nav group with the mouse, Enter and Space', async () => {
    const user = userEvent.setup()
    renderAsRole('manager', appRoutes, ['/'])

    const toggle = await screen.findByRole('button', { name: /Certificates/ })
    expect(toggle).toHaveAttribute('aria-expanded', 'false')

    await user.click(toggle)
    expect(toggle).toHaveAttribute('aria-expanded', 'true')

    toggle.focus()
    await user.keyboard('{Enter}')
    expect(toggle).toHaveAttribute('aria-expanded', 'false')

    await user.keyboard(' ')
    expect(toggle).toHaveAttribute('aria-expanded', 'true')
  })

  it('collapses the sidebar from the Menu button and reopens it from Open menu', async () => {
    const user = userEvent.setup()
    renderAsRole('viewer', appRoutes, ['/'])

    const sidebar = await screen.findByRole('complementary')
    expect(sidebar).not.toHaveClass('collapsed')

    await user.click(screen.getByRole('button', { name: 'Menu' }))
    expect(sidebar).toHaveClass('collapsed')

    await user.click(screen.getByRole('button', { name: 'Open menu' }))
    expect(sidebar).not.toHaveClass('collapsed')
  })
})
