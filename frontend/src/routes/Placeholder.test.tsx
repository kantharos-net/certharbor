import { screen } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import { renderWithProviders } from '../test/render'
import { placeholderFor } from './Placeholder'

describe('placeholder page', () => {
  it('renders the route title, name and a not-built notice under its own test id', () => {
    const Page = placeholderFor({ name: 'widgets', title: 'Widgets' })
    renderWithProviders(<Page />)

    expect(screen.getByTestId('page-widgets')).toBeInTheDocument()
    expect(screen.getByRole('heading', { name: 'Widgets' })).toBeInTheDocument()
    expect(screen.getByText('widgets')).toBeInTheDocument()
    expect(screen.getByText('Nothing here yet')).toBeInTheDocument()
    expect(screen.getByText('This page has not been built.')).toBeInTheDocument()
  })

  it('names the component after the route so devtools can tell placeholders apart', () => {
    expect(placeholderFor({ name: 'gadgets', title: 'Gadgets' }).displayName).toBe('Placeholder(gadgets)')
  })
})
