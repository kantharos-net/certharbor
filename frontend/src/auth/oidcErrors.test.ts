import { describe, expect, it } from 'vitest'
import { oidcErrorText } from './oidcErrors'

describe('oidcErrorText', () => {
  it('returns nothing when there is no error code', () => {
    expect(oidcErrorText(null)).toBeUndefined()
    expect(oidcErrorText('')).toBeUndefined()
  })

  it.each([
    ['denied', 'Single sign-on was cancelled or refused.'],
    ['expired', 'The single sign-on attempt took too long. Please try again.'],
    ['disabled', 'This account is disabled. Please contact your administrator.'],
  ])('maps %s to fixed text', (code, text) => {
    expect(oidcErrorText(code)).toBe(text)
  })

  it.each(['nonsense', 'toString', '__proto__', 'constructor', 'hasOwnProperty'])(
    'maps the unknown code %s to the generic text, never an inherited property',
    (code) => {
      expect(oidcErrorText(code)).toBe('Single sign-on failed. Please try again.')
    },
  )
})
