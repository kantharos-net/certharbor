import '@testing-library/jest-dom/vitest'
import { cleanup } from '@testing-library/react'
import { afterEach } from 'vitest'
import { runCleanups } from './cleanup'

afterEach(() => {
  cleanup()
  runCleanups()
})
