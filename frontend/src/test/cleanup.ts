const pending: (() => void)[] = []

// Teardown callbacks that helpers register mid-test, because a helper cannot
// call afterEach itself. setup.ts runs them after every test.
export function registerCleanup(fn: () => void) {
  pending.push(fn)
}

export function runCleanups() {
  for (const fn of pending.splice(0)) fn()
}
