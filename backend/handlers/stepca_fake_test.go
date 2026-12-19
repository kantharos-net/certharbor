package handlers

import "certharbor/internal/testutil"

// FakeCA is kept as an alias so the handlers tests did not have to change when
// the fake moved to internal/testutil.
type FakeCA = testutil.FakeCA
