package testutil

import (
	"context"
	"sync"

	"certharbor/acme"
)

// FakeIssuer is an acme.Issuer that never touches lego or the network. It
// returns Result (or Err) and records every config it was asked to issue.
type FakeIssuer struct {
	mu     sync.Mutex
	Result *acme.ACMEResult
	Err    error
	calls  []acme.ACMEConfig
}

var _ acme.Issuer = (*FakeIssuer)(nil)

// Issue records cfg and returns the canned outcome. A nil Result with a nil
// Err yields an empty result so callers can dereference it.
func (f *FakeIssuer) Issue(_ context.Context, cfg *acme.ACMEConfig) (*acme.ACMEResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, *cfg)
	if f.Err != nil {
		return nil, f.Err
	}
	if f.Result == nil {
		return &acme.ACMEResult{}, nil
	}
	return f.Result, nil
}

// Calls returns a copy of the configs passed to Issue, oldest first.
func (f *FakeIssuer) Calls() []acme.ACMEConfig {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]acme.ACMEConfig(nil), f.calls...)
}
