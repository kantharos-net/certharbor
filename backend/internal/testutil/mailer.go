// Package testutil holds hand-written fakes for the Handler's injectable
// seams. It must never be imported by production code (depguard enforces
// this), and it must not import certharbor/handlers so that handlers' own
// tests can use it without an import cycle: each fake satisfies the matching
// handlers interface structurally.
package testutil

import (
	"context"
	"sync"
)

// SentMail is one message captured by FakeMailer.
type SentMail struct {
	To      []string
	Subject string
	Body    string
}

// FakeMailer records outgoing mail instead of speaking SMTP. Set Err to make
// every Send fail.
type FakeMailer struct {
	mu   sync.Mutex
	Err  error
	sent []SentMail
}

// Send records the message, or returns Err without recording it.
func (f *FakeMailer) Send(_ context.Context, to []string, subject, body string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.Err != nil {
		return f.Err
	}
	f.sent = append(f.sent, SentMail{To: append([]string(nil), to...), Subject: subject, Body: body})
	return nil
}

// Sent returns a copy of the captured messages.
func (f *FakeMailer) Sent() []SentMail {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]SentMail(nil), f.sent...)
}
