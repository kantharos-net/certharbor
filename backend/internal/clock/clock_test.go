package clock

import (
	"testing"
	"time"
)

func TestFake_AdvanceAndSet(t *testing.T) {
	start := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	f := NewFake(start)
	if !f.Now().Equal(start) {
		t.Fatalf("Now = %v, want %v", f.Now(), start)
	}
	f.Advance(90 * time.Minute)
	if want := start.Add(90 * time.Minute); !f.Now().Equal(want) {
		t.Fatalf("after Advance Now = %v, want %v", f.Now(), want)
	}
	later := start.AddDate(1, 0, 0)
	f.Set(later)
	if !f.Now().Equal(later) {
		t.Fatalf("after Set Now = %v, want %v", f.Now(), later)
	}
}

func TestReal_TracksSystemTime(t *testing.T) {
	before := time.Now()
	got := Real{}.Now()
	if got.Before(before) || time.Since(got) > time.Minute {
		t.Fatalf("Real.Now = %v, not near system time", got)
	}
}
