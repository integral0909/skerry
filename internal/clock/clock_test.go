package clock

import (
	"testing"
	"time"
)

func TestFake(t *testing.T) {
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	f := NewFake(start)
	f.Advance(time.Minute)
	if got := f.Now().Sub(start); got != time.Minute {
		t.Fatalf("advanced %v", got)
	}
	f.Set(start)
	if !f.Now().Equal(start) {
		t.Fatal("Set")
	}
	if (Real{}).Now().IsZero() {
		t.Fatal("real clock")
	}
}
