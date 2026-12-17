package main

import (
	"testing"
)

func TestCheckMonotonicCommandSeq(t *testing.T) {
	var last uint64

	// Legacy hub without seq (0) is allowed for backward compatibility
	if err := checkMonotonicCommandSeq(&last, 0); err != nil {
		t.Fatalf("expected seq=0 to be accepted, got: %v", err)
	}
	if last != 0 {
		t.Fatalf("seq=0 must not advance lastSeq, got %d", last)
	}

	// Strictly increasing sequences succeed
	for _, s := range []uint64{1, 2, 5} {
		if err := checkMonotonicCommandSeq(&last, s); err != nil {
			t.Fatalf("expected seq=%d to be accepted, got: %v", s, err)
		}
		if last != s {
			t.Fatalf("expected last=%d, got %d", s, last)
		}
	}

	// Replayed (5), out-of-order (3), or seq-less (0, Hunt S3-18:
	// omitting seq after sequenced commands is a replay/downgrade)
	// sequences must be rejected
	for _, bad := range []uint64{5, 3, 1, 0} {
		if err := checkMonotonicCommandSeq(&last, bad); err == nil {
			t.Fatalf("expected seq=%d <= last=%d to be rejected", bad, last)
		}
		if last != 5 {
			t.Fatalf("rejected seq must not mutate lastSeq (got %d)", last)
		}
	}
}
