package lease

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestHolderDisplayName(t *testing.T) {
	tests := []struct {
		name   string
		holder Holder
		want   string
	}{
		{name: "name", holder: Holder{Name: "Test User", Email: "person@example.org"}, want: "Test User"},
		{name: "email fallback", holder: Holder{Email: "person@example.org"}, want: "person@example.org"},
		{name: "empty", holder: Holder{}, want: ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.holder.DisplayName(); got != tc.want {
				t.Fatalf("DisplayName() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestManagerSingleHolder(t *testing.T) {
	manager := New()
	if _, busy := manager.Current(); busy {
		t.Fatal("Current() is busy on a new manager")
	}

	first := Holder{Name: "First", Email: "first@example.org"}
	record, ok := manager.TryAcquire(first)
	if !ok || record == nil {
		t.Fatalf("TryAcquire(first) = %v, %v; want a record", record, ok)
	}
	if record.Holder != first {
		t.Fatalf("lease holder = %+v, want %+v", record.Holder, first)
	}
	if record.StartedAt.IsZero() {
		t.Fatal("lease StartedAt is zero")
	}

	current, busy := manager.Current()
	if !busy || current.Holder != first {
		t.Fatalf("Current() = %+v, %v; want %+v", current, busy, first)
	}

	second := Holder{Name: "Second", Email: "second@example.org"}
	if record, ok := manager.TryAcquire(second); ok || record != nil {
		t.Fatalf("second TryAcquire = %v, %v; want rejected", record, ok)
	}
	if current, busy := manager.Current(); !busy || current.Holder != first {
		t.Fatalf("Current() after rejected acquire = %+v, %v; want first holder", current, busy)
	}

	manager.Release(record)
	if _, busy := manager.Current(); busy {
		t.Fatal("Current() is busy after releasing the holder")
	}
	if record, ok := manager.TryAcquire(second); !ok || record == nil || record.Holder != second {
		t.Fatalf("TryAcquire after release = %v, %v; want second holder", record, ok)
	}
}

func TestManagerReleaseIgnoresStaleRecords(t *testing.T) {
	manager := New()
	first, ok := manager.TryAcquire(Holder{Email: "first@example.org"})
	if !ok {
		t.Fatal("TryAcquire(first) failed")
	}
	manager.Release(first)

	second, ok := manager.TryAcquire(Holder{Email: "second@example.org"})
	if !ok || second == nil || second.Holder.Email != "second@example.org" {
		t.Fatal("TryAcquire(second) failed")
	}
	// A stale record from an earlier holder must not release the current lease.
	manager.Release(first)
	current, busy := manager.Current()
	if !busy || current.Holder.Email != "second@example.org" {
		t.Fatalf("Current() after stale release = %+v, %v; want second holder", current, busy)
	}

	// Releasing a record the manager never handed out is also a no-op.
	manager.Release(&Lease{})
	if _, busy := manager.Current(); !busy {
		t.Fatal("Current() is not busy after releasing an unrelated record")
	}
}

func TestManagerCurrentReturnsCopy(t *testing.T) {
	manager := New()
	if _, ok := manager.TryAcquire(Holder{Name: "Original", Email: "original@example.org"}); !ok {
		t.Fatal("TryAcquire failed")
	}
	current, busy := manager.Current()
	if !busy {
		t.Fatal("Current() is not busy")
	}
	current.Holder.Name = "Mutated"
	current.Holder.Email = "mutated@example.org"
	current.StartedAt = time.Unix(0, 0)

	again, busy := manager.Current()
	if !busy || again.Holder.Name != "Original" || again.Holder.Email != "original@example.org" {
		t.Fatalf("Current() after mutating a copy = %+v, %v; want original holder", again, busy)
	}
}

func TestManagerConcurrentAcquireAllowsOneHolder(t *testing.T) {
	manager := New()
	const goroutines = 64
	var (
		wg      sync.WaitGroup
		winners atomic.Int32
		records = make(chan *Lease, goroutines)
	)
	start := make(chan struct{})
	for i := 0; i < goroutines; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			record, ok := manager.TryAcquire(Holder{Email: "user@example.org"})
			if ok {
				winners.Add(1)
				records <- record
			}
		}(i)
	}
	close(start)
	wg.Wait()
	close(records)

	if got := winners.Load(); got != 1 {
		t.Fatalf("successful TryAcquire calls = %d, want exactly 1", got)
	}
	winner := <-records
	if current, busy := manager.Current(); !busy || current.Holder.Email != "user@example.org" {
		t.Fatalf("Current() = %+v, %v; want the winning holder", current, busy)
	}
	manager.Release(winner)
	if _, busy := manager.Current(); busy {
		t.Fatal("lease was not released by the winner")
	}
}

func TestManagerConcurrentAcquireAndRelease(t *testing.T) {
	manager := New()
	const workers = 16
	const iterations = 200
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < iterations; j++ {
				if record, ok := manager.TryAcquire(Holder{Email: "user@example.org"}); ok {
					if _, busy := manager.Current(); !busy {
						t.Error("Current() is not busy after TryAcquire succeeded")
					}
					manager.Release(record)
				}
			}
		}()
	}
	wg.Wait()
	if _, busy := manager.Current(); busy {
		t.Fatal("lease is still held after concurrent acquire/release")
	}
}
