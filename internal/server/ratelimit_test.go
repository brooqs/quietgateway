package server

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestLoginLimiterBlocksAfterMaximumFailures(t *testing.T) {
	limiter := newLoginLimiter(3, time.Minute, 5*time.Minute)
	now := time.Now()

	for index := 0; index < 3; index++ {
		if _, allowed := limiter.reserve("client", now); !allowed {
			t.Fatalf("attempt %d should have been allowed", index+1)
		}
		limiter.failure("client", now)
	}
	if _, allowed := limiter.reserve("client", now); allowed {
		t.Fatal("expected client to be blocked")
	}
}

func TestLoginLimiterReservesConcurrentAttemptsAtomically(t *testing.T) {
	limiter := newLoginLimiter(3, time.Minute, 5*time.Minute)
	now := time.Now()

	for index := 0; index < 3; index++ {
		if _, allowed := limiter.reserve("client", now); !allowed {
			t.Fatalf("concurrent attempt %d should have been allowed", index+1)
		}
	}
	if _, allowed := limiter.reserve("client", now); allowed {
		t.Fatal("expected concurrent attempts to exhaust the reservation limit")
	}
}

func TestLoginLimiterConcurrentReservationsNeverExceedLimit(t *testing.T) {
	const limit = 8
	limiter := newLoginLimiter(limit, time.Minute, 5*time.Minute)
	now := time.Now()
	start := make(chan struct{})
	var allowed atomic.Int64
	var waitGroup sync.WaitGroup

	for index := 0; index < 100; index++ {
		waitGroup.Add(1)
		go func() {
			defer waitGroup.Done()
			<-start
			if _, ok := limiter.reserve("client", now); ok {
				allowed.Add(1)
			}
		}()
	}
	close(start)
	waitGroup.Wait()

	if got := allowed.Load(); got != limit {
		t.Fatalf("expected exactly %d reservations, got %d", limit, got)
	}
}

func TestLoginLimiterKeepsInFlightReservationsAcrossWindowRollover(t *testing.T) {
	limiter := newLoginLimiter(1, time.Minute, 5*time.Minute)
	now := time.Now()

	if _, allowed := limiter.reserve("client", now); !allowed {
		t.Fatal("expected the first attempt to be allowed")
	}
	if _, allowed := limiter.reserve("client", now.Add(2*time.Minute)); allowed {
		t.Fatal("expected an in-flight reservation to remain counted after window rollover")
	}
}

func TestLoginLimiterResetsAccountFailuresAfterSuccessfulLogin(t *testing.T) {
	limiter := newLoginLimiter(2, time.Minute, time.Minute)
	now := time.Now()
	if _, allowed := limiter.reserve("account", now); !allowed {
		t.Fatal("expected attempt to be allowed")
	}
	limiter.failure("account", now)
	limiter.success("account", true, now)
	if _, allowed := limiter.reserve("account", now); !allowed {
		t.Fatal("expected successful login to reset account limiter")
	}
}

func TestLoginLimiterKeepsSharedAddressFailuresAfterSuccessfulLogin(t *testing.T) {
	limiter := newLoginLimiter(2, time.Minute, time.Minute)
	now := time.Now()
	if _, allowed := limiter.reserve("client", now); !allowed {
		t.Fatal("expected attempt to be allowed")
	}
	limiter.failure("client", now)
	if _, allowed := limiter.reserve("client", now); !allowed {
		t.Fatal("expected second attempt to be allowed")
	}
	limiter.failure("client", now)
	limiter.success("client", false, now)
	if _, allowed := limiter.reserve("client", now); allowed {
		t.Fatal("expected shared address failures to remain until the window expires")
	}
}

func TestLoginLimiterCapacityDoesNotBlockExistingKeys(t *testing.T) {
	limiter := newLoginLimiter(3, time.Minute, time.Minute)
	limiter.maxEntries = 2
	now := time.Now()

	if _, allowed := limiter.reserve("first", now); !allowed {
		t.Fatal("expected first key to be allowed")
	}
	if _, allowed := limiter.reserve("second", now); !allowed {
		t.Fatal("expected second key to be allowed")
	}
	if _, allowed := limiter.reserve("first", now); !allowed {
		t.Fatal("expected an existing key to remain usable at capacity")
	}
	limiter.cancel("first", now)
	limiter.cancel("first", now)
	if _, allowed := limiter.reserve("third", now); !allowed {
		t.Fatal("expected an inactive entry to be evicted for a new key")
	}
	if len(limiter.attempts) > limiter.maxEntries {
		t.Fatalf("limiter exceeded capacity: %d entries", len(limiter.attempts))
	}
}
