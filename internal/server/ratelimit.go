package server

import (
	"net/http"
	"strconv"
	"sync"
	"time"
)

const defaultMaxLimiterEntries = 10_000

type loginAttemptWindow struct {
	failuresStartedAt time.Time
	lastSeen          time.Time
	failures          int
	reserved          int
	blockedUntil      time.Time
}

type loginLimiter struct {
	mu          sync.Mutex
	attempts    map[string]loginAttemptWindow
	maxFailures int
	window      time.Duration
	blockPeriod time.Duration
	maxEntries  int
	lastCleanup time.Time
}

func newLoginLimiter(maxFailures int, window, blockPeriod time.Duration) *loginLimiter {
	return &loginLimiter{
		attempts:    make(map[string]loginAttemptWindow),
		maxFailures: maxFailures,
		window:      window,
		blockPeriod: blockPeriod,
		maxEntries:  defaultMaxLimiterEntries,
	}
}

// reserve atomically records an in-flight login attempt. Reserving before the
// password check prevents concurrent requests from bypassing the failure
// threshold. In-flight reservations remain counted across window rollover so
// slow password checks cannot create extra concurrency slots.
func (limiter *loginLimiter) reserve(key string, now time.Time) (time.Duration, bool) {
	limiter.mu.Lock()
	defer limiter.mu.Unlock()

	limiter.cleanupIfDue(now)
	attempt, exists := limiter.attempts[key]
	if !exists {
		if len(limiter.attempts) >= limiter.maxEntries {
			limiter.removeExpired(now)
			if len(limiter.attempts) >= limiter.maxEntries && !limiter.evictOldestInactive() {
				// Do not impose a global lockout when the bounded table is
				// full. Existing keys remain usable and only this new key is
				// rejected until capacity becomes available.
				return time.Second, false
			}
		}
		attempt = loginAttemptWindow{failuresStartedAt: now}
	} else {
		limiter.rollFailureWindow(&attempt, now)
	}

	if attempt.blockedUntil.After(now) {
		limiter.attempts[key] = attempt
		return attempt.blockedUntil.Sub(now), false
	}
	if attempt.failures+attempt.reserved >= limiter.maxFailures {
		attempt.blockedUntil = now.Add(limiter.blockPeriod)
		attempt.lastSeen = now
		limiter.attempts[key] = attempt
		return limiter.blockPeriod, false
	}

	attempt.reserved++
	attempt.lastSeen = now
	limiter.attempts[key] = attempt
	return 0, true
}

// cancel releases a reservation without recording a failed password.
func (limiter *loginLimiter) cancel(key string, now time.Time) {
	limiter.mu.Lock()
	defer limiter.mu.Unlock()

	attempt, exists := limiter.attempts[key]
	if !exists {
		return
	}
	if attempt.reserved > 0 {
		attempt.reserved--
	}
	attempt.lastSeen = now
	limiter.attempts[key] = attempt
}

// failure converts a reservation into a failed password attempt.
func (limiter *loginLimiter) failure(key string, now time.Time) {
	limiter.mu.Lock()
	defer limiter.mu.Unlock()

	attempt, exists := limiter.attempts[key]
	if !exists {
		attempt = loginAttemptWindow{failuresStartedAt: now}
	}
	limiter.rollFailureWindow(&attempt, now)
	if attempt.reserved > 0 {
		attempt.reserved--
	}
	attempt.failures++
	attempt.lastSeen = now
	if attempt.failures >= limiter.maxFailures {
		attempt.blockedUntil = now.Add(limiter.blockPeriod)
	}
	limiter.attempts[key] = attempt
}

// success releases a reservation. Account failures are reset after a valid
// login; shared client-address failures remain until the window expires.
func (limiter *loginLimiter) success(key string, resetFailures bool, now time.Time) {
	limiter.mu.Lock()
	defer limiter.mu.Unlock()

	attempt, exists := limiter.attempts[key]
	if !exists {
		return
	}
	if attempt.reserved > 0 {
		attempt.reserved--
	}
	if resetFailures {
		attempt.failures = 0
		attempt.failuresStartedAt = now
		attempt.blockedUntil = time.Time{}
	}
	attempt.lastSeen = now
	limiter.attempts[key] = attempt
}

func (limiter *loginLimiter) cleanupIfDue(now time.Time) {
	if !limiter.lastCleanup.IsZero() && now.Sub(limiter.lastCleanup) < time.Minute {
		return
	}
	limiter.lastCleanup = now
	limiter.removeExpired(now)
}

func (limiter *loginLimiter) removeExpired(now time.Time) {
	for key, attempt := range limiter.attempts {
		if attempt.reserved > 0 || attempt.blockedUntil.After(now) {
			continue
		}
		if !limiter.failuresWindowExpired(attempt, now) {
			continue
		}
		if now.Sub(attempt.lastSeen) >= limiter.window {
			delete(limiter.attempts, key)
		}
	}
}

// evictOldestInactive removes one completed entry to make room for a new
// key. Entries with an in-flight password check are never evicted.
func (limiter *loginLimiter) evictOldestInactive() bool {
	oldestKey := ""
	var oldestSeen time.Time
	for key, attempt := range limiter.attempts {
		if attempt.reserved > 0 {
			continue
		}
		if oldestKey == "" || attempt.lastSeen.Before(oldestSeen) {
			oldestKey = key
			oldestSeen = attempt.lastSeen
		}
	}
	if oldestKey == "" {
		return false
	}
	delete(limiter.attempts, oldestKey)
	return true
}

func (limiter *loginLimiter) rollFailureWindow(attempt *loginAttemptWindow, now time.Time) {
	if limiter.failuresWindowExpired(*attempt, now) && !attempt.blockedUntil.After(now) {
		attempt.failures = 0
		attempt.failuresStartedAt = now
		attempt.blockedUntil = time.Time{}
	}
}

func (limiter *loginLimiter) failuresWindowExpired(attempt loginAttemptWindow, now time.Time) bool {
	return attempt.failuresStartedAt.IsZero() || now.Sub(attempt.failuresStartedAt) >= limiter.window
}

func writeRateLimitResponse(w http.ResponseWriter, retryAfter time.Duration) {
	seconds := int(retryAfter.Seconds())
	if seconds < 1 {
		seconds = 1
	}
	w.Header().Set("Retry-After", strconv.Itoa(seconds))
	writeAPIError(w, http.StatusTooManyRequests, "rate_limited", "Çok fazla başarısız giriş denemesi yapıldı. Lütfen daha sonra tekrar deneyin.")
}
