package accountbroker

import (
	"math"
	"sync"
	"time"
)

type deliveryReadinessState uint8

const (
	deliveryReadinessUnknown deliveryReadinessState = iota
	deliveryReadinessAvailable
	deliveryReadinessUnavailable
)

type deliveryReadiness struct {
	mu             sync.Mutex
	now            func() time.Time
	state          deliveryReadinessState
	active         uint64
	lastCompletion time.Time
	mailFailed     bool
	retryAt        time.Time
	failures       uint64
}

func (r *deliveryReadiness) currentTime() time.Time {
	// Configure now before concurrent use; clock callbacks never run under mu.
	if r.now != nil {
		return r.now()
	}
	return time.Now()
}

func (r *deliveryReadiness) begin() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.active++
}

func (r *deliveryReadiness) finish(err error) {
	var now time.Time
	if err == nil {
		now = r.currentTime()
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.active > 0 {
		r.active--
	}
	if err != nil {
		r.failLocked()
		return
	}
	r.lastCompletion = now
	r.state = deliveryReadinessUnavailable
	if !now.IsZero() && !r.mailFailed && !now.Before(r.retryAt) && r.failures != math.MaxUint64 {
		r.state = deliveryReadinessAvailable
	}
}

func (r *deliveryReadiness) observeDelivery(delivered bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.mailFailed = !delivered
	if !delivered {
		r.failLocked()
	}
}

func (r *deliveryReadiness) deferUntil(retryAt time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if retryAt.After(r.retryAt) {
		r.retryAt = retryAt
	}
	r.failLocked()
}

func (r *deliveryReadiness) failLocked() {
	r.state = deliveryReadinessUnavailable
	if r.failures < math.MaxUint64 {
		r.failures++
	}
}

func (r *deliveryReadiness) status() (bool, uint64) {
	now := r.currentTime()
	r.mu.Lock()
	defer r.mu.Unlock()
	age := now.Sub(r.lastCompletion)
	return r.state == deliveryReadinessAvailable && r.active == 0 &&
		!r.mailFailed && r.failures != math.MaxUint64 &&
		!now.IsZero() && !r.lastCompletion.IsZero() && age >= 0 && age < 15*time.Second &&
		!now.Before(r.retryAt), r.failures
}
