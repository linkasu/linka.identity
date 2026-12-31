package accountbroker

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"math"
	"net/textproto"
	"sync"
	"testing"
	"time"

	"github.com/linka-cloud/linka.identity/internal/accountmail"
	"github.com/linka-cloud/linka.identity/internal/domain"
	"github.com/linka-cloud/linka.identity/internal/store"
)

func TestDeliveryReadinessClockAndBusy(t *testing.T) {
	now := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	h := deliveryReadiness{now: func() time.Time { return now }}
	if ready, generation := h.status(); ready || generation != 0 {
		t.Fatal("unknown readiness must be unavailable without inventing a failure")
	}
	h.begin()
	if ready, _ := h.status(); ready {
		t.Fatal("active process advertised readiness")
	}
	h.finish(nil)
	for _, tc := range []struct {
		age   time.Duration
		ready bool
	}{{0, true}, {15*time.Second - time.Nanosecond, true}, {15 * time.Second, false}, {16 * time.Second, false}, {-time.Nanosecond, false}} {
		now = time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC).Add(tc.age)
		if ready, _ := h.status(); ready != tc.ready {
			t.Fatalf("age=%v readiness=%v", tc.age, ready)
		}
	}
}

func TestDeliveryReadinessFailuresLatchAndFenceRecovery(t *testing.T) {
	h := deliveryReadiness{now: func() time.Time { return time.Unix(1800000000, 0) }}
	h.begin()
	h.finish(nil)
	_, initial := h.status()
	h.begin()
	h.finish(errors.New("claim failed"))
	if ready, generation := h.status(); ready || generation <= initial {
		t.Fatal("process failure did not advance unavailable generation")
	}
	h.begin()
	h.finish(nil)
	if ready, _ := h.status(); !ready {
		t.Fatal("successful process did not recover an ordinary process error")
	}
	_, beforeFailure := h.status()
	h.begin()
	h.observeDelivery(false)
	h.finish(nil)
	_, failed := h.status()
	if failed <= beforeFailure {
		t.Fatal("delivery failure did not advance generation")
	}
	for range 3 {
		h.begin()
		h.finish(nil)
		if ready, generation := h.status(); ready || generation != failed {
			t.Fatal("empty successful poll cleared or rewrote delivery failure")
		}
	}
	h.begin()
	h.observeDelivery(true)
	if ready, _ := h.status(); ready {
		t.Fatal("delivery observation bypassed active-process barrier")
	}
	h.finish(nil)
	if ready, generation := h.status(); !ready || generation != failed || generation == beforeFailure {
		t.Fatal("recovery lost the generation fence")
	}
}

func TestDeliveryReadinessFailureGenerationSaturatesUnavailable(t *testing.T) {
	h := deliveryReadiness{
		now:      func() time.Time { return time.Unix(1800000000, 0) },
		failures: math.MaxUint64 - 1,
	}
	h.begin()
	h.observeDelivery(false)
	h.finish(nil)
	if ready, generation := h.status(); ready || generation != math.MaxUint64 {
		t.Fatal("failure generation did not saturate unavailable")
	}
	h.begin()
	h.observeDelivery(false)
	h.finish(nil)
	if ready, generation := h.status(); ready || generation != math.MaxUint64 {
		t.Fatal("repeated failure wrapped the saturated generation")
	}
	h.begin()
	h.observeDelivery(true)
	h.finish(nil)
	if ready, generation := h.status(); ready || generation != math.MaxUint64 {
		t.Fatal("delivery success advertised readiness at saturated generation")
	}
}

func TestDeliveryReadinessConcurrentProcessesAndReaders(t *testing.T) {
	h := deliveryReadiness{now: func() time.Time { return time.Unix(1800000000, 0) }}
	h.begin()
	h.finish(nil)
	h.begin()
	h.begin()
	h.finish(nil)
	if ready, _ := h.status(); ready {
		t.Fatal("one completion hid another active process")
	}
	var readers sync.WaitGroup
	start := make(chan struct{})
	for range 8 {
		readers.Add(1)
		go func() {
			defer readers.Done()
			<-start
			for range 100 {
				if ready, _ := h.status(); ready {
					t.Error("active process became ready during concurrent reads")
				}
			}
		}()
	}
	close(start)
	for range 100 {
		h.begin()
		h.observeDelivery(false)
		h.observeDelivery(true)
		h.finish(nil)
	}
	readers.Wait()
	h.finish(nil)
	if ready, generation := h.status(); !ready || generation < 100 {
		t.Fatal("concurrent observations lost failures or completion")
	}
}

func TestDeliveryReadinessQuotaDeferralSurvivesEmptyPolls(t *testing.T) {
	now := time.Unix(1800000000, 0)
	h := deliveryReadiness{now: func() time.Time { return now }}
	h.begin()
	h.finish(nil)
	_, initial := h.status()
	retryAt := now.Add(time.Hour)
	h.begin()
	h.deferUntil(retryAt)
	h.finish(nil)
	ready, deferred := h.status()
	if ready || deferred <= initial {
		t.Fatal("caught quota deferral did not invalidate readiness and advance generation")
	}
	for range 3 {
		h.begin()
		h.finish(nil)
		if ready, generation := h.status(); ready || generation != deferred {
			t.Fatal("empty nil poll erased future quota block or rewrote generation")
		}
	}
	// Even a delivered job cannot cancel a separate, still-future quota block.
	h.begin()
	h.observeDelivery(true)
	h.finish(nil)
	if ready, _ := h.status(); ready {
		t.Fatal("delivery success erased future quota block")
	}
	now = retryAt.Add(-time.Nanosecond)
	h.begin()
	h.finish(nil)
	if ready, _ := h.status(); ready {
		t.Fatal("quota block expired before RetryAt")
	}
	now = retryAt
	h.begin()
	h.finish(nil)
	if ready, generation := h.status(); !ready || generation != deferred {
		t.Fatal("fresh successful poll after RetryAt did not recover quota-only failure")
	}
}

func TestDeliveryReadinessQuotaExpiryCannotClearDeliveryFailure(t *testing.T) {
	now := time.Unix(1800000000, 0)
	h := deliveryReadiness{now: func() time.Time { return now }}
	retryAt := now.Add(time.Hour)
	h.begin()
	h.observeDelivery(false)
	_, failed := h.status()
	h.deferUntil(retryAt)
	h.finish(nil)
	_, deferred := h.status()
	if deferred <= failed {
		t.Fatal("quota failure did not independently advance failure generation")
	}
	now = retryAt
	h.begin()
	h.finish(nil)
	if ready, generation := h.status(); ready || generation != deferred {
		t.Fatal("quota expiry cleared an unrelated delivery failure")
	}
	h.begin()
	h.observeDelivery(true)
	h.finish(nil)
	if ready, generation := h.status(); !ready || generation != deferred {
		t.Fatal("persisted delivery after quota expiry failed to recover")
	}
}

func TestDeliveryWorkerReadinessFutureQuotaPreservesNilReturn(t *testing.T) {
	b, repository, _, _ := newBeginBroker(t)
	sender := &fixtureMail{}
	worker, err := NewDeliveryWorker(b, sender, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	worker.readiness.now = func() time.Time { return now }
	if err := worker.Process(t.Context()); err != nil {
		t.Fatal(err)
	}
	if ready, _ := worker.RegistrationStatus(); !ready {
		t.Fatal("idle fixture failed to establish readiness")
	}
	_, initial := worker.RegistrationStatus()
	before := repository.claimCalls
	repository.claimErrors = []error{&store.PublicRateLimitError{RetryAt: now.Add(time.Hour)}}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	if err := worker.Process(ctx); err != nil {
		t.Fatalf("future rate limit changed legacy nil return: %v", err)
	}
	ready, deferred := worker.RegistrationStatus()
	if ready || deferred <= initial || repository.claimCalls != before+1 || sender.calls != 0 || len(repository.rows) != 0 {
		t.Fatal("nil Process concealed quota failure or changed claims/durable work")
	}
	if err := worker.Process(t.Context()); err != nil {
		t.Fatal(err)
	}
	if ready, generation := worker.RegistrationStatus(); ready || generation != deferred ||
		repository.claimCalls != before+2 || sender.calls != 0 || len(repository.rows) != 0 {
		t.Fatal("empty nil Process erased future quota block or changed legacy work")
	}
}

func TestDeliveryWorkerReadinessTerminalFailureAndRealRecovery(t *testing.T) {
	for _, beforeSMTP := range []bool{false, true} {
		t.Run(map[bool]string{false: "smtp", true: "binding"}[beforeSMTP], func(t *testing.T) {
			b, repository, _, input := newBeginBroker(t)
			logger := slog.New(slog.NewTextHandler(io.Discard, nil))
			b.logger = logger
			sender := &fixtureMail{}
			worker, err := NewDeliveryWorker(b, sender, logger)
			if err != nil {
				t.Fatal(err)
			}
			if ready, _ := worker.RegistrationStatus(); ready {
				t.Fatal("new worker advertised readiness")
			}
			if err := worker.Process(t.Context()); err != nil {
				t.Fatal(err)
			}
			if ready, _ := worker.RegistrationStatus(); !ready {
				t.Fatal("successful idle process did not establish RAM readiness")
			}
			if _, err := b.Begin(t.Context(), "fixture-installation-refresh", input); err != nil {
				t.Fatal(err)
			}
			keyID := b.otpKeyID
			if beforeSMTP {
				b.otpKeyID = "different-key"
			} else {
				sender.err = &accountmail.DeliveryError{Stage: "recipient"}
			}
			if err := worker.Process(t.Context()); err != nil {
				t.Fatalf("persisted terminal failure must retain nil Process result: %v", err)
			}
			if repository.rows[input.RequestID].State != domain.PublicChallengeDeliveryFailed {
				t.Fatal("health observation changed durable terminal outcome")
			}
			ready, failed := worker.RegistrationStatus()
			if ready || failed == 0 {
				t.Fatal("nil Process concealed terminal delivery failure")
			}
			calls := sender.calls
			b.otpKeyID, sender.err = keyID, nil
			if err := worker.Process(t.Context()); err != nil {
				t.Fatal(err)
			}
			if ready, generation := worker.RegistrationStatus(); ready || generation != failed || sender.calls != calls {
				t.Fatal("empty process cleared delivery failure or resent a terminal job")
			}
			input.RequestID = "42146367-e93b-4114-8299-64c13f2760d1"
			if _, err := b.Begin(t.Context(), "fixture-installation-refresh", input); err != nil {
				t.Fatal(err)
			}
			if err := worker.Process(t.Context()); err != nil {
				t.Fatal(err)
			}
			if ready, generation := worker.RegistrationStatus(); !ready || generation != failed || sender.calls != calls+1 ||
				repository.rows[input.RequestID].State != domain.PublicChallengeDelivered {
				t.Fatal("accepted persisted delivery did not recover without resetting failure generation")
			}
		})
	}
}

func TestDeliveryWorkerReadinessDoesNotRewriteCancellation(t *testing.T) {
	b, repository, _, input := newBeginBroker(t)
	if _, err := b.Begin(t.Context(), "fixture-installation-refresh", input); err != nil {
		t.Fatal(err)
	}
	repository.cancelOnRead = true
	sender := &fixtureMail{}
	worker, err := NewDeliveryWorker(b, sender, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	if err := worker.Process(t.Context()); err != nil {
		t.Fatal(err)
	}
	if ready, generation := worker.RegistrationStatus(); !ready || generation != 0 ||
		repository.rows[input.RequestID].State != domain.PublicChallengeCancelled || sender.calls != 0 {
		t.Fatal("ordinary cancellation became a delivery failure")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	before := repository.claimCalls
	if err := worker.Process(ctx); !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled Process return changed")
	}
	if ready, _ := worker.RegistrationStatus(); ready || repository.claimCalls != before ||
		repository.rows[input.RequestID].State != domain.PublicChallengeCancelled {
		t.Fatal("source-phase cancellation changed durable job state or remained ready")
	}
}

type readinessLiveRepository struct {
	*beginRepository
	state     domain.PublicChallengeState
	supersede bool
}

func (r readinessLiveRepository) PublicEmailChallenge(ctx context.Context, id string) (store.PublicEmailChallenge, error) {
	row, err := r.beginRepository.PublicEmailChallenge(ctx, id)
	if err != nil {
		return row, err
	}
	if r.supersede {
		owner := "2a8992f8-cdd0-422e-9292-1308ec863633"
		row.MailClaimToken = &owner
	} else {
		row.State = r.state
	}
	r.rows[id] = row
	return row, nil
}

func TestDeliveryWorkerReadinessExpiryAndSupersessionAreNotFailures(t *testing.T) {
	for _, supersede := range []bool{false, true} {
		b, repository, _, input := newBeginBroker(t)
		if _, err := b.Begin(t.Context(), "fixture-installation-refresh", input); err != nil {
			t.Fatal(err)
		}
		b.repository = readinessLiveRepository{beginRepository: repository, state: domain.PublicChallengeExpired, supersede: supersede}
		sender := &fixtureMail{}
		worker, err := NewDeliveryWorker(b, sender, slog.New(slog.NewTextHandler(io.Discard, nil)))
		if err != nil {
			t.Fatal(err)
		}
		if err := worker.Process(t.Context()); err != nil {
			t.Fatal(err)
		}
		want := domain.PublicChallengeExpired
		if supersede {
			want = domain.PublicChallengeDelivering
		}
		if ready, generation := worker.RegistrationStatus(); !ready || generation != 0 ||
			repository.rows[input.RequestID].State != want || sender.calls != 0 {
			t.Fatal("expiry or superseded claim became a delivery failure")
		}
	}
}

func TestDeliveryWorkerReadinessDeferralUncertaintyAndPersistence(t *testing.T) {
	for _, tc := range []struct {
		name        string
		sendErr     error
		persistFail bool
		state       domain.PublicChallengeState
	}{
		{"temporary", errors.Join(&accountmail.DeliveryError{Stage: "recipient"}, &textproto.Error{Code: 451}), false, domain.PublicChallengeRequested},
		{"uncertain", &accountmail.DeliveryError{Stage: "accept", Uncertain: true}, false, domain.PublicChallengeDeliveryUncertain},
		{"accepted_not_persisted", nil, true, domain.PublicChallengeDelivering},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b, repository, _, input := newBeginBroker(t)
			logger := slog.New(slog.NewTextHandler(io.Discard, nil))
			b.logger = logger
			if _, err := b.Begin(t.Context(), "fixture-installation-refresh", input); err != nil {
				t.Fatal(err)
			}
			failure := errors.New("persistence failure")
			if tc.persistFail {
				b.repository = deliveryPersistenceFailure{Repository: repository, err: failure}
			}
			worker, err := NewDeliveryWorker(b, &fixtureMail{err: tc.sendErr}, logger)
			if err != nil {
				t.Fatal(err)
			}
			err = worker.Process(t.Context())
			if tc.persistFail && !errors.Is(err, failure) || !tc.persistFail && err != nil {
				t.Fatalf("Process return changed: %v", err)
			}
			if ready, generation := worker.RegistrationStatus(); ready || generation == 0 ||
				repository.rows[input.RequestID].State != tc.state {
				t.Fatal("delivery health concealed failure or changed durable semantics")
			}
			_, failed := worker.RegistrationStatus()
			b.repository = repository
			if err := worker.Process(t.Context()); err != nil {
				t.Fatal(err)
			}
			if ready, generation := worker.RegistrationStatus(); ready || generation != failed ||
				repository.rows[input.RequestID].State != tc.state {
				t.Fatal("empty poll cleared an unresolved delivery failure or rewrote its state")
			}
		})
	}
}

type readinessPanicMail struct {
	calls  int
	canary error
}

func (s *readinessPanicMail) Send(context.Context, string, string, string) error {
	s.calls++
	panic(s.canary)
}

func TestDeliveryWorkerReadinessPanicPropagatesWithoutInventingOutcome(t *testing.T) {
	b, repository, _, input := newBeginBroker(t)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	b.logger = logger
	canary := errors.New("delivery readiness panic canary")
	sender := &readinessPanicMail{canary: canary}
	worker, err := NewDeliveryWorker(b, sender, logger)
	if err != nil {
		t.Fatal(err)
	}
	worker.readiness.now = func() time.Time { return time.Unix(1800000000, 0) }
	if err := worker.Process(t.Context()); err != nil {
		t.Fatal(err)
	}
	if ready, _ := worker.RegistrationStatus(); !ready {
		t.Fatal("idle fixture failed to establish readiness")
	}
	if _, err := b.Begin(t.Context(), "fixture-installation-refresh", input); err != nil {
		t.Fatal(err)
	}
	before := repository.claimCalls
	var recovered any
	func() {
		defer func() { recovered = recover() }()
		_ = worker.Process(t.Context())
	}()
	if recovered != canary {
		t.Fatal("Process swallowed or replaced the original sender panic")
	}
	if ready, generation := worker.RegistrationStatus(); ready || generation == 0 {
		t.Fatal("panicking Process recorded a successful health completion")
	}
	row := repository.rows[input.RequestID]
	if sender.calls != 1 || repository.claimCalls != before+1 ||
		row.State != domain.PublicChallengeDelivering || row.MailClaimToken == nil ||
		repository.verifications[0].VerifiedAt != nil || repository.session.ID != "" {
		t.Fatal("panic health handling retried delivery or invented a durable business outcome")
	}
}

type readinessBlockedRepository struct {
	Repository
	entered chan<- struct{}
	release <-chan struct{}
}

func (r readinessBlockedRepository) ClaimPublicEmailDelivery(ctx context.Context, _ string, _ []string, _ uint64) (store.PublicEmailChallenge, store.EmailVerification, error) {
	r.entered <- struct{}{}
	select {
	case <-r.release:
		return store.PublicEmailChallenge{}, store.EmailVerification{}, domain.ErrNotFound
	case <-ctx.Done():
		return store.PublicEmailChallenge{}, store.EmailVerification{}, ctx.Err()
	}
}

func TestDeliveryWorkerReadinessDoesNotHoldHealthLockDuringIO(t *testing.T) {
	b, _, _, _ := newBeginBroker(t)
	entered, release := make(chan struct{}, 1), make(chan struct{})
	b.repository = readinessBlockedRepository{Repository: b.repository, entered: entered, release: release}
	worker, err := NewDeliveryWorker(b, &fixtureMail{}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- worker.Process(ctx) }()
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatal("worker never reached repository barrier")
	}
	status := make(chan bool, 1)
	go func() { ready, _ := worker.RegistrationStatus(); status <- ready }()
	select {
	case ready := <-status:
		if ready {
			t.Error("blocked process advertised readiness")
		}
	case <-ctx.Done():
		t.Error("health status blocked behind repository I/O")
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

type readinessAcknowledgedRepository struct {
	*beginRepository
	finishes int
	state    domain.PublicChallengeState
	readErr  error
}

func (r *readinessAcknowledgedRepository) FinishPublicEmailDelivery(_ context.Context, id, _ string, _ domain.PublicChallengeState) error {
	r.finishes++
	row := r.rows[id]
	// Match Store's nil acknowledgement when a terminal state wins the finish race.
	row.State = r.state
	r.rows[id] = row
	return nil
}

func (r *readinessAcknowledgedRepository) PublicEmailChallenge(ctx context.Context, id string) (store.PublicEmailChallenge, error) {
	if r.finishes > 0 && r.readErr != nil {
		return store.PublicEmailChallenge{}, r.readErr
	}
	return r.beginRepository.PublicEmailChallenge(ctx, id)
}

func TestDeliveryWorkerReadinessAcknowledgedCancellationCannotClearFailure(t *testing.T) {
	for _, tc := range []struct {
		name    string
		state   domain.PublicChallengeState
		readErr error
		failure bool
	}{
		{name: "cancelled", state: domain.PublicChallengeCancelled},
		{name: "delivery_failed", state: domain.PublicChallengeDeliveryFailed, failure: true},
		{name: "delivery_uncertain", state: domain.PublicChallengeDeliveryUncertain, failure: true},
		{name: "read_error", state: domain.PublicChallengeDelivered, readErr: errors.New("saved challenge read failed"), failure: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b, repository, _, input := newBeginBroker(t)
			logger := slog.New(slog.NewTextHandler(io.Discard, nil))
			b.logger = logger
			sender := &fixtureMail{err: &accountmail.DeliveryError{Stage: "recipient"}}
			worker, err := NewDeliveryWorker(b, sender, logger)
			if err != nil {
				t.Fatal(err)
			}
			worker.readiness.now = func() time.Time { return time.Unix(1800000000, 0) }
			if _, err := b.Begin(t.Context(), "fixture-installation-refresh", input); err != nil {
				t.Fatal(err)
			}
			if err := worker.Process(t.Context()); err != nil {
				t.Fatalf("persisted terminal failure changed nil Process result: %v", err)
			}
			ready, failed := worker.RegistrationStatus()
			if ready || failed == 0 || repository.rows[input.RequestID].State != domain.PublicChallengeDeliveryFailed {
				t.Fatal("fixture did not establish a prior delivery-failure latch")
			}
			acknowledged := &readinessAcknowledgedRepository{beginRepository: repository, state: tc.state, readErr: tc.readErr}
			b.repository = acknowledged
			sender.err = nil
			input.RequestID = "42146367-e93b-4114-8299-64c13f2760d1"
			if _, err := b.Begin(t.Context(), "fixture-installation-refresh", input); err != nil {
				t.Fatal(err)
			}
			if err := worker.Process(t.Context()); err != nil {
				t.Fatalf("acknowledged terminal outcome changed nil Process result: %v", err)
			}
			if acknowledged.finishes != 1 || sender.calls != 2 ||
				repository.rows[input.RequestID].State != tc.state {
				t.Fatal("fixture did not preserve accepted SMTP plus nil terminal acknowledgement")
			}
			ready, generation := worker.RegistrationStatus()
			if ready {
				t.Error("acknowledged terminal outcome or read error cleared the prior failure latch")
			}
			if tc.failure && generation <= failed || !tc.failure && generation != failed {
				t.Fatal("terminal observation lost a new failure or invented one for cancellation")
			}
		})
	}
}

type readinessTerminalRepository struct {
	*beginRepository
	phase string
	state domain.PublicChallengeState
}

func (r readinessTerminalRepository) ClaimPublicEmailDelivery(ctx context.Context, owner string, products []string, daily uint64) (store.PublicEmailChallenge, store.EmailVerification, error) {
	row, verification, err := r.beginRepository.ClaimPublicEmailDelivery(ctx, owner, products, daily)
	if err == nil && r.phase == "claim" {
		row.State = r.state
		r.rows[row.ID] = row
	}
	return row, verification, err
}

func (r readinessTerminalRepository) PublicEmailChallenge(ctx context.Context, id string) (store.PublicEmailChallenge, error) {
	row, err := r.beginRepository.PublicEmailChallenge(ctx, id)
	if err == nil && r.phase == "live" {
		row.State = r.state
		r.rows[id] = row
	}
	return row, err
}

func TestDeliveryWorkerReadinessClaimAndLiveTerminalFailuresLatch(t *testing.T) {
	for _, tc := range []struct {
		phase string
		state domain.PublicChallengeState
	}{
		{"claim", domain.PublicChallengeDeliveryFailed},
		{"claim", domain.PublicChallengeDeliveryUncertain},
		{"live", domain.PublicChallengeDeliveryFailed},
		{"live", domain.PublicChallengeDeliveryUncertain},
	} {
		t.Run(tc.phase+"/"+string(tc.state), func(t *testing.T) {
			b, repository, _, input := newBeginBroker(t)
			if _, err := b.Begin(t.Context(), "fixture-installation-refresh", input); err != nil {
				t.Fatal(err)
			}
			b.repository = readinessTerminalRepository{beginRepository: repository, phase: tc.phase, state: tc.state}
			sender := &fixtureMail{}
			worker, err := NewDeliveryWorker(b, sender, slog.New(slog.NewTextHandler(io.Discard, nil)))
			if err != nil {
				t.Fatal(err)
			}
			worker.readiness.now = func() time.Time { return time.Unix(1800000000, 0) }
			if ready, generation := worker.RegistrationStatus(); ready || generation != 0 {
				t.Fatal("fixture must start without a prior failure latch")
			}
			if err := worker.Process(t.Context()); err != nil {
				t.Fatalf("saved terminal outcome changed nil Process result: %v", err)
			}
			if sender.calls != 0 || repository.rows[input.RequestID].State != tc.state {
				t.Fatal("terminal observation sent SMTP or changed the saved outcome")
			}
			ready, failed := worker.RegistrationStatus()
			if ready || failed == 0 {
				t.Error("positively read terminal failure disappeared from worker health")
			}
			if err := worker.Process(t.Context()); err != nil {
				t.Fatal(err)
			}
			if ready, generation := worker.RegistrationStatus(); ready || generation == 0 || generation != failed ||
				sender.calls != 0 || repository.rows[input.RequestID].State != tc.state {
				t.Fatal("empty Process cleared the saved terminal failure or changed its durable outcome")
			}
		})
	}
}
