package main

import (
	"context"
	"errors"
	"reflect"
	"testing"
)

func TestRegistrationAvailabilityDisabledOrMissingDependencyReturnsNil(t *testing.T) {
	for _, mode := range []string{"disabled", "nil database", "nil worker", "nil probe"} {
		t.Run(mode, func(t *testing.T) {
			calls := 0
			database := func(context.Context) error { calls++; return nil }
			worker := func() (bool, uint64) { calls++; return true, 1 }
			probe := func(context.Context) error { calls++; return nil }
			switch mode {
			case "nil database":
				database = nil
			case "nil worker":
				worker = nil
			case "nil probe":
				probe = nil
			}
			got := registrationAvailability(mode != "disabled", map[string]struct{}{"linka-looks": {}}, "registration-v1", database, worker, probe)
			if got != nil || calls != 0 {
				t.Fatalf("callback nil = %v, dependency calls = %d", got == nil, calls)
			}
		})
	}
}

func TestRegistrationAvailabilityProductPolicyAndWorkerGateBeforeIO(t *testing.T) {
	for _, tc := range []struct {
		name, product, policy string
		products              map[string]struct{}
		ready                 bool
		workerCalls           int
	}{
		{"disallowed product", "linka-plays", "registration-v1", map[string]struct{}{"linka-looks": {}}, true, 0},
		{"disallowed policy", "linka-looks", "registration-v2", map[string]struct{}{"linka-looks": {}}, true, 0},
		{"empty allowlist", "linka-looks", "registration-v1", map[string]struct{}{}, true, 0},
		{"nil allowlist", "linka-looks", "registration-v1", nil, true, 0},
		{"worker unknown", "linka-looks", "registration-v1", map[string]struct{}{"linka-looks": {}}, false, 1},
		{"worker busy", "linka-looks", "registration-v1", map[string]struct{}{"linka-looks": {}}, false, 1},
		{"worker stale", "linka-looks", "registration-v1", map[string]struct{}{"linka-looks": {}}, false, 1},
		{"worker failed", "linka-looks", "registration-v1", map[string]struct{}{"linka-looks": {}}, false, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dbCalls, workerCalls, probeCalls := 0, 0, 0
			callback := registrationAvailability(true, tc.products, "registration-v1",
				func(context.Context) error { dbCalls++; return nil },
				func() (bool, uint64) { workerCalls++; return tc.ready, 7 },
				func(context.Context) error { probeCalls++; return nil })
			if callback == nil {
				t.Fatal("enabled factory with dependencies returned nil")
			}
			got, _ := callback(context.Background(), tc.product, tc.policy)
			if got || dbCalls != 0 || probeCalls != 0 || workerCalls != tc.workerCalls {
				t.Fatalf("available=%v, db=%d, worker=%d, probe=%d", got, dbCalls, workerCalls, probeCalls)
			}
		})
	}
}

func TestRegistrationAvailabilityDependencyFailuresAndGenerationFence(t *testing.T) {
	for _, mode := range []string{
		"success", "database error", "quota error", "probe error",
		"generation changes during database", "generation changes during probe",
		"worker unavailable after probe", "failure then recovery during probe",
		"cancelled before callback", "cancel during database", "cancel during probe",
	} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			generation, workerReady := uint64(41), true
			var calls []string
			callback := registrationAvailability(true, map[string]struct{}{"linka-looks": {}}, "registration-v1",
				func(got context.Context) error {
					calls = append(calls, "database")
					if got != ctx {
						t.Fatal("database did not receive request context")
					}
					switch mode {
					case "database error", "quota error":
						return errors.New("private database/quota failure")
					case "generation changes during database":
						generation++
					case "cancel during database":
						cancel()
					}
					return nil
				},
				func() (bool, uint64) {
					calls = append(calls, "worker")
					return workerReady, generation
				},
				func(got context.Context) error {
					calls = append(calls, "probe")
					if got != ctx {
						t.Fatal("probe did not receive request context")
					}
					switch mode {
					case "probe error":
						return errors.New("private SMTP credentials")
					case "generation changes during probe", "failure then recovery during probe":
						generation++
					case "worker unavailable after probe":
						workerReady = false
					case "cancel during probe":
						cancel()
					}
					return nil
				})
			if callback == nil {
				t.Fatal("enabled eligible callback is nil")
			}
			if mode == "cancelled before callback" {
				cancel()
			}
			got, _ := callback(ctx, "linka-looks", "registration-v1")
			if got != (mode == "success") {
				t.Fatalf("available = %v for %s", got, mode)
			}
			if mode == "success" && !reflect.DeepEqual(calls, []string{"worker", "database", "probe", "worker"}) {
				t.Fatalf("success order = %v", calls)
			}
			counts := map[string]int{}
			for _, call := range calls {
				counts[call]++
			}
			if counts["database"] > 1 || counts["probe"] > 1 || counts["worker"] > 2 {
				t.Fatalf("extra dependency invocation: %v", calls)
			}
			switch mode {
			case "database error", "quota error":
				if counts["database"] != 1 || counts["probe"] != 0 {
					t.Fatalf("database/quota failure reached probe: %v", calls)
				}
			case "cancelled before callback":
				if counts["database"] != 0 || counts["probe"] != 0 {
					t.Fatalf("cancelled request performed I/O: %v", calls)
				}
			case "cancel during database":
				if counts["probe"] != 0 {
					t.Fatalf("cancelled database result reached probe: %v", calls)
				}
			default:
				if counts["database"] != 1 || counts["probe"] != 1 {
					t.Fatalf("eligible request skipped a dependency: %v", calls)
				}
			}
		})
	}
}

func TestRegistrationAvailabilityRejectsLateProbeSuccessAfterCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	probeCalls := 0
	callback := registrationAvailability(true, map[string]struct{}{"linka-looks": {}}, "registration-v1",
		func(context.Context) error { return nil },
		func() (bool, uint64) { return true, 1 },
		func(ctx context.Context) error {
			probeCalls++
			cancel()
			<-ctx.Done()
			return nil
		})
	got, _ := callback(ctx, "linka-looks", "registration-v1")
	if got || probeCalls != 1 {
		t.Fatalf("late success: available=%v, probe calls=%d", got, probeCalls)
	}
}

func TestRegistrationAvailabilityDoesNotCachePositiveResult(t *testing.T) {
	dbCalls, probeCalls, workerCalls := 0, 0, 0
	callback := registrationAvailability(true, map[string]struct{}{"linka-looks": {}}, "registration-v1",
		func(context.Context) error { dbCalls++; return nil },
		func() (bool, uint64) { workerCalls++; return true, 1 },
		func(context.Context) error {
			probeCalls++
			if probeCalls == 2 {
				return errors.New("probe no longer ready")
			}
			return nil
		})
	first, _ := callback(context.Background(), "linka-looks", "registration-v1")
	second, _ := callback(context.Background(), "linka-looks", "registration-v1")
	if !first || second || dbCalls != 2 || probeCalls != 2 || workerCalls < 3 || workerCalls > 4 {
		t.Fatalf("first=%v second=%v db=%d probe=%d worker=%d", first, second, dbCalls, probeCalls, workerCalls)
	}
}
