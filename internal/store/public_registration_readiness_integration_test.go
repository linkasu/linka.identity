//go:build integration

package store

import (
	"context"
	"testing"
	"time"

	"github.com/ydb-platform/ydb-go-sdk/v3"
	"github.com/ydb-platform/ydb-go-sdk/v3/query"
)

// Fixed global buckets require serial package execution (-p 1), not t.Parallel.
func TestYDBPublicRegistrationQuotaRollingReadOnly(t *testing.T) {
	db, ctx := publicLimitIntegrationStore(t)
	// Advance beyond existing fixture events without deleting somebody else's rows.
	row, err := db.Client().QueryRow(ctx, `SELECT MAX(created_at) FROM public_auth_events
		WHERE bucket = "otp-send:daily" OR bucket = "otp-send:global";`,
		query.WithTxControl(query.SnapshotReadOnlyTxControl()))
	if err != nil {
		t.Fatal("read quota fixture baseline failed")
	}
	var latest *time.Time
	if err := row.Scan(&latest); err != nil {
		t.Fatal("scan quota fixture baseline failed")
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	if latest != nil && !now.After(latest.Add(25*time.Hour)) {
		now = latest.Add(25 * time.Hour)
	}
	db.now = func() time.Time { return now }
	dailyBefore := publicLimitIntegrationCount(t, ctx, db, "otp-send:daily")
	globalBefore := publicLimitIntegrationCount(t, ctx, db, "otp-send:global")
	assertReady := func(want bool) {
		t.Helper()
		if err := db.PublicRegistrationQuotaReady(ctx, 2); (err == nil) != want {
			t.Fatalf("quota readiness=%v want=%v", err == nil, want)
		}
	}
	assertReady(true)
	assertReady(true)
	if publicLimitIntegrationCount(t, ctx, db, "otp-send:daily") != dailyBefore ||
		publicLimitIntegrationCount(t, ctx, db, "otp-send:global") != globalBefore {
		t.Fatal("empty readiness reserved capacity")
	}
	seed := func(bucket string, createdAt time.Time) {
		t.Helper()
		id := publicLimitIntegrationID(t)
		// Register cleanup before attempting a write, including uncertain write errors.
		t.Cleanup(func() {
			cleanupCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			if err := db.Client().Exec(cleanupCtx, `DECLARE $bucket AS Utf8; DECLARE $created_at AS Timestamp; DECLARE $id AS Utf8;
				DELETE FROM public_auth_events WHERE bucket=$bucket AND created_at=$created_at AND event_id=$id;`,
				query.WithParameters(ydb.ParamsBuilder().Param("$bucket").Text(bucket).
					Param("$created_at").Timestamp(createdAt).Param("$id").Text(id).Build())); err != nil {
				t.Error("cleanup of owned quota fixture failed")
			}
		})
		if err := db.Client().Exec(ctx, `DECLARE $bucket AS Utf8; DECLARE $created_at AS Timestamp; DECLARE $id AS Utf8;
			INSERT INTO public_auth_events (bucket, created_at, event_id) VALUES ($bucket, $created_at, $id);`,
			query.WithParameters(ydb.ParamsBuilder().Param("$bucket").Text(bucket).
				Param("$created_at").Timestamp(createdAt).Param("$id").Text(id).Build())); err != nil {
			t.Fatal("seed owned quota fixture failed")
		}
	}
	// Cross midnight while remaining inside a rolling 24-hour window.
	now = time.Date(now.Year(), now.Month(), now.Day()+2, 0, 30, 0, 0, time.UTC)
	seed("otp-send:daily", now.Add(-time.Hour))
	assertReady(true)
	seed("otp-send:daily", now)
	assertReady(false)
	now = now.Add(23 * time.Hour)
	assertReady(false) // Inclusive lower bound: oldest event is exactly 24h old.
	now = now.Add(time.Microsecond)
	assertReady(true)
	seed("otp-send:global", now)
	assertReady(false)
	now = now.Add(time.Second)
	assertReady(false) // The one-second bucket has the same inclusive boundary.
	now = now.Add(time.Microsecond)
	assertReady(true)
	for range 2 {
		assertReady(true)
	}
	for _, limit := range []uint64{0, 10001} {
		if err := db.PublicRegistrationQuotaReady(ctx, limit); err == nil {
			t.Fatal("invalid integration quota limit accepted")
		}
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if err := db.PublicRegistrationQuotaReady(cancelled, 2); err == nil {
		t.Fatal("cancelled quota inspection advertised readiness")
	}
	if publicLimitIntegrationCount(t, ctx, db, "otp-send:daily") != dailyBefore+2 ||
		publicLimitIntegrationCount(t, ctx, db, "otp-send:global") != globalBefore+1 {
		t.Fatal("readiness inserted, removed or consumed durable quota events")
	}
}
