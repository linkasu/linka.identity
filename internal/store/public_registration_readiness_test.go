package store

import (
	"context"
	"errors"
	"math"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/ydb-platform/ydb-go-sdk/v3"
	"github.com/ydb-platform/ydb-go-sdk/v3/query"
)

type registrationQuotaClient struct {
	query.Client
	t     *testing.T
	rows  []publicLimitRow
	reads []string
	err   error
	now   time.Time
}

func (c *registrationQuotaClient) QueryRow(_ context.Context, sql string, opts ...query.ExecuteOption) (query.Row, error) {
	c.t.Helper()
	upper := strings.ToUpper(sql)
	for _, forbidden := range []string{"INSERT", "UPSERT", "UPDATE", "DELETE", "REPLACE"} {
		if strings.Contains(upper, forbidden) {
			c.t.Fatalf("readiness attempted mutation: %s", forbidden)
		}
	}
	if !strings.Contains(upper, "COUNT(*)") || !strings.Contains(upper, "MIN(CREATED_AT)") ||
		!strings.Contains(sql, "created_at >= $from") || strings.Contains(sql, "created_at <=") {
		c.t.Fatal("readiness diverged from rolling quota aggregate")
	}
	readOnly := false
	for _, opt := range opts {
		readOnly = readOnly || reflect.DeepEqual(opt, query.WithTxControl(query.SnapshotReadOnlyTxControl()))
	}
	if !readOnly {
		c.t.Fatal("quota aggregate did not request SnapshotReadOnlyTxControl")
	}
	c.reads = append(c.reads, publicLimitBucket(opts))
	if !c.now.IsZero() {
		bucket, window := "otp-send:daily", 24*time.Hour
		if len(c.reads) == 2 {
			bucket, window = "otp-send:global", time.Second
		}
		want := query.WithParameters(ydb.ParamsBuilder().Param("$bucket").Text(bucket).
			Param("$from").Timestamp(c.now.UTC().Truncate(time.Microsecond).Add(-window)).Build())
		if !reflect.DeepEqual(opts[0], want) {
			c.t.Fatal("fixed bucket or rolling window parameters differ from quota writer")
		}
	}
	if c.err != nil {
		return nil, c.err
	}
	if len(c.reads) > len(c.rows) {
		c.t.Fatal("unexpected extra quota read")
	}
	return c.rows[len(c.reads)-1], nil
}

func TestPublicRegistrationQuotaInvalidBeforeIO(t *testing.T) {
	for _, limit := range []uint64{0, 10001, math.MaxUint64} {
		client := &registrationQuotaClient{t: t}
		db := &Store{client: client, now: func() time.Time { return time.Unix(1800000000, 0) }}
		if err := db.PublicRegistrationQuotaReady(t.Context(), limit); err == nil || len(client.reads) != 0 {
			t.Fatalf("invalid limit %d reached database or succeeded", limit)
		}
	}
	client := &registrationQuotaClient{t: t}
	db := &Store{client: client, now: func() time.Time { return time.Time{} }}
	if err := db.PublicRegistrationQuotaReady(t.Context(), 200); err == nil || len(client.reads) != 0 {
		t.Fatal("invalid server time reached database or succeeded")
	}
}

func TestPublicRegistrationQuotaFixedBucketsAndBounds(t *testing.T) {
	now := time.Unix(1800000000, 987654321).UTC()
	first := now.Add(-time.Hour)
	for _, limit := range []uint64{1, 200, 10000} {
		daily := publicLimitRow{count: limit - 1}
		if daily.count > 0 {
			daily.first = &first
		}
		client := &registrationQuotaClient{t: t, rows: []publicLimitRow{daily, {}}, now: now}
		db := &Store{client: client, now: func() time.Time { return now }}
		if err := db.PublicRegistrationQuotaReady(t.Context(), limit); err != nil {
			t.Fatalf("below valid limit %d: %v", limit, err)
		}
		if !reflect.DeepEqual(client.reads, []string{"otp-send:daily", "otp-send:global"}) {
			t.Fatalf("readiness inspected unexpected buckets: %v", client.reads)
		}
	}
	for _, rows := range [][]publicLimitRow{
		{{count: 200, first: &first}, {}},
		{{count: 201, first: &first}, {}},
		{{}, {count: 1, first: &now}},
		{{}, {count: math.MaxUint64, first: &now}},
	} {
		client := &registrationQuotaClient{t: t, rows: rows}
		db := &Store{client: client, now: func() time.Time { return now }}
		if err := db.PublicRegistrationQuotaReady(t.Context(), 200); err == nil {
			t.Fatal("at/over quota readiness succeeded")
		}
	}
}

func TestPublicRegistrationQuotaErrorsAreClosedAndSanitized(t *testing.T) {
	private := errors.New("private SQL credential sentinel@example.test")
	zero := time.Time{}
	for name, client := range map[string]*registrationQuotaClient{
		"query":           {err: private},
		"scan":            {rows: []publicLimitRow{{err: private}}},
		"missing minimum": {rows: []publicLimitRow{{count: 1}}},
		"zero minimum":    {rows: []publicLimitRow{{count: 1, first: &zero}}},
	} {
		t.Run(name, func(t *testing.T) {
			client.t = t
			db := &Store{client: client, now: func() time.Time { return time.Unix(1800000000, 0) }}
			err := db.PublicRegistrationQuotaReady(t.Context(), 200)
			if err == nil || strings.Contains(err.Error(), private.Error()) {
				t.Fatal("storage failure or malformed state was accepted or exposed")
			}
		})
	}
}
