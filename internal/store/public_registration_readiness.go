package store

import (
	"context"
	"errors"
	"time"

	"github.com/ydb-platform/ydb-go-sdk/v3"
	"github.com/ydb-platform/ydb-go-sdk/v3/query"
)

func (s *Store) PublicRegistrationQuotaReady(ctx context.Context, dailyLimit uint64) error {
	if dailyLimit < 1 || dailyLimit > 10000 {
		return errors.New("invalid public account rate limit parameters")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if s == nil || s.now == nil || s.client == nil {
		return errors.New("public account rate limit storage unavailable")
	}
	now := s.now()
	if now.IsZero() {
		return errors.New("invalid public account rate limit parameters")
	}
	now = now.UTC().Truncate(time.Microsecond)
	limits := [...]publicAuthLimit{
		{Bucket: "otp-send:daily", Window: 24 * time.Hour, Max: dailyLimit},
		{Bucket: "otp-send:global", Window: time.Second, Max: 1},
	}
	var retryAt time.Time
	for _, limit := range limits {
		if err := ctx.Err(); err != nil {
			return err
		}
		row, err := s.client.QueryRow(ctx, publicAuthLimitAggregateSQL,
			query.WithParameters(ydb.ParamsBuilder().
				Param("$bucket").Text(limit.Bucket).
				Param("$from").Timestamp(now.Add(-limit.Window)).Build()),
			query.WithTxControl(query.SnapshotReadOnlyTxControl()))
		if err != nil {
			return publicAuthLimitQueryError{cause: err}
		}
		if row == nil {
			return errors.New("invalid public account rate limit state")
		}
		var count uint64
		var first *time.Time
		if err := row.Scan(&count, &first); err != nil {
			return publicAuthLimitQueryError{cause: err}
		}
		if count == 0 && first != nil || count > 0 && (first == nil || first.IsZero() || first.Before(now.Add(-limit.Window))) {
			return errors.New("invalid public account rate limit state")
		}
		if count >= limit.Max {
			if next := first.Add(limit.Window); next.After(retryAt) {
				retryAt = next
			}
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if !retryAt.IsZero() {
		return &PublicRateLimitError{RetryAt: retryAt}
	}
	return nil
}
