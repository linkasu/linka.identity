package main

import (
	"context"

	"github.com/linka-cloud/linka.identity/internal/httpapi"
)

func registrationAvailability(enabled bool, products map[string]struct{}, policy string,
	databaseReady func(context.Context) error, workerStatus func() (bool, uint64),
	smtpProbe func(context.Context) error) httpapi.RegistrationAvailability {
	if !enabled || databaseReady == nil || workerStatus == nil || smtpProbe == nil {
		return nil
	}
	return func(ctx context.Context, product, requestedPolicy string) (bool, error) {
		if _, ok := products[product]; !ok || requestedPolicy != policy || ctx.Err() != nil {
			return false, nil
		}
		ready, generation := workerStatus()
		if !ready || ctx.Err() != nil {
			return false, nil
		}
		if err := databaseReady(ctx); err != nil || ctx.Err() != nil {
			return false, nil
		}
		if err := smtpProbe(ctx); err != nil || ctx.Err() != nil {
			return false, nil
		}
		ready, finalGeneration := workerStatus()
		return ready && generation == finalGeneration && ctx.Err() == nil, nil
	}
}
