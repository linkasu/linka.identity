package accountmail

import (
	"context"
	"errors"
	"net/smtp"
	"time"
)

// Probe checks verified TLS and authentication without submitting mail.
func (s SMTP) Probe(ctx context.Context) error {
	host, err := s.validateConfig()
	if err != nil {
		return &DeliveryError{Stage: "config", cause: err}
	}
	if s.User == "" || s.Password == "" {
		return &DeliveryError{Stage: "config", cause: errors.New("missing SMTP credentials")}
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	return s.withClient(ctx, host, func(client *smtp.Client) error {
		if err := client.Quit(); err != nil {
			return &DeliveryError{Stage: "quit", cause: err}
		}
		return nil
	})
}
