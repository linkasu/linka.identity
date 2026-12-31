package httpapi

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/linka-cloud/linka.identity/internal/domain"
)

type RegistrationAvailability func(context.Context, string, string) (bool, error)

type registrationCapabilityResponse struct {
	ContractVersion        int    `json:"contract_version"`
	ProductID              string `json:"product_id"`
	PolicyVersion          string `json:"policy_version"`
	RegistrationAvailable  bool   `json:"registration_available"`
	AccountContractVersion int    `json:"account_contract_version"`
}

func (s *Server) publicRegistrationCapability(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, OPTIONS")
		writeJSON(w, http.StatusMethodNotAllowed, errorResponse{Error: "method_not_allowed"})
		return
	}
	if r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
		s.fail(w, r, domain.ErrInvalid)
		return
	}
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || len(query) != 2 || len(query["product_id"]) != 1 || len(query["policy_version"]) != 1 {
		s.fail(w, r, domain.ErrInvalid)
		return
	}
	product, policy := query.Get("product_id"), query.Get("policy_version")
	if !domain.ValidProductID(product) || !utf8.ValidString(policy) || strings.TrimSpace(policy) != policy ||
		utf8.RuneCountInString(policy) < 1 || utf8.RuneCountInString(policy) > 100 ||
		strings.ContainsRune(policy, '@') || strings.ContainsFunc(policy, unicode.IsControl) {
		s.fail(w, r, domain.ErrInvalid)
		return
	}
	if !s.registrationCapabilityLimit.Allow() {
		w.Header().Set("Retry-After", "30")
		writeJSON(w, http.StatusTooManyRequests, errorResponse{Error: "rate_limited"})
		return
	}
	response := registrationCapabilityResponse{
		ContractVersion: 1, ProductID: product, PolicyVersion: policy, AccountContractVersion: 1,
	}
	if s.registrationAvailability != nil && ctx.Err() == nil {
		available, err := s.registrationAvailability(ctx, product, policy)
		response.RegistrationAvailable = available && err == nil && ctx.Err() == nil
	}
	writeJSON(w, http.StatusOK, response)
}
