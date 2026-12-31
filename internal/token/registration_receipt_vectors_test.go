package token

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestRegistrationReceiptContractVectors(t *testing.T) {
	data, err := os.ReadFile("testdata/registration_receipt_v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Version int    `json:"fixture_version"`
		Purpose string `json:"purpose"`
		Issuer  string `json:"issuer"`
		JWKS    struct {
			Keys []map[string]string `json:"keys"`
		} `json:"jwks"`
		Context struct {
			Product         string `json:"product"`
			InstallationKey string `json:"installation_key"`
		} `json:"context"`
		Claims  RegistrationReceiptClaims `json:"claims"`
		Vectors []struct {
			Name         string `json:"name"`
			Receipt      string `json:"receipt"`
			ServerValid  bool   `json:"server_receipt_valid"`
			ContextValid bool   `json:"context_valid"`
		} `json:"vectors"`
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&fixture); err != nil {
		t.Fatal(err)
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		t.Fatalf("expected end of fixture, got %v", err)
	}
	if fixture.Version != 1 || fixture.Purpose != "synthetic-only" || fixture.Issuer != "identity.test" ||
		fixture.Context.Product != "linka-looks" || fixture.Context.InstallationKey != strings.Repeat("b", 64) {
		t.Fatal("unexpected fixture metadata or context")
	}
	canonical := RegistrationReceiptClaims{
		ContractVersion: 1, Issuer: "identity.test", Subject: strings.Repeat("a", 64),
		Audience: ReceiptAudience, Product: "linka-looks", SubjectType: "registration_receipt",
		InstallationKey: strings.Repeat("b", 64), HolderRole: "self", PolicyVersion: "product-registration-v1",
		VerifiedAt: 1799999940, IssuedAt: 1800000000, TokenID: "42146367-e93b-4114-8299-64c13f2760d1",
	}
	if fixture.Claims != canonical {
		t.Fatalf("unexpected canonical claims: %#v", fixture.Claims)
	}
	s := accountTestSigner(t)
	wantKey := s.JWKS()["keys"].([]map[string]string)[0]
	if len(fixture.JWKS.Keys) != 1 {
		t.Fatal("expected exactly one public toy JWK")
	}
	if _, ok := fixture.JWKS.Keys[0]["x-linka-state"]; !ok {
		delete(wantKey, "x-linka-state")
	}
	if !reflect.DeepEqual(fixture.JWKS.Keys[0], wantKey) {
		t.Fatal("JWK must match the test signer's public key and contain no extra or private fields")
	}
	positive, err := s.signPayload(fixture.Claims)
	if err != nil {
		t.Fatal(err)
	}
	expected := map[string][2]bool{
		"valid": {true, true}, "wrong_issuer": {false, false}, "wrong_audience": {false, false},
		"wrong_product": {true, false}, "wrong_installation": {true, false},
		"wrong_key": {false, false}, "unknown_kid": {false, false},
	}
	if len(fixture.Vectors) != len(expected) {
		t.Fatal("expected exactly seven vectors")
	}
	seen := make(map[string]bool)
	for _, vector := range fixture.Vectors {
		want, ok := expected[vector.Name]
		if !ok || seen[vector.Name] {
			t.Fatalf("unknown or duplicate vector %q", vector.Name)
		}
		seen[vector.Name] = true
		t.Run(vector.Name, func(t *testing.T) {
			if vector.ServerValid != want[0] || vector.ContextValid != want[1] {
				t.Fatal("fixture outcome metadata differs from the frozen contract")
			}
			if vector.Name == "valid" && vector.Receipt != positive {
				t.Fatal("canonical receipt differs from Go signPayload")
			}
			for _, unix := range []int64{1, 4000000000} {
				s.now = func() time.Time { return time.Unix(unix, 0) }
				claims, err := s.VerifyRegistrationReceipt(vector.Receipt)
				serverValid := err == nil
				contextValid := serverValid && claims.Product == fixture.Context.Product &&
					claims.InstallationKey == fixture.Context.InstallationKey
				if serverValid != want[0] || contextValid != want[1] {
					t.Fatalf("at %d: server=%v context=%v err=%v; want %v", unix, serverValid, contextValid, err, want)
				}
				if vector.Name == "valid" && claims != canonical {
					t.Fatalf("decoded canonical claims differ: %#v", claims)
				}
			}
		})
	}
}
