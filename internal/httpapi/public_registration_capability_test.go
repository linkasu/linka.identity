package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"
)

const capabilityPath = "/v1/public/registration-capability"
const capabilityQuery = "product_id=linka-looks&policy_version=registration-v1"

func capabilityHandler(availability RegistrationAvailability, logs *bytes.Buffer) http.Handler {
	// No brokers, sender or store: this route cannot create durable or delivery work.
	return New(nil, nil, nil, nil, nil, nil, nil, nil, nil,
		map[string]struct{}{"https://linka.su": {}}, false, time.Minute,
		slog.New(slog.NewJSONHandler(logs, nil)), availability)
}

func assertCapabilityDTO(t *testing.T, w *httptest.ResponseRecorder, product, policy string, available bool) {
	t.Helper()
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
	var got map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	want := map[string]any{
		"contract_version": float64(1), "product_id": product, "policy_version": policy,
		"registration_available": available, "account_contract_version": float64(1),
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("DTO = %#v, want exactly %#v", got, want)
	}
	if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("headers = %v", w.Header())
	}
}

func TestRegistrationCapabilityAlwaysMountedWithoutBrokersOrBearer(t *testing.T) {
	for _, available := range []bool{false, true} {
		t.Run(map[bool]string{false: "unavailable", true: "available"}[available], func(t *testing.T) {
			var logs bytes.Buffer
			calls := 0
			handler := capabilityHandler(func(ctx context.Context, product, policy string) (bool, error) {
				calls++
				if product != "linka-looks" || policy != "registration-v1" || ctx.Err() != nil {
					t.Fatal("callback received wrong inputs")
				}
				deadline, ok := ctx.Deadline()
				if remaining := time.Until(deadline); !ok || remaining <= 0 || remaining > 2*time.Second {
					t.Fatal("callback must have a live deadline within two seconds")
				}
				return available, nil
			}, &logs)
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, capabilityPath+"?"+capabilityQuery, nil))
			assertCapabilityDTO(t, w, "linka-looks", "registration-v1", available)
			if calls != 1 {
				t.Fatalf("readiness calls = %d, want 1", calls)
			}
		})
	}
}

func TestRegistrationCapabilityCanonicalPolicyRuneBoundary(t *testing.T) {
	policy := strings.Repeat("я", 100)
	var logs bytes.Buffer
	calls := 0
	handler := capabilityHandler(func(_ context.Context, product, gotPolicy string) (bool, error) {
		calls++
		if product != "linka-looks" || gotPolicy != policy {
			t.Fatal("canonical Unicode policy changed")
		}
		return true, nil
	}, &logs)
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, capabilityPath+"?product_id=linka-looks&policy_version="+url.QueryEscape(policy), nil))
	assertCapabilityDTO(t, w, "linka-looks", policy, true)
	if calls != 1 {
		t.Fatalf("calls = %d, want 1", calls)
	}
}

func TestRegistrationCapabilityConstructorInitializesDedicatedLimiter(t *testing.T) {
	var logs bytes.Buffer
	calls := 0
	handler := capabilityHandler(func(context.Context, string, string) (bool, error) {
		calls++
		return true, nil
	}, &logs)
	for _, tc := range []struct {
		method string
		status int
		calls  int
	}{
		{"OPTIONS", 204, 0}, {"HEAD", 405, 0}, {"GET", 200, 1}, {"GET", 429, 1},
	} {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest(tc.method, capabilityPath+"?"+capabilityQuery, nil))
		if w.Code != tc.status || calls != tc.calls {
			t.Fatalf("%s: status=%d calls=%d, want %d/%d", tc.method, w.Code, calls, tc.status, tc.calls)
		}
		if tc.status == 200 {
			assertCapabilityDTO(t, w, "linka-looks", "registration-v1", true)
		}
		if tc.status == 429 && w.Header().Get("Retry-After") != "30" {
			t.Fatalf("constructor Retry-After = %q", w.Header().Get("Retry-After"))
		}
	}
	if calls != 1 {
		t.Fatalf("constructor limiter allowed %d readiness calls, want 1", calls)
	}
}

type capabilityUnreadBody struct{ reads int }

func (b *capabilityUnreadBody) Read([]byte) (int, error) {
	b.reads++
	return 0, errors.New("request body must not be read")
}

func (*capabilityUnreadBody) Close() error { return nil }

func TestRegistrationCapabilityRejectsInvalidRequestBeforeReadiness(t *testing.T) {
	for _, tc := range []struct {
		name, query string
		length      int64
		transfer    []string
	}{
		{name: "missing both"},
		{name: "missing policy", query: "product_id=linka-looks"},
		{name: "missing product", query: "policy_version=registration-v1"},
		{name: "empty product", query: "product_id=&policy_version=registration-v1"},
		{name: "empty policy", query: "product_id=linka-looks&policy_version="},
		{name: "duplicate product", query: capabilityQuery + "&product_id=linka-looks"},
		{name: "duplicate policy", query: capabilityQuery + "&policy_version=registration-v1"},
		{name: "extra email", query: capabilityQuery + "&email=canary-private%40example.test"},
		{name: "extra empty key", query: capabilityQuery + "&=private-extra-canary"},
		{name: "malformed escape", query: capabilityQuery + "&bad=%zz"},
		{name: "malformed policy escape", query: "product_id=linka-looks&policy_version=%zz"},
		{name: "semicolon parse error", query: capabilityQuery + ";private-extra-canary"},
		{name: "policy leading space", query: "product_id=linka-looks&policy_version=+registration-v1"},
		{name: "policy trailing space", query: "product_id=linka-looks&policy_version=registration-v1%20"},
		{name: "policy whitespace", query: "product_id=linka-looks&policy_version=%20"},
		{name: "policy email", query: "product_id=linka-looks&policy_version=canary-private%40example.test"},
		{name: "policy newline", query: "product_id=linka-looks&policy_version=registration-v1%0a"},
		{name: "policy control", query: "product_id=linka-looks&policy_version=registration%C2%85v1"},
		{name: "policy null", query: "product_id=linka-looks&policy_version=registration%00v1"},
		{name: "policy invalid UTF8", query: "product_id=linka-looks&policy_version=%ff"},
		{name: "policy over rune limit", query: "product_id=linka-looks&policy_version=" + url.QueryEscape(strings.Repeat("я", 101))},
		{name: "product email", query: "product_id=canary-private%40example.test&policy_version=registration-v1"},
		{name: "product whitespace", query: "product_id=linka+looks&policy_version=registration-v1"},
		{name: "product slash", query: "product_id=linka%2Flooks&policy_version=registration-v1"},
		{name: "product too short", query: "product_id=x&policy_version=registration-v1"},
		{name: "product too long", query: "product_id=" + strings.Repeat("x", 65) + "&policy_version=registration-v1"},
		{name: "product invalid UTF8", query: "product_id=%ff&policy_version=registration-v1"},
		{name: "positive content length", query: capabilityQuery, length: 1},
		{name: "unknown content length", query: capabilityQuery, length: -1},
		{name: "transfer encoding", query: capabilityQuery, transfer: []string{"chunked"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var logs bytes.Buffer
			calls := 0
			handler := capabilityHandler(func(context.Context, string, string) (bool, error) {
				calls++
				return true, nil
			}, &logs)
			r := httptest.NewRequest(http.MethodGet, capabilityPath, nil)
			r.URL.RawQuery = tc.query
			body := &capabilityUnreadBody{}
			r.Body, r.ContentLength, r.TransferEncoding = body, tc.length, tc.transfer
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, r)
			if w.Code != http.StatusBadRequest || w.Body.String() != "{\"error\":\"invalid_request\"}\n" {
				t.Fatalf("response = %d %s", w.Code, w.Body)
			}
			if calls != 0 || body.reads != 0 {
				t.Fatalf("readiness calls = %d, body reads = %d", calls, body.reads)
			}
			for _, secret := range []string{"canary-private", "private-extra-canary", "example.test"} {
				if strings.Contains(w.Body.String(), secret) || strings.Contains(logs.String(), secret) {
					t.Fatal("query or body canary leaked")
				}
			}
		})
	}
}

func TestRegistrationCapabilityPreflightHeadAndExactOrigins(t *testing.T) {
	for _, tc := range []struct {
		name, method, query, origin string
		status                      int
		cors                        bool
	}{
		{"GET allowed", "GET", capabilityQuery, "https://linka.su", 200, true},
		{"GET false origin", "GET", capabilityQuery, "https://linka.su.evil.test", 403, false},
		{"GET slash origin", "GET", capabilityQuery, "https://linka.su/", 403, false},
		{"OPTIONS GET query", "OPTIONS", capabilityQuery, "https://linka.su", 204, true},
		{"OPTIONS ignores malformed query", "OPTIONS", "bad=%zz", "https://linka.su", 204, true},
		{"OPTIONS false origin", "OPTIONS", capabilityQuery, "https://linka.su.evil.test", 403, false},
		{"HEAD", "HEAD", capabilityQuery, "", 405, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var logs bytes.Buffer
			calls := 0
			handler := capabilityHandler(func(context.Context, string, string) (bool, error) {
				calls++
				return false, nil
			}, &logs)
			r := httptest.NewRequest(tc.method, capabilityPath+"?"+tc.query, nil)
			r.Header.Set("Origin", tc.origin)
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, r)
			if w.Code != tc.status {
				t.Fatalf("status = %d, want %d", w.Code, tc.status)
			}
			wantCalls := 0
			if tc.method == "GET" && tc.status == 200 {
				wantCalls = 1
				assertCapabilityDTO(t, w, "linka-looks", "registration-v1", false)
			}
			if calls != wantCalls {
				t.Fatalf("readiness calls = %d, want %d", calls, wantCalls)
			}
			if got := w.Header().Get("Access-Control-Allow-Origin"); (tc.cors && got != tc.origin) || (!tc.cors && got != "") {
				t.Fatalf("CORS origin = %q", got)
			}
			if tc.method == "HEAD" {
				allow := map[string]bool{}
				for _, method := range strings.Split(w.Header().Get("Allow"), ",") {
					allow[strings.TrimSpace(method)] = true
				}
				if !reflect.DeepEqual(allow, map[string]bool{"GET": true, "OPTIONS": true}) {
					t.Fatalf("Allow = %q", w.Header().Get("Allow"))
				}
			}
			if tc.method == "OPTIONS" && tc.status == 204 && w.Body.Len() != 0 {
				t.Fatal("preflight returned a response body")
			}
			if tc.method == "OPTIONS" && tc.status == 204 && w.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("preflight Cache-Control = %q, want no-store", w.Header().Get("Cache-Control"))
			}
		})
	}
}

func TestRegistrationCapabilityIndependentThirtySecondLimiter(t *testing.T) {
	now := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	bucket := newTokenBucket(1, 30*time.Second)
	bucket.now, bucket.last = func() time.Time { return now }, now
	calls := 0
	s := &Server{
		registrationAvailability:    func(context.Context, string, string) (bool, error) { calls++; return true, nil },
		registrationCapabilityLimit: bucket,
		publicRequestLimit:          newTokenBucket(60, time.Second),
		publicRegisterLimit:         newTokenBucket(6, 10*time.Second),
	}
	handler := s.public(http.HandlerFunc(s.publicRegistrationCapability))
	for _, tc := range []struct {
		advance time.Duration
		status  int
		calls   int
	}{
		{0, 200, 1}, {0, 429, 1}, {29 * time.Second, 429, 1}, {time.Second, 200, 2},
	} {
		now = now.Add(tc.advance)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest("GET", capabilityPath+"?"+capabilityQuery, nil))
		if w.Code != tc.status || calls != tc.calls {
			t.Fatalf("status = %d, calls = %d; want %d, %d", w.Code, calls, tc.status, tc.calls)
		}
		if tc.status == 429 && (w.Header().Get("Retry-After") != "30" || w.Body.String() != "{\"error\":\"rate_limited\"}\n") {
			t.Fatalf("rate limit response = %v %s", w.Header(), w.Body)
		}
	}
	if s.publicRequestLimit.tokens < 55 || s.publicRegisterLimit.tokens != 6 {
		t.Fatal("capability requests consumed an extra generic or registration token")
	}
	// Exhausting registration quota cannot prevent this read-only capability request.
	for s.publicRegisterLimit.Allow() {
	}
	now = now.Add(30 * time.Second)
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequest("GET", capabilityPath+"?"+capabilityQuery, nil))
	assertCapabilityDTO(t, w, "linka-looks", "registration-v1", true)
	if calls != 3 {
		t.Fatalf("calls = %d, want 3", calls)
	}
}

func TestRegistrationCapabilityNilErrorsCancellationAndTimeoutFailClosed(t *testing.T) {
	for _, mode := range []string{"nil", "error", "true with error", "cancelled", "cancel during callback", "timeout late true"} {
		t.Run(mode, func(t *testing.T) {
			var logs bytes.Buffer
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			calls := 0
			var callback RegistrationAvailability
			if mode != "nil" {
				callback = func(ctx context.Context, _, _ string) (bool, error) {
					calls++
					switch mode {
					case "error":
						return false, errors.New("private-password smtp-private@example.test allowlist-private")
					case "true with error":
						return true, errors.New("private-password smtp-private@example.test allowlist-private")
					case "cancel during callback":
						cancel()
						return true, nil
					case "timeout late true":
						// Honor the handler's context; no helper goroutine survives the test.
						<-ctx.Done()
						return true, nil
					default:
						return true, nil
					}
				}
			}
			if mode == "cancelled" {
				cancel()
			}
			handler := capabilityHandler(callback, &logs)
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, httptest.NewRequest("GET", capabilityPath+"?"+capabilityQuery, nil).WithContext(ctx))
			assertCapabilityDTO(t, w, "linka-looks", "registration-v1", false)
			if mode == "nil" && calls != 0 || mode != "nil" && mode != "cancelled" && calls != 1 || calls > 1 {
				t.Fatalf("unexpected callback calls = %d", calls)
			}
			for _, secret := range []string{"private-password", "smtp-private@example.test", "allowlist-private"} {
				if strings.Contains(w.Body.String(), secret) || strings.Contains(logs.String(), secret) {
					t.Fatal("readiness failure leaked private data")
				}
			}
		})
	}
}

func TestRegistrationCapabilityDoesNotLogRejectedBodyFields(t *testing.T) {
	var logs bytes.Buffer
	handler := capabilityHandler(func(context.Context, string, string) (bool, error) {
		t.Fatal("body rejection reached readiness")
		return false, nil
	}, &logs)
	r := httptest.NewRequest("GET", capabilityPath+"?"+capabilityQuery+"&private-extra-canary=canary-private%40example.test",
		strings.NewReader(`{"email":"body-private@example.test","password":"body-password-canary"}`))
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	if w.Code != 400 {
		t.Fatalf("status = %d, want 400", w.Code)
	}
	for _, secret := range []string{"private-extra-canary", "canary-private", "body-private", "body-password-canary"} {
		if strings.Contains(logs.String(), secret) || strings.Contains(w.Body.String(), secret) {
			t.Fatal("rejected private input leaked")
		}
	}
	if !strings.Contains(logs.String(), `"path":"`+capabilityPath+`"`) {
		t.Fatal("house middleware must log path without query")
	}
}
