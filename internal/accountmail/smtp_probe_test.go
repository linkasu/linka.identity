package accountmail

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/textproto"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestSMTPProbeProtocol(t *testing.T) {
	if os.Getenv("ACCOUNTMAIL_PROBE_TEST_CHILD") != "1" {
		dir := t.TempDir()
		ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestSMTPProbeProtocol$", "-test.v", "-test.timeout=35s")
		cmd.Env = append(os.Environ(), "ACCOUNTMAIL_PROBE_TEST_CHILD=1",
			"SSL_CERT_FILE="+filepath.Join(dir, "ca.pem"), "SSL_CERT_DIR="+dir)
		output, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("isolated protocol tests failed: %v\n%s", err, output)
		}
		t.Log(string(output))
		return
	}

	// A fresh process keeps the platform root cache isolated from other tests.
	ca, key, caPEM := probeTestCA(t)
	if err := os.WriteFile(os.Getenv("SSL_CERT_FILE"), caPEM, 0600); err != nil {
		t.Fatal("write temporary test CA")
	}
	trusted := probeTestCertificate(t, ca, key, true)
	wrongHost := probeTestCertificate(t, ca, key, false)
	otherCA, otherKey, _ := probeTestCA(t)
	untrusted := probeTestCertificate(t, otherCA, otherKey, true)

	for _, tt := range []struct {
		name  string
		opts  probeServerOptions
		stage string
		verbs []string
	}{
		{"success", probeServerOptions{cert: trusted}, "", []string{"EHLO", "STARTTLS", "EHLO", "AUTH", "QUIT"}},
		{"missing STARTTLS", probeServerOptions{cert: trusted, noTLS: true}, "tls", []string{"EHLO", "STARTTLS"}},
		{"untrusted certificate", probeServerOptions{cert: untrusted}, "tls", []string{"EHLO", "STARTTLS"}},
		{"wrong hostname", probeServerOptions{cert: wrongHost}, "tls", []string{"EHLO", "STARTTLS"}},
		{"auth rejection", probeServerOptions{cert: trusted, rejectAuth: true}, "auth", []string{"EHLO", "STARTTLS", "EHLO", "AUTH", "*", "QUIT"}},
		{"quit rejection", probeServerOptions{cert: trusted, rejectQuit: true}, "quit", []string{"EHLO", "STARTTLS", "EHLO", "AUTH", "QUIT"}},
		{"greeting rejection", probeServerOptions{cert: trusted, rejectGreeting: true}, "greet", nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := newProbeServer(t, tt.opts)
			err := f.sender().Probe(context.Background())
			assertProbeError(t, err, tt.stage)
			f.wait(t)
			if !reflect.DeepEqual(f.verbs, tt.verbs) {
				t.Fatalf("protocol verbs: got %v, want %v", f.verbs, tt.verbs)
			}
			assertProbeNoMail(t, f.verbs)
		})
	}

	t.Run("Send DATA accepted despite QUIT rejection", func(t *testing.T) {
		f := newProbeServer(t, probeServerOptions{cert: trusted, rejectQuit: true})
		err := f.sender().Send(context.Background(), "recipient@example.test", "Test subject", "Test body")
		assertProbeError(t, err, "")
		f.wait(t)
		want := []string{"EHLO", "STARTTLS", "EHLO", "AUTH", "MAIL", "RCPT", "DATA", "QUIT"}
		if !reflect.DeepEqual(f.verbs, want) || !f.dataAccepted {
			t.Fatalf("Send acceptance boundary: verbs=%v accepted=%t", f.verbs, f.dataAccepted)
		}
	})

	for _, tt := range []struct {
		name    string
		block   string
		timeout time.Duration
		caller  time.Duration
		max     time.Duration
	}{
		{"default two second cap", "greet", 0, 0, 3 * time.Second},
		{"probe cap beats longer configuration", "greet", 10 * time.Second, 0, 3 * time.Second},
		{"caller deadline wins", "greet", 0, 80 * time.Millisecond, time.Second},
		{"configured timeout wins", "greet", 80 * time.Millisecond, 0, time.Second},
		{"blocking auth", "auth", 0, 500 * time.Millisecond, 1500 * time.Millisecond},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := newProbeServer(t, probeServerOptions{cert: trusted, block: tt.block})
			s := f.sender()
			s.Timeout = tt.timeout
			ctx := context.Background()
			if tt.caller > 0 {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, tt.caller)
				defer cancel()
			}
			start := time.Now()
			err := s.Probe(ctx)
			elapsed := time.Since(start)
			assertProbeError(t, err, tt.block)
			capped := tt.caller == 0 && (tt.timeout <= 0 || tt.timeout > 2*time.Second)
			if elapsed > tt.max || (capped && elapsed < 1500*time.Millisecond) {
				t.Fatalf("deadline bound violated: %v", elapsed)
			}
			f.wait(t)
			assertProbeNoMail(t, f.verbs)
		})
	}

	for _, stage := range []string{"greet", "auth"} {
		t.Run("cancel during "+stage, func(t *testing.T) {
			f := newProbeServer(t, probeServerOptions{cert: trusted, block: stage})
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			cancelled := make(chan struct{})
			go func() {
				defer close(cancelled)
				select {
				case <-f.blocked:
					cancel()
				case <-ctx.Done():
				}
			}()
			start := time.Now()
			err := f.sender().Probe(ctx)
			cancel()
			<-cancelled
			wantStage := stage
			var delivery *DeliveryError
			// Accept may signal cancellation before DialContext returns.
			if stage == "greet" && errors.As(err, &delivery) && delivery.Stage == "connect" {
				wantStage = "connect"
			}
			assertProbeError(t, err, wantStage)
			if time.Since(start) > time.Second {
				t.Fatal("cancellation did not promptly close the session")
			}
			f.wait(t)
			assertProbeNoMail(t, f.verbs)
		})
	}

	t.Run("pre-cancelled", func(t *testing.T) {
		f := newProbeServer(t, probeServerOptions{cert: trusted})
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		assertProbeError(t, f.sender().Probe(ctx), "connect")
		f.close()
		f.wait(t)
		if f.connected {
			t.Fatal("pre-cancelled probe connected")
		}
	})

	for _, tt := range []struct {
		name   string
		change func(*SMTP)
	}{
		{"empty address", func(s *SMTP) { s.Addr = "" }},
		{"missing port", func(s *SMTP) { s.Addr = "127.0.0.1" }},
		{"missing host", func(s *SMTP) { s.Addr = ":25" }},
		{"missing sender", func(s *SMTP) { s.From = "" }},
		{"sender display name", func(s *SMTP) { s.From = "Name <sender@example.test>" }},
		{"sender injection", func(s *SMTP) { s.From += "\r\nBcc: other@example.test" }},
		{"sender control", func(s *SMTP) { s.From = "a\x00@example.test" }},
		{"invalid sender", func(s *SMTP) { s.From = "invalid" }},
		{"missing password", func(s *SMTP) { s.Password = "" }},
		{"missing user", func(s *SMTP) { s.User = "" }},
		{"missing credentials", func(s *SMTP) { s.User, s.Password = "", "" }},
	} {
		t.Run("config "+tt.name, func(t *testing.T) {
			f := newProbeServer(t, probeServerOptions{cert: trusted})
			s := f.sender()
			tt.change(&s)
			assertProbeError(t, s.Probe(context.Background()), "config")
			f.close()
			f.wait(t)
			if f.connected {
				t.Fatal("invalid configuration reached the listener")
			}
		})
	}
}

func assertProbeError(t *testing.T, err error, stage string) {
	t.Helper()
	if stage == "" {
		if err != nil {
			t.Fatal("expected successful session")
		}
		return
	}
	var delivery *DeliveryError
	if !errors.As(err, &delivery) || delivery.Stage != stage || Uncertain(err) {
		t.Fatalf("expected definite %s failure", stage)
	}
	if err.Error() != "account mail: "+stage+" failed" {
		t.Fatal("error exposed unexpected text")
	}
}

func assertProbeNoMail(t *testing.T, verbs []string) {
	t.Helper()
	for _, verb := range verbs {
		if verb == "MAIL" || verb == "RCPT" || verb == "DATA" {
			t.Fatal("probe attempted message submission")
		}
	}
}

func probeTestCA(t *testing.T) (*x509.Certificate, ed25519.PrivateKey, []byte) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal("generate test CA key")
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "SMTP fixture CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, pub, key)
	if err != nil {
		t.Fatal("create test CA")
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal("parse test CA")
	}
	return cert, key, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func probeTestCertificate(t *testing.T, ca *x509.Certificate, caKey ed25519.PrivateKey, validHost bool) tls.Certificate {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal("generate test server key")
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(2), DNSNames: []string{"wrong.example.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if validHost {
		template.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
	}
	der, err := x509.CreateCertificate(rand.Reader, template, ca, pub, caKey)
	if err != nil {
		t.Fatal("create test server certificate")
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

type probeServerOptions struct {
	cert                                          tls.Certificate
	noTLS, rejectAuth, rejectQuit, rejectGreeting bool
	block                                         string
}

type probeServer struct {
	listener     net.Listener
	mu           sync.Mutex
	conn         net.Conn
	closed       bool
	done         chan struct{}
	blocked      chan struct{}
	verbs        []string
	connected    bool
	dataAccepted bool
	failure      string
}

func newProbeServer(t *testing.T, opts probeServerOptions) *probeServer {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal("listen on test loopback")
	}
	f := &probeServer{listener: listener, done: make(chan struct{}), blocked: make(chan struct{})}
	t.Cleanup(func() {
		f.close()
		f.wait(t)
	})
	go f.serve(opts)
	return f
}

func (f *probeServer) sender() SMTP {
	return SMTP{Addr: f.listener.Addr().String(), User: "dummy-user", Password: "dummy-password", From: "sender@example.test"}
}

func (f *probeServer) close() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closed = true
	_ = f.listener.Close()
	if f.conn != nil {
		_ = f.conn.Close()
	}
}

func (f *probeServer) wait(t *testing.T) {
	t.Helper()
	select {
	case <-f.done:
		if f.failure != "" {
			t.Fatal(f.failure)
		}
	case <-time.After(7 * time.Second):
		t.Fatal("fixture did not release its connection/goroutine")
	}
}

func (f *probeServer) awaitClose(conn net.Conn) {
	_, err := io.Copy(io.Discard, conn)
	var timeout net.Error
	if errors.As(err, &timeout) && timeout.Timeout() {
		f.failure = "fixture deadline expired before client closed its connection"
	}
}

func (f *probeServer) serve(opts probeServerOptions) {
	defer close(f.done)
	conn, err := f.listener.Accept()
	if err != nil {
		return
	}
	defer conn.Close()
	f.mu.Lock()
	if f.closed {
		f.mu.Unlock()
		return
	}
	f.conn = conn
	f.connected = true
	f.mu.Unlock()
	if err := conn.SetDeadline(time.Now().Add(6 * time.Second)); err != nil {
		f.failure = "fixture deadline failed"
		return
	}
	if opts.block == "greet" {
		close(f.blocked)
		f.awaitClose(conn)
		return
	}
	if opts.rejectGreeting {
		_, _ = io.WriteString(conn, "554 provider-secret dummy-password sender@example.test\r\n")
		return
	}
	if _, err := io.WriteString(conn, "220 fixture ESMTP\r\n"); err != nil {
		return
	}
	reader := bufio.NewReader(conn)
	secured, authenticated := false, false
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			return
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			f.failure = "fixture received empty command"
			return
		}
		verb := strings.ToUpper(fields[0])
		f.verbs = append(f.verbs, verb)
		reply := "250 OK\r\n"
		switch verb {
		case "EHLO":
			reply = "250-fixture\r\n250 AUTH PLAIN\r\n"
			if !secured && !opts.noTLS {
				reply = "250-fixture\r\n250-STARTTLS\r\n250 AUTH PLAIN\r\n"
			}
		case "STARTTLS":
			if secured || opts.noTLS {
				reply = "502 TLS unavailable\r\n"
				break
			}
			if _, err := io.WriteString(conn, "220 Begin TLS\r\n"); err != nil {
				return
			}
			tlsConn := tls.Server(conn, &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{opts.cert}})
			if err := tlsConn.Handshake(); err != nil {
				return
			}
			conn = tlsConn
			reader = bufio.NewReader(conn)
			secured = true
			continue
		case "AUTH":
			if !secured || len(fields) != 3 || fields[1] != "PLAIN" {
				f.failure = "fixture received invalid or plaintext AUTH"
				return
			}
			payload, err := base64.StdEncoding.DecodeString(fields[2])
			if err != nil || string(payload) != "\x00dummy-user\x00dummy-password" {
				f.failure = "fixture received unexpected dummy credentials"
				return
			}
			if opts.block == "auth" {
				close(f.blocked)
				f.awaitClose(conn)
				return
			}
			if opts.rejectAuth {
				reply = "535 provider-secret dummy-password sender@example.test\r\n"
			} else {
				authenticated = true
				reply = "235 Authenticated\r\n"
			}
		case "*":
			// net/smtp aborts rejected AUTH before issuing QUIT.
			if !secured || !opts.rejectAuth || authenticated {
				f.failure = "fixture received unexpected AUTH abort"
				return
			}
			reply = "501 Authentication aborted\r\n"
		case "MAIL", "RCPT", "DATA":
			if !secured || !authenticated {
				f.failure = "fixture received message before secure authentication"
				return
			}
			if verb == "DATA" {
				if _, err := io.WriteString(conn, "354 Send data\r\n"); err != nil {
					return
				}
				if _, err := io.Copy(io.Discard, textproto.NewReader(reader).DotReader()); err != nil {
					f.failure = "fixture could not consume dummy DATA"
					return
				}
				f.dataAccepted = true
			}
		case "QUIT":
			reply = "221 Bye\r\n"
			if opts.rejectQuit {
				reply = "550 provider-secret dummy-password recipient@example.test\r\n"
			}
			_, _ = io.WriteString(conn, reply)
			return
		default:
			f.failure = "fixture received unexpected protocol verb"
			return
		}
		if _, err := io.WriteString(conn, reply); err != nil {
			return
		}
	}
}
