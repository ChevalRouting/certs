package certs

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/crypto/acme/autocert"
)

type validationCase struct {
	settings Settings
	err      string
}

func TestValidate(t *testing.T) {
	acme := func(a ACME) Settings { return Settings{ACME: &a} }
	cases := map[string]validationCase{
		"empty":            {},
		"file":             {settings: Settings{CertFile: "a.crt", KeyFile: "a.key"}},
		"cert only":        {settings: Settings{CertFile: "a.crt"}, err: "set together"},
		"acme":             {settings: acme(ACME{Domains: []string{"Maco.Example."}, ChallengeAddr: "127.0.0.1:8080"})},
		"acme and file":    {settings: Settings{CertFile: "a.crt", KeyFile: "a.key", ACME: &ACME{Domains: []string{"maco.example"}}}, err: "not both"},
		"no domains":       {settings: acme(ACME{}), err: "domains is required"},
		"single label":     {settings: acme(ACME{Domains: []string{"localhost"}}), err: "fully qualified"},
		"duplicate":        {settings: acme(ACME{Domains: []string{"maco.example", "MACO.example."}}), err: "duplicated"},
		"http directory":   {settings: acme(ACME{Domains: []string{"maco.example"}, Directory: "http://ca"}), err: "https"},
		"bad addr":         {settings: acme(ACME{Domains: []string{"maco.example"}, ChallengeAddr: "80"}), err: "host:port"},
		"eab kid only":     {settings: acme(ACME{Domains: []string{"maco.example"}, EABKID: "kid"}), err: "eab_kid"},
		"eab not base64":   {settings: acme(ACME{Domains: []string{"maco.example"}, EABKID: "kid", EABKey: "%%%"}), err: "base64url"},
		"eab padded valid": {settings: acme(ACME{Domains: []string{"maco.example"}, EABKID: "kid", EABKey: "c2VjcmV0=="})},
	}

	for name, c := range cases {
		err := c.settings.Validate()
		if c.err == "" && err != nil {
			t.Errorf("%s: unexpected error %v", name, err)
		}

		if c.err != "" && (err == nil || !strings.Contains(err.Error(), c.err)) {
			t.Errorf("%s: error = %v, want %q", name, err, c.err)
		}
	}
}

func TestSelfSignedByDefault(t *testing.T) {
	dir := t.TempDir()
	p, err := New(Options{Dir: filepath.Join(dir, "nested")}, Settings{})
	if err != nil {
		t.Fatal(err)
	}

	cert, err := p.TLSConfig().GetCertificate(&tls.ClientHelloInfo{ServerName: "maco.example"})
	if err != nil || cert == nil {
		t.Fatalf("certificate: %v", err)
	}

	key := filepath.Join(dir, "nested", "tls.key")
	if info, err := os.Stat(key); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("key mode: %v %v", info, err)
	}

	before, _ := os.ReadFile(filepath.Join(dir, "nested", "tls.crt"))
	if _, err := New(Options{Dir: filepath.Join(dir, "nested")}, Settings{}); err != nil {
		t.Fatal(err)
	}

	after, _ := os.ReadFile(filepath.Join(dir, "nested", "tls.crt"))
	if !bytes.Equal(before, after) {
		t.Fatal("the self-signed certificate was regenerated")
	}

	status := p.Status()
	if status.Mode != "self-signed" || len(status.Certificates) != 1 || !status.Certificates[0].Ready || status.Certificates[0].Source != "self-signed" {
		t.Fatalf("status = %+v", status)
	}
}

func TestCustomFilesAreReloaded(t *testing.T) {
	dir := t.TempDir()
	crt, key := filepath.Join(dir, "custom.crt"), filepath.Join(dir, "custom.key")
	writePair(t, crt, key, time.Now().Add(time.Hour))
	p, err := New(Options{Dir: dir}, Settings{CertFile: crt, KeyFile: key})
	if err != nil {
		t.Fatal(err)
	}

	first, _ := p.certificate(&tls.ClientHelloInfo{})
	writePair(t, crt, key, time.Now().Add(time.Hour))
	later := time.Now().Add(time.Minute)
	for _, path := range []string{crt, key} {
		if err := os.Chtimes(path, later, later); err != nil {
			t.Fatal(err)
		}
	}

	second, _ := p.certificate(&tls.ClientHelloInfo{})
	if bytes.Equal(first.Certificate[0], second.Certificate[0]) {
		t.Fatal("the replaced certificate was not reloaded")
	}

	if err := os.WriteFile(crt, []byte("broken"), 0o644); err != nil {
		t.Fatal(err)
	}

	kept, err := p.certificate(&tls.ClientHelloInfo{})
	if err != nil || kept != second {
		t.Fatalf("a broken replacement was not ignored: %v", err)
	}

	if p.Status().Mode != "file" {
		t.Fatalf("mode = %q", p.Status().Mode)
	}
}

func TestACMEServingFollowsReadiness(t *testing.T) {
	p, err := New(Options{Dir: t.TempDir()}, Settings{ACME: &ACME{Directory: "https://ca.invalid/directory", Domains: []string{"Maco.Example."}, EABKID: "kid", EABKey: "c2VjcmV0"}})
	if err != nil {
		t.Fatal(err)
	}

	s := p.state.Load()
	if string(s.manager.ExternalAccountBinding.Key) != "secret" || s.domains[0] != "maco.example" {
		t.Fatalf("eab = %+v, domains = %v", s.manager.ExternalAccountBinding, s.domains)
	}

	fallback, _ := s.fallback.get()
	if cert, _ := p.certificate(&tls.ClientHelloInfo{ServerName: "maco.example"}); cert != fallback {
		t.Fatal("a pending domain did not get the fallback")
	}

	issued := cacheCertificate(t, s, "maco.example")
	s.ready.Store("maco.example", time.Now().Add(time.Hour))
	for _, name := range []string{"maco.example", "MACO.example."} {
		cert, err := p.certificate(&tls.ClientHelloInfo{ServerName: name})
		if err != nil || !bytes.Equal(cert.Certificate[0], issued) {
			t.Fatalf("%s: the acme certificate was not served: %v", name, err)
		}
	}

	if cert, _ := p.certificate(&tls.ClientHelloInfo{ServerName: "127.0.0.1"}); cert != fallback {
		t.Fatal("an unmanaged name did not get the fallback")
	}

	s.ready.Store("maco.example", time.Now().Add(-time.Second))
	if cert, _ := p.certificate(&tls.ClientHelloInfo{ServerName: "maco.example"}); cert != fallback {
		t.Fatal("an expired acme certificate was served")
	}

	status := p.Status()
	if status.Mode != "acme" || len(status.Certificates) != 2 || !status.Certificates[1].Ready || status.Certificates[1].Name != "maco.example" {
		t.Fatalf("status = %+v", status)
	}
}

func TestCachedCertificateIsServedAfterApply(t *testing.T) {
	settings := Settings{ACME: &ACME{Directory: "https://ca.invalid/directory", Domains: []string{"maco.example"}}}
	p, err := New(Options{Dir: t.TempDir()}, settings)
	if err != nil {
		t.Fatal(err)
	}

	issued := cacheCertificate(t, p.state.Load(), "maco.example")
	settings.ACME.Email = "ops@maco.example"
	if err := p.Apply(settings); err != nil {
		t.Fatal(err)
	}

	cert, err := p.certificate(&tls.ClientHelloInfo{ServerName: "maco.example"})
	if err != nil || !bytes.Equal(cert.Certificate[0], issued) {
		t.Fatalf("the cached acme certificate was not served after apply: %v", err)
	}
}

func TestRenewIssuesPastTheCachedCertificate(t *testing.T) {
	p, err := New(Options{Dir: t.TempDir()}, Settings{ACME: &ACME{Directory: "https://ca.invalid/directory", Domains: []string{"maco.example"}}})
	if err != nil {
		t.Fatal(err)
	}

	if err := p.Renew("other.example"); !errors.Is(err, ErrNotACME) {
		t.Fatalf("renewing an unmanaged domain: %v", err)
	}

	s := p.state.Load()
	issued := cacheCertificate(t, s, "maco.example")
	if err := s.manager.Cache.Put(context.Background(), "acme_account+key", []byte("account")); err != nil {
		t.Fatal(err)
	}

	fresh := freshCache{Cache: s.manager.Cache, domain: "maco.example"}
	if _, err := fresh.Get(context.Background(), "maco.example"); !errors.Is(err, autocert.ErrCacheMiss) {
		t.Fatalf("the renewal saw the cached certificate: %v", err)
	}

	if data, err := fresh.Get(context.Background(), "acme_account+key"); err != nil || string(data) != "account" {
		t.Fatalf("the renewal lost the account key: %q, %v", data, err)
	}

	if err := p.Renew("MACO.example."); err == nil || p.Status().Certificates[1].Error == "" {
		t.Fatalf("a renewal against an unreachable ca did not fail and report: %v", err)
	}

	if cert, err := p.certificate(&tls.ClientHelloInfo{ServerName: "maco.example"}); err != nil || !bytes.Equal(cert.Certificate[0], issued) {
		t.Fatalf("the cached certificate stopped being served after a failed renewal: %v", err)
	}
}

func TestFailedIssuanceIsRetriedAndReported(t *testing.T) {
	var requests atomic.Int32
	ca := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		http.Error(w, "unavailable", http.StatusBadRequest)
	}))
	defer ca.Close()
	dir := t.TempDir()
	settings := acmeSettings(ca.URL, freeAddr(t))
	settings.CAFile = filepath.Join(dir, "ca.pem")
	if err := WriteFile(settings.CAFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Certificate().Raw})); err != nil {
		t.Fatal(err)
	}

	p, err := New(Options{Dir: dir, RetryInterval: 20 * time.Millisecond}, Settings{ACME: settings})
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	p.Start(ctx)
	waitFor(t, func() bool { return requests.Load() >= 1 && p.Status().Certificates[1].Error != "" })
	fallback, _ := p.state.Load().fallback.get()
	if cert, _ := p.certificate(&tls.ClientHelloInfo{ServerName: "maco.example"}); cert != fallback {
		t.Fatal("a failed domain did not get the fallback")
	}
}

func TestBusyChallengePortIsReportedAndRecovered(t *testing.T) {
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	addr := busy.Addr().String()
	p, err := New(Options{Dir: t.TempDir(), RetryInterval: 20 * time.Millisecond}, Settings{ACME: acmeSettings("https://ca.invalid/directory", addr)})
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	p.Start(ctx)
	waitFor(t, func() bool { return strings.Contains(p.Status().Error, addr) })
	_ = busy.Close()
	waitFor(t, func() bool { return p.Status().Error == "" })
	if !dialable(addr) {
		t.Fatal("the challenge listener did not start once the port was free")
	}

	waitFor(t, func() bool { return p.Status().Certificates[1].Error != "" })
}

func TestApplyReplacesTheChallengeListener(t *testing.T) {
	addr := freeAddr(t)
	p, err := New(Options{Dir: t.TempDir(), HTTPSAddr: ":8443"}, Settings{ACME: acmeSettings("https://ca.invalid/directory", addr)})
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	p.Start(ctx)
	waitFor(t, func() bool { return dialable(addr) })
	if err := p.Apply(Settings{ACME: acmeSettings("https://ca.invalid/other", addr)}); err != nil {
		t.Fatal(err)
	}

	waitFor(t, func() bool { return dialable(addr) && p.Status().Error == "" })
	client := &http.Client{CheckRedirect: noRedirect}
	response, err := client.Get("http://" + addr + "/vms")
	if err != nil {
		t.Fatal(err)
	}

	_ = response.Body.Close()
	if location := response.Header.Get("Location"); location != "https://127.0.0.1:8443/vms" {
		t.Fatalf("location = %q", location)
	}

	if err := p.Apply(Settings{CertFile: "missing.crt", KeyFile: "missing.key"}); err == nil || p.Status().Mode != "acme" {
		t.Fatalf("an unloadable certificate replaced the current settings: %v", err)
	}

	if err := p.Apply(Settings{}); err != nil {
		t.Fatal(err)
	}

	waitFor(t, func() bool { return !dialable(addr) })
	cancel()
}

func TestStopClosesTheChallengeListener(t *testing.T) {
	addr := freeAddr(t)
	p, err := New(Options{Dir: t.TempDir()}, Settings{ACME: acmeSettings("https://ca.invalid/directory", addr)})
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	p.Start(ctx)
	waitFor(t, func() bool { return dialable(addr) })
	cancel()
	waitFor(t, func() bool { return !dialable(addr) })
}

func TestTLSHandshakeUsesTheProvider(t *testing.T) {
	p, err := New(Options{Dir: t.TempDir()}, Settings{})
	if err != nil {
		t.Fatal(err)
	}

	server := httptest.NewUnstartedServer(http.NotFoundHandler())
	server.TLS = p.TLSConfig()
	server.StartTLS()
	defer server.Close()
	transport := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true, ServerName: "maco.example"}}
	defer transport.CloseIdleConnections()
	response, err := (&http.Client{Transport: transport}).Get(server.URL)
	if err != nil {
		t.Fatal(err)
	}

	_ = response.Body.Close()
	fallback, _ := p.state.Load().fallback.get()
	if !bytes.Equal(response.TLS.PeerCertificates[0].Raw, fallback.Certificate[0]) {
		t.Fatal("the handshake did not use the provider certificate")
	}
}

func TestCertificateChangesCloseIdleConnections(t *testing.T) {
	p, err := New(Options{Dir: t.TempDir()}, Settings{})
	if err != nil {
		t.Fatal(err)
	}

	server := httptest.NewUnstartedServer(http.NotFoundHandler())
	server.TLS = p.TLSConfig()
	server.Config.ConnState = p.ConnState
	server.StartTLS()
	defer server.Close()
	transport := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, ForceAttemptHTTP2: true}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport}
	if reused := requestReused(t, client, server.URL); reused {
		t.Fatal("the first request reused a connection")
	}

	if reused := requestReused(t, client, server.URL); !reused {
		t.Fatal("an unchanged certificate dropped the connection")
	}

	if err := p.Apply(Settings{}); err != nil {
		t.Fatal(err)
	}

	waitFor(t, func() bool { return !requestReused(t, client, server.URL) })
	if reused := requestReused(t, client, server.URL); !reused {
		t.Fatal("the connection opened after the change was dropped")
	}
}

func requestReused(t *testing.T, client *http.Client, url string) bool {
	t.Helper()
	var reused bool
	trace := &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) { reused = info.Reused }}
	request, err := http.NewRequestWithContext(httptrace.WithClientTrace(context.Background(), trace), http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}

	response, err := client.Do(request)
	if err != nil {
		return false
	}

	_, _ = io.Copy(io.Discard, response.Body)
	_ = response.Body.Close()
	t.Log("DEBUG", reused, response.Proto)
	return reused
}

func TestOnlyHTTP01(t *testing.T) {
	authorization := `{"status":"pending","identifier":{"type":"dns","value":"maco.example"},"challenges":[{"type":"tls-alpn-01","url":"a"},{"type":"http-01","url":"b","token":"t"},{"type":"dns-01","url":"c"}],"extra":{"kept":true}}`
	var filtered map[string]json.RawMessage
	if err := json.Unmarshal(onlyHTTP01([]byte(authorization)), &filtered); err != nil {
		t.Fatal(err)
	}

	if string(filtered["challenges"]) != `[{"type":"http-01","url":"b","token":"t"}]` || string(filtered["extra"]) != `{"kept":true}` {
		t.Fatalf("filtered = %s", filtered)
	}

	for _, unchanged := range []string{`{"status":"ready","finalize":"f"}`, `{"challenges":[{"type":"tls-alpn-01"}]}`, `not json`} {
		if got := string(onlyHTTP01([]byte(unchanged))); got != unchanged {
			t.Errorf("%s changed to %s", unchanged, got)
		}
	}
}

func TestTransportLogsWhyIssuanceFails(t *testing.T) {
	refused := canned(http.StatusForbidden, "", `{"type":"urn:ietf:params:acme:error:unauthorized","detail":"account is not allowed"}`)
	refused.Header.Set("Content-Type", "application/problem+json")
	j := &journal{}
	transport := &acmeTransport{journal: j, next: cannedTransport{
		"https://ca/authz/1":   canned(http.StatusOK, "", `{"status":"pending","identifier":{"value":"maco.example"},"challenges":[{"type":"http-01","url":"https://ca/chall/1"}]}`),
		"https://ca/chall/1":   canned(http.StatusOK, "", `{"type":"http-01","url":"https://ca/chall/1","status":"invalid","error":{"type":"urn:ietf:params:acme:error:connection","detail":"connection timed out"}}`),
		"https://ca/authz/2":   canned(http.StatusOK, "", `{"status":"invalid","identifier":{"value":"maco.example"},"challenges":[]}`),
		"https://ca/new-order": refused,
	}}

	for _, url := range []string{"https://ca/authz/1", "https://ca/chall/1", "https://ca/authz/2", "https://ca/new-order"} {
		request, err := http.NewRequest(http.MethodPost, url, nil)
		if err != nil {
			t.Fatal(err)
		}

		response, err := transport.RoundTrip(request)
		if err != nil {
			t.Fatal(err)
		}

		if _, err := io.ReadAll(response.Body); err != nil {
			t.Fatal(err)
		}
	}

	var lines []string
	for _, entry := range j.list() {
		lines = append(lines, entry.Level+" "+entry.Domain+" "+entry.Message)
	}

	want := []string{
		"error maco.example http-01 challenge failed: connection timed out",
		"error maco.example authorization invalid",
		"error  ca refused the request: account is not allowed",
	}

	if strings.Join(lines, "\n") != strings.Join(want, "\n") {
		t.Fatalf("log =\n%s", strings.Join(lines, "\n"))
	}
}

type cannedTransport map[string]*http.Response

func (c cannedTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	return c[request.URL.String()], nil
}

func canned(status int, location, body string) *http.Response {
	response := &http.Response{StatusCode: status, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(strings.NewReader(body))}
	if location != "" {
		response.Header.Set("Location", location)
	}

	return response
}

func TestFinalizeWithoutLocationPointsBackToTheOrder(t *testing.T) {
	transport := &acmeTransport{journal: &journal{}, next: cannedTransport{
		"https://ca/new-order":  canned(http.StatusCreated, "https://ca/order/1", `{"status":"pending","finalize":"https://ca/finalize/1"}`),
		"https://ca/finalize/1": canned(http.StatusOK, "", `{"status":"processing","finalize":"https://ca/finalize/1"}`),
	}}

	for _, url := range []string{"https://ca/new-order", "https://ca/finalize/1"} {
		request, err := http.NewRequest(http.MethodPost, url, nil)
		if err != nil {
			t.Fatal(err)
		}

		response, err := transport.RoundTrip(request)
		if err != nil {
			t.Fatal(err)
		}

		if got := response.Header.Get("Location"); got != "https://ca/order/1" {
			t.Fatalf("%s: Location = %q, want the order URL", url, got)
		}
	}
}

func TestRedirect(t *testing.T) {
	cases := map[string]string{
		":8443": "https://maco.example:8443/vms?x=1",
		":443":  "https://maco.example/vms?x=1",
	}

	for addr, want := range cases {
		recorder := httptest.NewRecorder()
		withoutPort{next: httpsRedirect(addr)}.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "http://maco.example:80/vms?x=1", nil))
		if got := recorder.Header().Get("Location"); got != want {
			t.Errorf("%s: location = %q, want %q", addr, got, want)
		}
	}

	recorder := httptest.NewRecorder()
	httpsRedirect("").ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "http://maco.example/", nil))
	if recorder.Code != http.StatusNotFound {
		t.Fatalf("without an https address: %d", recorder.Code)
	}
}

func TestWriteFile(t *testing.T) {
	dir := t.TempDir()
	crt, key := filepath.Join(dir, "a", "pair.crt"), filepath.Join(dir, "a", "pair.key")
	writePair(t, crt, key, time.Now().Add(time.Hour))
	for path, mode := range map[string]os.FileMode{crt: 0o644, key: 0o600} {
		if info, err := os.Stat(path); err != nil || info.Mode().Perm() != mode {
			t.Errorf("%s: mode %v, want %v (%v)", path, info.Mode().Perm(), mode, err)
		}
	}

	if err := WriteFile(filepath.Join(dir, "x.pem"), []byte("not pem")); !errors.Is(err, ErrInvalidPEM) {
		t.Fatalf("non-pem error = %v", err)
	}

	entries, _ := os.ReadDir(filepath.Join(dir, "a"))
	if len(entries) != 2 {
		t.Fatalf("temporary files left behind: %v", entries)
	}
}

func acmeSettings(directory, addr string) *ACME {
	return &ACME{Directory: directory, Domains: []string{"maco.example"}, ChallengeAddr: addr}
}

func writePair(t *testing.T, crt, key string, notAfter time.Time) {
	t.Helper()
	der, private := selfSignedDER(t, "localhost", notAfter)
	if err := WriteFile(key, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: private})); err != nil {
		t.Fatal(err)
	}

	if err := WriteFile(crt, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})); err != nil {
		t.Fatal(err)
	}
}

func cacheCertificate(t *testing.T, s *state, domain string) []byte {
	t.Helper()
	der, private := selfSignedDER(t, domain, time.Now().Add(90*24*time.Hour))
	data := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: private})
	data = append(data, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	if err := s.manager.Cache.Put(context.Background(), domain, data); err != nil {
		t.Fatal(err)
	}

	return der
}

func selfSignedDER(t *testing.T, name string, notAfter time.Time) ([]byte, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	template := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), DNSNames: []string{name}, NotBefore: time.Now().Add(-time.Hour), NotAfter: notAfter, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}

	private, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}

	return der, private
}

func noRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

func freeAddr(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	addr := listener.Addr().String()
	_ = listener.Close()
	return addr
}

func dialable(addr string) bool {
	conn, err := net.DialTimeout("tcp", addr, 100*time.Millisecond)
	if err != nil {
		return false
	}

	_ = conn.Close()
	return true
}

func waitFor(t *testing.T, condition func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !condition() {
		if time.Now().After(deadline) {
			t.Fatal("condition not reached")
		}

		time.Sleep(10 * time.Millisecond)
	}
}

type memoryCache map[string][]byte

func (c memoryCache) Get(_ context.Context, key string) ([]byte, error) {
	if data, ok := c[key]; ok {
		return data, nil
	}

	return nil, autocert.ErrCacheMiss
}

func (c memoryCache) Put(_ context.Context, key string, data []byte) error {
	c[key] = data
	return nil
}

func (c memoryCache) Delete(_ context.Context, key string) error {
	delete(c, key)
	return nil
}

func TestSharedCacheServesCertificatesIssuedElsewhere(t *testing.T) {
	dir := t.TempDir()
	certPath, keyPath := filepath.Join(dir, "issued.crt"), filepath.Join(dir, "issued.key")
	if err := EnsureSelfSigned(certPath, keyPath); err != nil {
		t.Fatal(err)
	}

	certPEM, _ := os.ReadFile(certPath)
	keyPEM, _ := os.ReadFile(keyPath)
	cache := memoryCache{"shared.example.org": append(keyPEM, certPEM...)}
	acme := acmeSettings("https://ca.invalid/directory", "127.0.0.1:18081")
	acme.Domains = []string{"shared.example.org"}
	p, err := New(Options{Dir: t.TempDir(), Cache: cache}, Settings{ACME: acme})
	if err != nil {
		t.Fatal(err)
	}

	s := p.state.Load()
	if !s.issued("shared.example.org") {
		t.Fatal("a certificate in the shared cache is not seen as issued")
	}

	if _, err := os.Stat(filepath.Join(s.cacheDir, "shared.example.org")); !os.IsNotExist(err) {
		t.Fatal("the shared cache wrote to the local cache directory")
	}

	status := p.Status()
	if len(status.Certificates) < 2 || !status.Certificates[1].Ready {
		t.Fatalf("status does not report the shared certificate: %+v", status.Certificates)
	}
}

func TestIssuanceHoldsTheLock(t *testing.T) {
	dir := t.TempDir()
	certPath, keyPath := filepath.Join(dir, "issued.crt"), filepath.Join(dir, "issued.key")
	if err := EnsureSelfSigned(certPath, keyPath); err != nil {
		t.Fatal(err)
	}

	certPEM, _ := os.ReadFile(certPath)
	keyPEM, _ := os.ReadFile(keyPath)
	cache := memoryCache{"shared.example.org": append(keyPEM, certPEM...)}
	locked, unlocked := 0, 0
	lock := func(context.Context) (func(), error) {
		locked++
		return func() { unlocked++ }, nil
	}

	acme := acmeSettings("https://ca.invalid/directory", "127.0.0.1:18082")
	acme.Domains = []string{"shared.example.org"}
	p, err := New(Options{Dir: t.TempDir(), Cache: cache, Lock: lock}, Settings{ACME: acme})
	if err != nil {
		t.Fatal(err)
	}

	p.state.Load().issuePending(context.Background())
	if locked != 1 || unlocked != 1 {
		t.Fatalf("lock taken %d times, released %d times", locked, unlocked)
	}

	failing := func(context.Context) (func(), error) { return nil, errors.New("no quorum") }
	p, err = New(Options{Dir: t.TempDir(), Cache: memoryCache{}, Lock: failing}, Settings{ACME: acme})
	if err != nil {
		t.Fatal(err)
	}

	p.state.Load().issuePending(context.Background())
	if _, failed := p.state.Load().failures.Load("shared.example.org"); failed {
		t.Fatal("issuance ran without the lock")
	}
}

func TestDialControlReachesTheDirectory(t *testing.T) {
	directory := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"newNonce":"x","newAccount":"x","newOrder":"x"}`)
	}))
	defer directory.Close()

	var dialed atomic.Value
	settings := acmeSettings(directory.URL, freeAddr(t))
	settings.DialControl = func(network, address string, _ syscall.RawConn) error {
		dialed.Store(address)
		return nil
	}

	manager, err := newManager(autocert.DirCache(t.TempDir()), settings, &journal{})
	if err != nil {
		t.Fatal(err)
	}

	if _, err := manager.Client.Discover(context.Background()); err != nil {
		t.Fatal(err)
	}

	if address, _ := dialed.Load().(string); address != strings.TrimPrefix(directory.URL, "http://") {
		t.Fatalf("dial control saw %q, want the directory address", address)
	}
}

func TestFailingChallengeControlClosesEveryListener(t *testing.T) {
	addr := freeAddr(t)
	settings := acmeSettings("https://ca.invalid/directory", addr)
	settings.ChallengeControls = []Control{func(string, string, syscall.RawConn) error { return errors.New("no such vrf") }}
	p, err := New(Options{Dir: t.TempDir()}, Settings{ACME: settings})
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	p.Start(ctx)
	waitFor(t, func() bool { return strings.Contains(p.Status().Error, "no such vrf") })
	if dialable(addr) {
		t.Fatal("the default listener must close when an extra challenge listener cannot open")
	}
}
