package certs

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"
)

const defaultRetryInterval = 15 * time.Minute

type Options struct {
	Dir           string
	Cache         autocert.Cache
	Lock          func(context.Context) (func(), error)
	FallbackCert  string
	FallbackKey   string
	HTTPSAddr     string
	RetryInterval time.Duration
}

var (
	ErrNotACME  = errors.New("not an acme domain")
	ErrRenewing = errors.New("a renewal is already running")
)

type Provider struct {
	options  Options
	journal  *journal
	conns    *connections
	mu       sync.Mutex
	ctx      context.Context
	state    atomic.Pointer[state]
	renewing atomic.Bool
}

type state struct {
	settings Settings
	options  Options
	journal  *journal
	conns    *connections
	fallback *fileCertificate
	manager  *autocert.Manager
	cacheDir string
	domains  []string
	ready    sync.Map
	failures sync.Map
	mu       sync.Mutex
	cancel   context.CancelFunc
	server   *http.Server
	listen   atomic.Pointer[string]
}

type Status struct {
	Mode         string        `json:"mode"`
	Error        string        `json:"error,omitempty"`
	Certificates []Certificate `json:"certificates"`
	Log          []LogEntry    `json:"log"`
}

type Certificate struct {
	Name     string    `json:"name"`
	Source   string    `json:"source"`
	Issuer   string    `json:"issuer,omitempty"`
	NotAfter time.Time `json:"not_after,omitzero"`
	Ready    bool      `json:"ready"`
	Error    string    `json:"error,omitempty"`
}

func New(options Options, settings Settings) (*Provider, error) {
	if options.FallbackCert == "" {
		options.FallbackCert, options.FallbackKey = filepath.Join(options.Dir, "tls.crt"), filepath.Join(options.Dir, "tls.key")
	}

	if options.RetryInterval == 0 {
		options.RetryInterval = defaultRetryInterval
	}

	p := &Provider{options: options, journal: &journal{}, conns: &connections{}}
	s, err := newState(options, settings, p.journal, p.conns)
	if err != nil {
		return nil, err
	}

	p.state.Store(s)
	return p, nil
}

func (p *Provider) Settings() Settings { return p.state.Load().settings }

func (p *Provider) ConnState(conn net.Conn, state http.ConnState) { p.conns.track(conn, state) }

func (p *Provider) TLSConfig() *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS12, NextProtos: []string{"h2", "http/1.1"}, GetCertificate: p.certificate}
}

func (p *Provider) Start(ctx context.Context) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.ctx = ctx
	p.state.Load().start(ctx)
	go p.stopOnDone()
}

func (p *Provider) stopOnDone() {
	<-p.ctx.Done()
	p.mu.Lock()
	defer p.mu.Unlock()
	p.state.Load().stop()
}

func (p *Provider) Apply(settings Settings) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.replace(settings)
}

func (p *Provider) reload() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.replace(p.state.Load().settings)
}

func (p *Provider) replace(settings Settings) error {
	next, err := newState(p.options, settings, p.journal, p.conns)
	if err != nil {
		return err
	}

	previous := p.state.Swap(next)
	p.conns.rotate()
	if p.ctx == nil {
		return nil
	}

	previous.stop()
	next.start(p.ctx)
	return nil
}

func (p *Provider) Renew(domain string) error {
	domain = NormalizeDomain(domain)
	s := p.state.Load()
	if s.manager == nil || !slices.Contains(s.domains, domain) {
		return fmt.Errorf("%w: %q", ErrNotACME, domain)
	}

	if !p.renewing.CompareAndSwap(false, true) {
		return ErrRenewing
	}

	defer p.renewing.Store(false)
	unlock, err := s.lock(context.Background())
	if err != nil {
		return err
	}

	defer unlock()
	p.journal.info(domain, "renewal requested")
	manager, err := newManager(freshCache{Cache: s.manager.Cache, domain: domain}, s.settings.ACME, p.journal)
	if err != nil {
		return err
	}

	manager.HTTPHandler(nil)
	cert, err := manager.GetCertificate(acmeHello(domain))
	if err != nil {
		s.failures.Store(domain, err.Error())
		p.journal.error(domain, "renewal failed: "+err.Error())
		return err
	}

	p.journal.info(domain, "certificate renewed, valid until "+cert.Leaf.NotAfter.Format(time.RFC3339))
	return p.reload()
}

type freshCache struct {
	autocert.Cache
	domain string
}

func (c freshCache) Get(ctx context.Context, key string) ([]byte, error) {
	if key == c.domain {
		return nil, autocert.ErrCacheMiss
	}

	return c.Cache.Get(ctx, key)
}

func newState(options Options, settings Settings, j *journal, conns *connections) (*state, error) {
	if err := settings.Validate(); err != nil {
		return nil, err
	}

	s := &state{settings: settings, options: options, journal: j, conns: conns, fallback: &fileCertificate{certPath: options.FallbackCert, keyPath: options.FallbackKey}}
	if settings.CertFile != "" {
		s.fallback = &fileCertificate{certPath: settings.CertFile, keyPath: settings.KeyFile}
	} else if err := EnsureSelfSigned(options.FallbackCert, options.FallbackKey); err != nil {
		return nil, err
	}

	if _, err := s.fallback.get(); err != nil {
		return nil, err
	}

	if settings.ACME == nil {
		return s, nil
	}

	s.cacheDir = acmeCacheDir(options.Dir, settings.ACME.DirectoryURL())
	var cache autocert.Cache = autocert.DirCache(s.cacheDir)
	if options.Cache != nil {
		cache = options.Cache
	}

	manager, err := newManager(cache, settings.ACME, j)
	if err != nil {
		return nil, err
	}

	s.manager, s.domains = manager, settings.ACME.NormalizedDomains()
	return s, nil
}

func acmeCacheDir(dir, directory string) string {
	sum := sha256.Sum256([]byte(directory))
	return filepath.Join(dir, "acme", hex.EncodeToString(sum[:4]))
}

func newManager(cache autocert.Cache, settings *ACME, j *journal) (*autocert.Manager, error) {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	if settings.CAFile != "" {
		pool, err := certPool(settings.CAFile)
		if err != nil {
			return nil, err
		}

		transport.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	}

	if settings.DialControl != nil {
		dialer := &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second, Control: settings.DialControl}
		transport.DialContext = dialer.DialContext
	}

	manager := &autocert.Manager{
		Prompt:     autocert.AcceptTOS,
		Cache:      cache,
		HostPolicy: autocert.HostWhitelist(settings.NormalizedDomains()...),
		Email:      settings.Email,
		Client: &acme.Client{
			DirectoryURL: settings.DirectoryURL(),
			HTTPClient:   &http.Client{Timeout: 90 * time.Second, Transport: &acmeTransport{next: transport, journal: j}},
		},
	}

	if settings.EABKID != "" {
		key, err := settings.eabKey()
		if err != nil {
			return nil, fmt.Errorf("acme: eab_key: %w", err)
		}

		manager.ExternalAccountBinding = &acme.ExternalAccountBinding{KID: settings.EABKID, Key: key}
	}

	return manager, nil
}

func certPool(path string) (*x509.CertPool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("acme: read ca: %w", err)
	}

	pool, err := x509.SystemCertPool()
	if err != nil {
		pool = x509.NewCertPool()
	}

	if !pool.AppendCertsFromPEM(data) {
		return nil, errors.New("acme: no certificate found in the ca bundle")
	}

	return pool, nil
}

func (p *Provider) certificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	s := p.state.Load()
	domain := NormalizeDomain(hello.ServerName)
	if s.issued(domain) {
		cert, err := s.manager.GetCertificate(acmeHello(domain))
		if err == nil {
			s.markReady(domain, cert.Leaf.NotAfter)
			return cert, nil
		}

		s.failures.Store(domain, err.Error())
	}

	return s.fallback.get()
}

func (s *state) issued(domain string) bool {
	if expires, ready := s.ready.Load(domain); ready {
		return time.Now().Before(expires.(time.Time))
	}

	return s.manager != nil && slices.Contains(s.domains, domain) && s.inspectACME(domain).Ready
}

func (s *state) inspectACME(domain string) Certificate {
	data, err := s.manager.Cache.Get(context.Background(), domain)
	if err != nil {
		return Certificate{Name: domain, Source: "acme"}
	}

	return inspectPEM(domain, "acme", data)
}

func (s *state) markReady(domain string, notAfter time.Time) {
	if previous, found := s.ready.Swap(domain, notAfter); !found || !previous.(time.Time).Equal(notAfter) {
		s.conns.rotate()
	}
}

func acmeHello(domain string) *tls.ClientHelloInfo {
	return &tls.ClientHelloInfo{
		ServerName:       domain,
		SignatureSchemes: []tls.SignatureScheme{tls.ECDSAWithP256AndSHA256},
		SupportedCurves:  []tls.CurveID{tls.CurveP256},
		CipherSuites:     []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256},
	}
}

func (s *state) start(parent context.Context) {
	if s.manager == nil {
		return
	}

	ctx, cancel := context.WithCancel(parent)
	s.mu.Lock()
	s.cancel = cancel
	s.mu.Unlock()
	go s.run(ctx)
}

func (s *state) lock(ctx context.Context) (func(), error) {
	if s.options.Lock == nil {
		return func() {}, nil
	}

	return s.options.Lock(ctx)
}

func (s *state) stop() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cancel != nil {
		s.cancel()
	}

	if s.server != nil {
		_ = s.server.Close()
		s.server = nil
	}
}

func (s *state) run(ctx context.Context) {
	ticker := time.NewTicker(s.options.RetryInterval)
	defer ticker.Stop()
	for {
		if err := s.serveChallenges(ctx); err != nil {
			failure := err.Error()
			s.listen.Store(&failure)
			s.journal.error("", err.Error()+"; retrying later")
		} else {
			s.listen.Store(nil)
			s.issuePending(ctx)
		}

		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (s *state) serveChallenges(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if ctx.Err() != nil || s.server != nil {
		return ctx.Err()
	}

	addr := s.settings.ACME.ListenAddr()
	listeners, err := listenChallenges(ctx, addr, s.settings.ACME.ChallengeControls)
	if err != nil {
		return err
	}

	handler := challengeLog{journal: s.journal, next: s.manager.HTTPHandler(httpsRedirect(s.options.HTTPSAddr))}
	s.server = &http.Server{Handler: withoutPort{next: handler}, ReadHeaderTimeout: 10 * time.Second}
	for _, listener := range listeners {
		go serve(s.server, listener)
	}

	return nil
}

func listenChallenges(ctx context.Context, addr string, controls []Control) ([]net.Listener, error) {
	configs := []net.ListenConfig{{}}
	for _, control := range controls {
		configs = append(configs, net.ListenConfig{Control: control})
	}

	listeners := make([]net.Listener, 0, len(configs))
	for _, config := range configs {
		listener, err := config.Listen(ctx, "tcp", addr)
		if err != nil {
			for _, opened := range listeners {
				_ = opened.Close()
			}

			return nil, fmt.Errorf("listen for acme http-01 on %s: %w", addr, err)
		}

		listeners = append(listeners, listener)
	}

	return listeners, nil
}

func serve(server *http.Server, listener net.Listener) {
	if err := server.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Error().Err(err).Msg("acme http-01 listener stopped")
	}
}

func (s *state) issuePending(ctx context.Context) {
	unlock, err := s.lock(ctx)
	if err != nil {
		s.journal.error("", "acme lock: "+err.Error()+"; retrying later")
		return
	}

	defer unlock()
	for _, domain := range s.domains {
		if expires, ready := s.ready.Load(domain); ready && time.Now().Before(expires.(time.Time)) {
			continue
		}

		if !s.issued(domain) {
			s.journal.info(domain, "requesting a certificate from "+s.settings.ACME.DirectoryURL())
		}

		cert, err := s.manager.GetCertificate(acmeHello(domain))
		if err != nil {
			s.failures.Store(domain, err.Error())
			s.journal.error(domain, err.Error()+"; serving the fallback certificate")
			continue
		}

		s.failures.Delete(domain)
		s.markReady(domain, cert.Leaf.NotAfter)
		s.journal.info(domain, "certificate ready, valid until "+cert.Leaf.NotAfter.Format(time.RFC3339))
	}
}

type withoutPort struct {
	next http.Handler
}

func (h withoutPort) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	r.Host = hostname(r.Host)
	h.next.ServeHTTP(w, r)
}

type challengeLog struct {
	journal *journal
	next    http.Handler
}

func (h challengeLog) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.URL.Path, "/.well-known/acme-challenge/") {
		h.journal.info(r.Host, "http-01 token fetched by "+hostname(r.RemoteAddr))
	}

	h.next.ServeHTTP(w, r)
}

type redirectHandler struct {
	port string
}

func httpsRedirect(httpsAddr string) http.Handler {
	if httpsAddr == "" {
		return http.NotFoundHandler()
	}

	_, port, err := net.SplitHostPort(httpsAddr)
	if err != nil || port == "443" {
		port = ""
	}

	return redirectHandler{port: port}
}

func (h redirectHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	host := hostname(r.Host)
	if h.port != "" {
		host = net.JoinHostPort(host, h.port)
	}

	http.Redirect(w, r, "https://"+host+r.URL.RequestURI(), http.StatusFound)
}

func hostname(hostport string) string {
	if name, _, err := net.SplitHostPort(hostport); err == nil {
		return name
	}

	return hostport
}

func (p *Provider) Status() Status {
	s := p.state.Load()
	source := "self-signed"
	if s.settings.CertFile != "" {
		source = "file"
	}

	status := Status{Mode: s.settings.Mode(), Certificates: []Certificate{inspect("fallback", source, s.fallback.certPath)}, Log: p.journal.list()}
	if failure := s.listen.Load(); failure != nil {
		status.Error = *failure
	}

	for _, domain := range s.domains {
		cert := s.inspectACME(domain)
		if failure, found := s.failures.Load(domain); found {
			cert.Error = failure.(string)
		}

		status.Certificates = append(status.Certificates, cert)
	}

	return status
}

type acmeTransport struct {
	next       http.RoundTripper
	journal    *journal
	orders     sync.Map
	challenges sync.Map
	seen       sync.Map
}

type order struct {
	Finalize string `json:"finalize"`
}

func (t *acmeTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	response, err := t.next.RoundTrip(request)
	if err != nil || !strings.Contains(response.Header.Get("Content-Type"), "json") {
		return response, err
	}

	data, err := io.ReadAll(response.Body)
	_ = response.Body.Close()
	if err != nil {
		return nil, err
	}

	if response.StatusCode/100 == 2 {
		t.locate(request, response, data)
		t.record(request.URL.String(), data)
		data = onlyHTTP01(data)
	} else {
		t.problem(data)
	}

	response.Body = io.NopCloser(bytes.NewReader(data))
	response.ContentLength = int64(len(data))
	response.Header.Del("Content-Length")
	return response, nil
}

func (t *acmeTransport) locate(request *http.Request, response *http.Response, data []byte) {
	if url, found := t.orders.Load(request.URL.String()); found && response.Header.Get("Location") == "" {
		response.Header.Set("Location", url.(string))
	}

	var o order
	if err := json.Unmarshal(data, &o); err != nil || o.Finalize == "" {
		return
	}

	url := response.Header.Get("Location")
	if url == "" {
		url = request.URL.String()
	}

	if url != o.Finalize {
		t.orders.Store(o.Finalize, url)
	}
}

type challenge struct {
	Type   string   `json:"type"`
	URL    string   `json:"url"`
	Status string   `json:"status"`
	Error  *problem `json:"error"`
}

type identifier struct {
	Value string `json:"value"`
}

type problem struct {
	Type   string `json:"type"`
	Detail string `json:"detail"`
}

type resource struct {
	challenge
	Identifier  *identifier  `json:"identifier"`
	Identifiers []identifier `json:"identifiers"`
	Challenges  []challenge  `json:"challenges"`
	Finalize    string       `json:"finalize"`
}

func (p *problem) String() string {
	if p.Detail == "" {
		return p.Type
	}

	return p.Detail
}

func (t *acmeTransport) problem(data []byte) {
	var p problem
	if err := json.Unmarshal(data, &p); err != nil || p.Type == "" || strings.HasSuffix(p.Type, ":badNonce") {
		return
	}

	t.journal.error("", "ca refused the request: "+p.String())
}

func (t *acmeTransport) record(url string, data []byte) {
	var r resource
	if err := json.Unmarshal(data, &r); err != nil {
		return
	}

	switch {
	case r.Identifier != nil:
		t.recordAuthorization(url, r)
	case r.Finalize != "":
		t.recordOrder(r)
	case r.Type != "":
		t.recordChallenge(url, r.challenge)
	}
}

func (t *acmeTransport) once(key string) bool {
	_, seen := t.seen.LoadOrStore(key, true)
	return !seen
}

func (t *acmeTransport) recordAuthorization(url string, r resource) {
	domain := r.Identifier.Value
	for _, c := range r.Challenges {
		t.challenges.Store(c.URL, domain)
		if c.Error != nil && t.once(c.URL+" error") {
			t.journal.error(domain, c.Type+" challenge failed: "+c.Error.String())
		}
	}

	if (r.Status == "valid" || r.Status == "invalid") && t.once(url+" "+r.Status) {
		t.journal.add(levelFor(r.Status), domain, "authorization "+r.Status)
	}
}

func (t *acmeTransport) recordChallenge(url string, c challenge) {
	domain, _ := t.challenges.Load(url)
	name, _ := domain.(string)
	if c.Error != nil && t.once(url+" error") {
		t.journal.error(name, c.Type+" challenge failed: "+c.Error.String())
		return
	}

	if t.once(url + " " + c.Status) {
		t.journal.add(levelFor(c.Status), name, c.Type+" challenge "+c.Status)
	}
}

func (t *acmeTransport) recordOrder(r resource) {
	names := make([]string, 0, len(r.Identifiers))
	for _, id := range r.Identifiers {
		names = append(names, id.Value)
	}

	domain := strings.Join(names, ", ")
	if r.Status != "" && t.once(r.Finalize+" "+r.Status) {
		t.journal.add(levelFor(r.Status), domain, "order "+r.Status)
	}
}

func levelFor(status string) zerolog.Level {
	if status == "invalid" {
		return zerolog.ErrorLevel
	}

	return zerolog.InfoLevel
}

func onlyHTTP01(data []byte) []byte {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil || fields["identifier"] == nil || fields["challenges"] == nil {
		return data
	}

	var challenges []json.RawMessage
	if err := json.Unmarshal(fields["challenges"], &challenges); err != nil {
		return data
	}

	kept := []json.RawMessage{}
	for _, raw := range challenges {
		var c challenge
		if err := json.Unmarshal(raw, &c); err == nil && c.Type == "http-01" {
			kept = append(kept, raw)
		}
	}

	fields["challenges"], _ = json.Marshal(kept)
	filtered, err := json.Marshal(fields)
	if err != nil {
		return data
	}

	return filtered
}
