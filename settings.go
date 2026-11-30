package certs

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
	"syscall"
)

const LetsEncryptDirectory = "https://acme-v02.api.letsencrypt.org/directory"

const defaultChallengeAddr = ":80"

var domainPattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)

type Settings struct {
	CertFile string
	KeyFile  string
	ACME     *ACME
}

type Control func(network, address string, conn syscall.RawConn) error

type ACME struct {
	Directory         string
	Email             string
	Domains           []string
	ChallengeAddr     string
	CAFile            string
	EABKID            string
	EABKey            string
	DialControl       Control
	ChallengeControls []Control
}

func (s Settings) Mode() string {
	switch {
	case s.ACME != nil:
		return "acme"
	case s.CertFile != "":
		return "file"
	default:
		return "self-signed"
	}
}

func (s Settings) Validate() error {
	var problems []error
	if (s.CertFile == "") != (s.KeyFile == "") {
		problems = append(problems, errors.New("certificate and key must be set together"))
	}

	if s.ACME != nil && s.CertFile != "" {
		problems = append(problems, errors.New("set either a certificate and key or acme, not both"))
	}

	if s.ACME != nil {
		problems = append(problems, s.ACME.validate()...)
	}

	return errors.Join(problems...)
}

func (a *ACME) validate() []error {
	var problems []error
	if len(a.Domains) == 0 {
		problems = append(problems, errors.New("acme: domains is required"))
	}

	seen := map[string]bool{}
	for _, domain := range a.NormalizedDomains() {
		if !domainPattern.MatchString(domain) {
			problems = append(problems, fmt.Errorf("acme: %q must be a fully qualified domain name", domain))
		}

		if seen[domain] {
			problems = append(problems, fmt.Errorf("acme: %q is duplicated", domain))
		}

		seen[domain] = true
	}

	if a.Directory != "" && !strings.HasPrefix(a.Directory, "https://") {
		problems = append(problems, errors.New("acme: directory must be an https URL"))
	}

	if a.ChallengeAddr != "" && !validListenAddr(a.ChallengeAddr) {
		problems = append(problems, fmt.Errorf("acme: challenge address %q must be host:port", a.ChallengeAddr))
	}

	if (a.EABKID == "") != (a.EABKey == "") {
		problems = append(problems, errors.New("acme: eab_kid and eab_key must be set together"))
	}

	if _, err := a.eabKey(); a.EABKey != "" && err != nil {
		problems = append(problems, errors.New("acme: eab_key must be base64url encoded"))
	}

	return problems
}

func validListenAddr(addr string) bool {
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}

	number, err := strconv.Atoi(port)
	return err == nil && number > 0 && number < 65536
}

func (a *ACME) eabKey() ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(strings.TrimRight(a.EABKey, "="))
}

func (a *ACME) DirectoryURL() string {
	if a.Directory == "" {
		return LetsEncryptDirectory
	}

	return a.Directory
}

func (a *ACME) ListenAddr() string {
	if a.ChallengeAddr == "" {
		return defaultChallengeAddr
	}

	return a.ChallengeAddr
}

func (a *ACME) NormalizedDomains() []string {
	domains := make([]string, 0, len(a.Domains))
	for _, domain := range a.Domains {
		domains = append(domains, NormalizeDomain(domain))
	}

	return domains
}

func NormalizeDomain(domain string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
}
