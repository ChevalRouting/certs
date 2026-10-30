# certs

Go package that supplies the TLS certificate of an HTTPS server, used by the
Routier web UI. A `Settings` value selects one of three modes:

- **self-signed**: `EnsureSelfSigned` creates a certificate and key on first
  start and keeps them.
- **file**: `CertFile` and `KeyFile` point at an existing certificate and key.
- **acme**: certificates for `ACME.Domains` come from an ACME directory through
  HTTP-01, with optional external account binding (`EABKID`, `EABKey`) and a
  private CA (`CAFile`). Challenges are answered on `ChallengeAddr`, port 80 by
  default.

`New` builds a `Provider` from `Options` and `Settings`. Serve with
`Provider.TLSConfig`, call `Start` to begin issuance and renewal, `Apply` to
switch settings at runtime and `Renew` to force a renewal. `Status` reports
each certificate and the recent issuance journal. Certificates and account
keys live under `Options.Dir`; the fallback certificate is served until the
first issuance succeeds, and failed attempts are retried every
`RetryInterval`, 15 minutes by default.

## Development

```bash
go test ./...
```

Code follows the [Routier code style](https://github.com/ChevalRouting/routier/blob/main/docs/code-style.md).

## License

MIT
