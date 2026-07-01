# Security Policy

## Reporting a vulnerability

If you discover a security issue, please **do not open a public issue**.
Instead, report it privately via [GitHub Security Advisories](https://github.com/rbrinkke/auth-service/security/advisories/new)
so it can be triaged and fixed before disclosure.

## Security posture

This service is built security-first. Notable controls:

- **RS256 JWTs** signed by a private key that never leaves the service; consumers
  verify via the public JWKS endpoint.
- **Argon2** password hashing with tuned cost parameters.
- **PII encryption at rest** (Fernet) with an HMAC blind index for lookups.
- **TOTP MFA** with constant-time code comparison.
- **Refresh-token rotation** with reuse detection and family revocation.
- **Account lockout, rate limiting and full audit logging** on sensitive actions.
- **Fail-closed configuration** — the app will not start without its encryption keys.

## Handling secrets

Never commit a real `.env` file or private key. `.env` and `keys/` are
git-ignored. The values in `.env.example` and `docker-compose.yml` are
non-production placeholders intended for local development only.
