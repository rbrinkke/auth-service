# Auth Service — Enterprise Identity Provider

[![CI](https://github.com/rbrinkke/auth-service/actions/workflows/ci.yml/badge.svg)](https://github.com/rbrinkke/auth-service/actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/)
[![Code style: black](https://img.shields.io/badge/code%20style-black-000000.svg)](https://github.com/psf/black)
[![Linter: ruff](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/astral-sh/ruff/main/assets/badge/v2.json)](https://github.com/astral-sh/ruff)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

A production-grade **Identity Provider (IdP)** microservice built with **FastAPI**.
It issues RS256 JWTs, protects accounts with TOTP-based MFA, encrypts personal data
at rest, and exposes a standards-compliant JWKS endpoint so other services can
verify tokens without ever contacting it.

> This service was extracted from a multi-tenant activity platform and published as
> a reference implementation of a modern, security-first Python authentication API.

---

## Highlights

- 🔐 **Asymmetric JWTs (RS256)** — tokens are signed with a private key and verified
  by any service using the public **JWKS** endpoint (`/.well-known/jwks.json`).
- 🔑 **Argon2 password hashing** with tuned memory/time cost parameters.
- 📱 **Multi-factor authentication** — a dependency-free RFC 6238 TOTP implementation
  (enrolment, QR provisioning URI, constant-time verification).
- 🛡️ **PII encryption at rest** — email addresses are stored **Fernet-encrypted**, with
  an **HMAC blind index** so they remain searchable without being readable.
- 🔄 **Refresh-token rotation with reuse detection** — a replayed refresh token
  triggers revocation of the entire token family (OWASP recommendation).
- 🚪 **Account lockout, rate limiting and audit logging** on every sensitive action.
- 🏢 **Multi-tenant** — users belong to organizations with per-org roles (RBAC).
- 🤖 **Service accounts** — OAuth2 client-credentials flow for machine-to-machine auth.
- 📊 **Observability** — Prometheus metrics, structured JSON logging and a rich
  `/health` endpoint with dependency checks.

---

## Architecture

```mermaid
flowchart LR
    Client[Client / Frontend] -->|"login, refresh, MFA"| API
    Service[Other microservices] -->|"verify JWT via JWKS"| API

    subgraph AuthService["Auth Service (FastAPI)"]
        API[API layer<br/>routers + deps] --> SVC[Service layer<br/>business logic]
        SVC --> SEC[Security core<br/>JWT · Argon2 · Fernet · TOTP]
        SVC --> DB[(PostgreSQL<br/>users · tokens · audit)]
        SVC --> REDIS[(Redis<br/>rate limits · MFA sessions)]
    end

    API --> METRICS[/metrics — Prometheus/]
    API --> JWKS[/.well-known/jwks.json/]
```

The codebase follows a clean, layered structure — HTTP concerns live in the API
layer, business rules in the service layer, and cryptography is isolated in a
single security core:

```
app/
├── api/            # FastAPI routers, dependencies (auth, RBAC)
│   └── v1/         # auth, users, admin, well-known (JWKS)
├── core/           # config, security (JWT/crypto/TOTP), redis, metrics, health
├── db/             # async SQLAlchemy engines & sessions
├── models/         # SQLAlchemy ORM models
├── schemas/        # Pydantic request/response models
├── services/       # auth, user, mfa, audit, email business logic
└── utils/          # rate limiter, logging
alembic/            # database migrations
tests/              # real integration tests (PostgreSQL + Redis, no mocks)
```

## Tech stack

| Concern            | Choice                                             |
| ------------------ | -------------------------------------------------- |
| Web framework      | FastAPI (ASGI)                                     |
| Database           | PostgreSQL via SQLAlchemy 2.0 (async) + Alembic    |
| Cache / ephemeral  | Redis (rate limiting, MFA session tokens)          |
| Tokens             | PyJWT (RS256), JWKS discovery                       |
| Password hashing   | Argon2 (passlib)                                   |
| Encryption         | `cryptography` (Fernet + HMAC blind index)         |
| Observability      | Prometheus, structured JSON logs                   |
| Tooling            | uv, Ruff, Black, mypy, pytest                      |

---

## Quickstart

The fastest way to run everything (API + PostgreSQL + Redis) is Docker Compose:

```bash
docker compose up --build
```

Then open the interactive API docs at **http://localhost:8000/docs**.
Migrations run automatically and the default organization is seeded, so you can
sign up and log in immediately.

### Running locally without Docker

```bash
# 1. Install dependencies (uv is recommended)
uv pip install -e ".[dev]"

# 2. Configure environment
cp .env.example .env
#    Generate the required keys:
python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"

# 3. Start PostgreSQL + Redis (or point .env at your own), then migrate
alembic upgrade head
python -m scripts.seed_default_org

# 4. Run the server
uvicorn app.main:app --reload --port 8000
```

---

## API overview

Full, always-current documentation is served at `/docs` (Swagger) and `/redoc`.

### Authentication — `/api/v1/auth`
| Method | Path                        | Description                                  |
| ------ | --------------------------- | -------------------------------------------- |
| POST   | `/signup`                   | Register a new user (auto-login on success)  |
| POST   | `/login`                    | Authenticate; returns tokens or an MFA challenge |
| POST   | `/mfa/verify`               | Complete login with a TOTP code              |
| POST   | `/refresh`                  | Rotate refresh token, issue new access token |
| POST   | `/logout`                   | Revoke a refresh token                       |
| POST   | `/logout/all`               | Revoke all sessions for the current user     |
| POST   | `/forgot-password`          | Start password recovery (enumeration-safe)   |
| POST   | `/password-reset/confirm`   | Reset password using an emailed code         |
| GET    | `/verify/{token}`           | Verify email via link                        |
| POST   | `/verify-email`             | Verify email via 6-digit code                |
| POST   | `/token`                    | OAuth2 client-credentials (service accounts) |

### Users — `/api/v1/users`
| Method | Path             | Description                             |
| ------ | ---------------- | --------------------------------------- |
| GET    | `/me`            | Current user profile                    |
| POST   | `/switch-org`    | Switch active organization context      |
| GET    | `/mfa/secret`    | Get a TOTP secret + provisioning URI    |
| POST   | `/mfa/enable`    | Enable MFA after verifying a code       |
| GET    | `/organizations` | List the user's organizations           |
| DELETE | `/me`            | Delete the current account              |

### Admin — `/api/v1/admin` (role-protected)
| Method | Path                      | Description                    |
| ------ | ------------------------- | ------------------------------ |
| GET    | `/users`                  | List users                     |
| POST   | `/users/{id}/ban`         | Ban a user                     |
| POST   | `/users/{id}/unban`       | Unban a user                   |
| GET    | `/audit-logs`             | Read the audit trail           |
| POST   | `/organizations`          | Create an organization         |

### Discovery & ops
| Method | Path                       | Description                          |
| ------ | -------------------------- | ------------------------------------ |
| GET    | `/.well-known/jwks.json`   | Public keys for JWT verification     |
| GET    | `/health`                  | Health + dependency status           |
| GET    | `/metrics`                 | Prometheus metrics                   |

---

## Security design notes

- **Emails are never stored in plaintext.** They are encrypted with Fernet, and a
  separate HMAC-SHA256 *blind index* column enables exact-match lookups without
  decryption — you can find a user by email without the database ever holding a
  readable address.
- **Access tokens are stateless and asymmetric.** Consumers verify signatures with
  the published public key (JWKS); the private key never leaves this service.
- **Refresh tokens are stored hashed**, rotated on every use, and a reused token
  invalidates the whole family.
- **No insecure defaults.** The app refuses to start without its encryption keys,
  rather than silently falling back to a weak default.

See [`SECURITY.md`](SECURITY.md) for the vulnerability disclosure policy.

---

## Testing

Tests are **real integration tests** — they run against a live PostgreSQL and Redis
with no mocking of the datastore, so they exercise the same code paths as
production (signup → login → refresh → MFA → admin).

```bash
# with PostgreSQL + Redis available and env vars set (see .github/workflows/ci.yml)
alembic upgrade head
pytest -q
```

Every push runs the full suite plus Ruff and Black in [GitHub Actions](.github/workflows/ci.yml).

## Development

```bash
ruff check .        # lint
black .             # format
mypy app            # type-check
pytest              # tests
```

## License

Released under the [MIT License](LICENSE).
