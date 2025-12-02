# JWT Token Validation Guide

## What You Need

**Only the public key URL:** `http://localhost:8012/.well-known/jwks.json`

No credentials. No service account. No secrets. The public key is... public.

---

## How It Works

```
User's request arrives with: Authorization: Bearer <token>
                                      ↓
                         Token is SELF-CONTAINED:
                         - user_id, org_id, roles, email, verified, expiration
                                      ↓
                    Verify signature with public key (fetched once, cached)
                                      ↓
                         If valid → trust the claims inside
```

---

## Python - Copy This

```python
import jwt
from jwt import PyJWKClient
from fastapi import Depends, HTTPException
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials

jwks_client = PyJWKClient("http://localhost:8012/.well-known/jwks.json", cache_keys=True)
security = HTTPBearer()

async def get_current_user(cred: HTTPAuthorizationCredentials = Depends(security)) -> dict:
    try:
        key = jwks_client.get_signing_key_from_jwt(cred.credentials)
        payload = jwt.decode(cred.credentials, key.key, algorithms=["RS256"], issuer="https://idp.example.com")
        return {
            "user_id": payload["sub"],
            "org_id": payload.get("org_id"),
            "roles": payload.get("roles", []),
        }
    except jwt.ExpiredSignatureError:
        raise HTTPException(401, "Token expired")
    except jwt.PyJWTError:
        raise HTTPException(401, "Invalid token")
```

**Install:** `pip install pyjwt[crypto]`

---

## What's In The Token

| Claim | Example |
|-------|---------|
| `sub` | `"550e8400-e29b-41d4-a716-446655440000"` (user_id) |
| `org_id` | `"660e8400-..."` or `null` |
| `roles` | `["user"]` or `["user", "admin"]` |
| `email` | `"user@example.com"` |
| `verified` | `true` |
| `exp` | `1699999999` (expiration timestamp) |

---

## Roles

| Role | Meaning |
|------|---------|
| `user` | Standard user |
| `admin` | Organization admin |
| `moderator` | Content moderator |
| `service` | Machine-to-machine |

---

## Docker

Use `http://auth-service-app-1:8000/.well-known/jwks.json` inside Docker network.

---

## Service-to-Service (M2M)

If your service needs to CALL auth-service (not just validate tokens), use:

```bash
# Create service account (one-time)
python scripts/create_service_account.py "my-service" read:users write:users

# Get token
POST /api/v1/auth/token
{
  "grant_type": "client_credentials",
  "client_id": "service_xxx",
  "client_secret": "xxx"
}
```

But for just validating incoming user tokens → you only need the public key URL.
