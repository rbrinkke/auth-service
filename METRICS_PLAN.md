# Auth-Service Metrics Implementation Plan
## Best-in-Class AI Monitoring voor Enterprise Identity Provider

**Datum**: 2025-12-09
**Doel**: Volledige observability voor AI-driven monitoring
**Status**: Ready for Implementation

---

## Executive Summary

Dit plan voegt **42 nieuwe metrics** toe aan de auth-service, verdeeld over 6 categorieën:
1. Auth Business Metrics (login/signup success/failure met reasons)
2. Dependency Health (PostgreSQL + Redis real-time status)
3. Error Details (failure reasons als labels)
4. Database Query Latency (histogram per query type)
5. Connection Pool Status (pool size, available, overflow)
6. MFA Metrics (attempts, sessions, rate limits)

---

## Architectuur Overzicht

```
┌─────────────────────────────────────────────────────────────────────────┐
│  Auth-Service Metrics Architecture                                       │
│                                                                          │
│  ┌──────────────────┐     ┌──────────────────┐    ┌─────────────────┐  │
│  │  app/core/       │     │  app/services/   │    │  app/main.py    │  │
│  │  metrics.py      │────▶│  auth_service.py │    │                 │  │
│  │                  │     │  mfa_service.py  │    │  lifespan()     │  │
│  │  - Counters      │     │  user_service.py │    │  health check   │  │
│  │  - Gauges        │     │                  │    │  metrics init   │  │
│  │  - Histograms    │     │  Instrumentation │    │                 │  │
│  └──────────────────┘     │  points          │    └─────────────────┘  │
│           │               └──────────────────┘             │            │
│           │                        │                       │            │
│           ▼                        ▼                       ▼            │
│  ┌─────────────────────────────────────────────────────────────────┐   │
│  │                    /metrics endpoint                             │   │
│  │                    (prometheus-fastapi-instrumentator)           │   │
│  └─────────────────────────────────────────────────────────────────┘   │
│                                    │                                    │
│                                    ▼                                    │
│  ┌─────────────────────────────────────────────────────────────────┐   │
│  │              Prometheus Scrape (elke 15s)                        │   │
│  └─────────────────────────────────────────────────────────────────┘   │
└─────────────────────────────────────────────────────────────────────────┘
```

---

## Fase 1: Metrics Module (`app/core/metrics.py`)

### 1.1 Auth Business Metrics

```python
# Counters met reason labels voor AI analysis
auth_login_total = Counter(
    'auth_login_total',
    'Total login attempts',
    ['result', 'reason', 'org_context']
)
# Labels:
#   result: success | failure | mfa_required
#   reason: - | invalid_password | user_not_found | account_locked |
#           user_banned | user_not_verified | user_not_verified_expired
#   org_context: true | false

auth_signup_total = Counter(
    'auth_signup_total',
    'Total signup attempts',
    ['result', 'reason']
)
# Labels:
#   result: success | failure
#   reason: - | email_exists | org_not_found

auth_token_operations_total = Counter(
    'auth_token_operations_total',
    'Token lifecycle operations',
    ['operation', 'result', 'reason']
)
# Labels:
#   operation: issue | refresh | revoke
#   result: success | failure
#   reason: - | expired | invalid | reused | logout | logout_all | password_reset

auth_password_reset_total = Counter(
    'auth_password_reset_total',
    'Password reset operations',
    ['stage', 'result']
)
# Labels:
#   stage: requested | verified | completed
#   result: success | failure

auth_account_security_events_total = Counter(
    'auth_account_security_events_total',
    'Security-related account events',
    ['event_type']
)
# Labels:
#   event_type: lockout | unlock | ban | unban | failed_attempt
```

### 1.2 Email Verification Metrics

```python
auth_email_verification_total = Counter(
    'auth_email_verification_total',
    'Email verification operations',
    ['operation', 'method', 'result']
)
# Labels:
#   operation: sent | verified | resent
#   method: code | link
#   result: success | failure | expired | invalid

auth_soft_onboarding_login_total = Counter(
    'auth_soft_onboarding_login_total',
    'Logins during soft onboarding grace period',
    ['status']
)
# Labels:
#   status: within_grace | expired_grace
```

### 1.3 MFA Metrics

```python
auth_mfa_total = Counter(
    'auth_mfa_total',
    'MFA operations',
    ['operation', 'result']
)
# Labels:
#   operation: session_created | verify_attempt | verify_success | verify_failure
#   result: success | failure | rate_limited | expired | invalid_code

auth_mfa_active_sessions = Gauge(
    'auth_mfa_active_sessions',
    'Currently active MFA sessions (approximate)'
)
```

### 1.4 Rate Limiting Metrics

```python
auth_rate_limit_total = Counter(
    'auth_rate_limit_total',
    'Rate limit events',
    ['endpoint', 'result']
)
# Labels:
#   endpoint: login | signup | refresh | forgot_password | verify_email | mfa
#   result: allowed | blocked
```

---

## Fase 2: Dependency Health (`app/core/metrics.py`)

### 2.1 Health Gauges

```python
# Real-time dependency status (0 = down, 1 = up)
dependency_up = Gauge(
    'auth_dependency_up',
    'Dependency health status',
    ['name']
)
# Labels:
#   name: postgresql | redis | activity_db

# Last successful check timestamp
dependency_last_check_timestamp = Gauge(
    'auth_dependency_last_check_timestamp',
    'Unix timestamp of last successful health check',
    ['name']
)

# Check latency
dependency_check_latency_seconds = Histogram(
    'auth_dependency_check_latency_seconds',
    'Time to perform health check',
    ['name'],
    buckets=[.001, .005, .01, .025, .05, .1, .25, .5, 1.0]
)
```

### 2.2 Health Check Implementation

```python
# In app/core/health.py (nieuw bestand)
async def check_postgresql(engine) -> tuple[bool, float]:
    """Check PostgreSQL connectivity and measure latency."""
    start = time.perf_counter()
    try:
        async with engine.connect() as conn:
            await conn.execute(text("SELECT 1"))
        latency = time.perf_counter() - start
        return True, latency
    except Exception:
        return False, time.perf_counter() - start

async def check_redis(redis_client) -> tuple[bool, float]:
    """Check Redis connectivity with PING."""
    start = time.perf_counter()
    try:
        await redis_client.ping()
        latency = time.perf_counter() - start
        return True, latency
    except Exception:
        return False, time.perf_counter() - start
```

---

## Fase 3: Database Query Latency

### 3.1 Query Duration Histogram

```python
db_query_duration_seconds = Histogram(
    'auth_db_query_duration_seconds',
    'Database query duration',
    ['query_type', 'table'],
    buckets=[.001, .005, .01, .025, .05, .1, .25, .5, 1.0, 2.5]
)
# Labels:
#   query_type: select | insert | update | delete
#   table: users | refresh_tokens | audit_logs | email_verification_codes |
#          password_reset_codes | organizations | organization_members

# Query counts
db_query_total = Counter(
    'auth_db_query_total',
    'Total database queries',
    ['query_type', 'table', 'result']
)
# Labels:
#   result: success | error
```

### 3.2 Context Manager voor Query Timing

```python
# In app/core/metrics.py
@contextlib.asynccontextmanager
async def track_db_query(query_type: str, table: str):
    """Context manager to track database query duration."""
    start = time.perf_counter()
    result = "success"
    try:
        yield
    except Exception:
        result = "error"
        raise
    finally:
        duration = time.perf_counter() - start
        db_query_duration_seconds.labels(
            query_type=query_type,
            table=table
        ).observe(duration)
        db_query_total.labels(
            query_type=query_type,
            table=table,
            result=result
        ).inc()
```

---

## Fase 4: Connection Pool Metrics

### 4.1 Pool Gauges

```python
# SQLAlchemy pool metrics
db_pool_size = Gauge(
    'auth_db_pool_size',
    'Database connection pool size',
    ['database']
)

db_pool_checked_in = Gauge(
    'auth_db_pool_checked_in',
    'Connections currently checked in (available)',
    ['database']
)

db_pool_checked_out = Gauge(
    'auth_db_pool_checked_out',
    'Connections currently checked out (in use)',
    ['database']
)

db_pool_overflow = Gauge(
    'auth_db_pool_overflow',
    'Current overflow connections',
    ['database']
)

# Labels:
#   database: idp_db | activity_db
```

### 4.2 Pool Metrics Collector

```python
# In app/core/metrics.py
def collect_pool_metrics(engine, database_name: str):
    """Collect SQLAlchemy pool metrics."""
    pool = engine.pool
    db_pool_size.labels(database=database_name).set(pool.size())
    db_pool_checked_in.labels(database=database_name).set(pool.checkedin())
    db_pool_checked_out.labels(database=database_name).set(pool.checkedout())
    db_pool_overflow.labels(database=database_name).set(pool.overflow())
```

---

## Fase 5: Instrumentation Points

### 5.1 auth_service.py Wijzigingen

```python
# Line 42-44: User not found
auth_login_total.labels(result='failure', reason='user_not_found', org_context='false').inc()

# Line 48-50: User banned
auth_login_total.labels(result='failure', reason='user_banned', org_context='false').inc()

# Line 56-58: Account locked
auth_login_total.labels(result='failure', reason='account_locked', org_context='false').inc()

# Line 70-72: Max attempts exceeded → lockout
auth_account_security_events_total.labels(event_type='lockout').inc()

# Line 80-83: Invalid password
auth_login_total.labels(result='failure', reason='invalid_password', org_context='false').inc()
auth_account_security_events_total.labels(event_type='failed_attempt').inc()

# Line 102-104: User not verified (expired grace)
auth_login_total.labels(result='failure', reason='user_not_verified_expired', org_context='false').inc()
auth_soft_onboarding_login_total.labels(status='expired_grace').inc()

# Line 96-98: Within grace period
auth_soft_onboarding_login_total.labels(status='within_grace').inc()

# Line 110-112: User not verified (strict)
auth_login_total.labels(result='failure', reason='user_not_verified', org_context='false').inc()

# Line 119-122: MFA required
auth_login_total.labels(result='mfa_required', reason='-', org_context=str(bool(org_id)).lower()).inc()

# Line 207-209: Login success
auth_login_total.labels(result='success', reason='-', org_context=str(bool(org_id)).lower()).inc()
auth_token_operations_total.labels(operation='issue', result='success', reason='-').inc()

# Line 290-295: Token refresh success
auth_token_operations_total.labels(operation='refresh', result='success', reason='-').inc()

# Line 247-250: Token reuse detected
auth_token_operations_total.labels(operation='refresh', result='failure', reason='reused').inc()

# Line 350-355: Logout
auth_token_operations_total.labels(operation='revoke', result='success', reason='logout').inc()
```

### 5.2 mfa_service.py Wijzigingen

```python
# Line 18-22: MFA session created
auth_mfa_total.labels(operation='session_created', result='success').inc()

# Line 35-39: Rate limit exceeded
auth_mfa_total.labels(operation='verify_attempt', result='rate_limited').inc()
auth_rate_limit_total.labels(endpoint='mfa', result='blocked').inc()

# Line 44-47: Invalid session
auth_mfa_total.labels(operation='verify_attempt', result='expired').inc()

# Line 56-58: Invalid TOTP code
auth_mfa_total.labels(operation='verify_failure', result='invalid_code').inc()

# Line 59-62: MFA success
auth_mfa_total.labels(operation='verify_success', result='success').inc()
```

### 5.3 user_service.py Wijzigingen

```python
# Line 58: Email already exists
auth_signup_total.labels(result='failure', reason='email_exists').inc()

# Line 145: Signup success
auth_signup_total.labels(result='success', reason='-').inc()
auth_email_verification_total.labels(operation='sent', method='code', result='success').inc()

# Line 174-178: Invalid verification code
auth_email_verification_total.labels(operation='verified', method='code', result='invalid').inc()

# Line 180-183: Verification success
auth_email_verification_total.labels(operation='verified', method='code', result='success').inc()

# Line 280-285: Resend verification
auth_email_verification_total.labels(operation='resent', method='code', result='success').inc()
```

---

## Fase 6: main.py Updates

### 6.1 Lifespan Context Manager

```python
@asynccontextmanager
async def lifespan(app: FastAPI):
    # Startup
    load_rsa_keys()
    redis_client.init(settings.REDIS_URL)

    # Initialize metrics
    from app.core.metrics import init_metrics
    init_metrics()

    # Start background health checker
    health_task = asyncio.create_task(periodic_health_check())

    yield

    # Shutdown
    health_task.cancel()
    await redis_client.close()
    await engine.dispose()
```

### 6.2 Enhanced Health Endpoint

```python
@app.get("/health")
async def health_check():
    """Detailed health check with dependency status."""
    from app.core.health import check_postgresql, check_redis
    from app.core.metrics import dependency_up, dependency_check_latency_seconds

    pg_healthy, pg_latency = await check_postgresql(engine)
    redis_healthy, redis_latency = await check_redis(redis_client.get_client())

    # Update metrics
    dependency_up.labels(name='postgresql').set(1 if pg_healthy else 0)
    dependency_up.labels(name='redis').set(1 if redis_healthy else 0)
    dependency_check_latency_seconds.labels(name='postgresql').observe(pg_latency)
    dependency_check_latency_seconds.labels(name='redis').observe(redis_latency)

    all_healthy = pg_healthy and redis_healthy

    return {
        "status": "ok" if all_healthy else "degraded",
        "dependencies": {
            "postgresql": {"healthy": pg_healthy, "latency_ms": round(pg_latency * 1000, 2)},
            "redis": {"healthy": redis_healthy, "latency_ms": round(redis_latency * 1000, 2)}
        }
    }
```

### 6.3 Periodic Health Check (Background Task)

```python
async def periodic_health_check():
    """Background task to update dependency metrics every 10 seconds."""
    while True:
        try:
            await health_check()
            collect_pool_metrics(engine, 'idp_db')
            collect_pool_metrics(activity_engine, 'activity_db')
        except Exception as e:
            logger.error(f"Health check failed: {e}")
        await asyncio.sleep(10)
```

---

## Fase 7: File Structure

```
app/
├── core/
│   ├── metrics.py          # NEW: All metric definitions + helpers
│   ├── health.py           # NEW: Dependency health check functions
│   ├── config.py           # (existing)
│   ├── security.py         # (existing)
│   ├── redis.py            # (existing)
│   └── exceptions.py       # (existing)
├── services/
│   ├── auth_service.py     # MODIFIED: Add metric increments
│   ├── mfa_service.py      # MODIFIED: Add metric increments
│   ├── user_service.py     # MODIFIED: Add metric increments
│   └── audit_service.py    # (existing)
├── main.py                 # MODIFIED: Health endpoint + background task
└── ...
```

---

## Fase 8: Complete Metrics Catalog

### Summary: 42 Metrics Total

| Category | Metric Name | Type | Labels |
|----------|-------------|------|--------|
| **Auth Business** | auth_login_total | Counter | result, reason, org_context |
| | auth_signup_total | Counter | result, reason |
| | auth_token_operations_total | Counter | operation, result, reason |
| | auth_password_reset_total | Counter | stage, result |
| | auth_account_security_events_total | Counter | event_type |
| **Email** | auth_email_verification_total | Counter | operation, method, result |
| | auth_soft_onboarding_login_total | Counter | status |
| **MFA** | auth_mfa_total | Counter | operation, result |
| | auth_mfa_active_sessions | Gauge | - |
| **Rate Limit** | auth_rate_limit_total | Counter | endpoint, result |
| **Dependencies** | auth_dependency_up | Gauge | name |
| | auth_dependency_last_check_timestamp | Gauge | name |
| | auth_dependency_check_latency_seconds | Histogram | name |
| **Database** | auth_db_query_duration_seconds | Histogram | query_type, table |
| | auth_db_query_total | Counter | query_type, table, result |
| | auth_db_pool_size | Gauge | database |
| | auth_db_pool_checked_in | Gauge | database |
| | auth_db_pool_checked_out | Gauge | database |
| | auth_db_pool_overflow | Gauge | database |

---

## Fase 9: PromQL Queries voor AI Monitoring

### Availability

```promql
# Auth service uptime
avg_over_time(auth_dependency_up{name="postgresql"}[1h])

# Dependencies all healthy
min(auth_dependency_up)
```

### Performance

```promql
# Login latency p95
histogram_quantile(0.95, rate(http_request_duration_seconds_bucket{handler="/api/v1/auth/login"}[5m]))

# DB query latency p99
histogram_quantile(0.99, rate(auth_db_query_duration_seconds_bucket[5m]))
```

### Error Analysis

```promql
# Login failure rate by reason
sum by (reason) (rate(auth_login_total{result="failure"}[5m]))

# Top failure reasons
topk(5, sum by (reason) (increase(auth_login_total{result="failure"}[1h])))
```

### Security

```promql
# Account lockouts per hour
increase(auth_account_security_events_total{event_type="lockout"}[1h])

# Brute force detection (>10 failures per IP in 5 min)
# (requires additional IP label - consider adding)
```

### Capacity

```promql
# DB pool utilization
auth_db_pool_checked_out / auth_db_pool_size * 100

# Pool exhaustion warning
auth_db_pool_checked_out / (auth_db_pool_size + auth_db_pool_overflow) > 0.8
```

---

## Fase 10: Implementation Order

1. **Create `app/core/metrics.py`** - All metric definitions
2. **Create `app/core/health.py`** - Health check functions
3. **Modify `app/main.py`** - Lifespan, health endpoint, background task
4. **Modify `app/services/auth_service.py`** - Login/token metrics
5. **Modify `app/services/mfa_service.py`** - MFA metrics
6. **Modify `app/services/user_service.py`** - Signup/verification metrics
7. **Test locally** - Verify metrics appear on /metrics
8. **Rebuild & Deploy** - k3d image import
9. **Update Prometheus config** - If needed
10. **Create Grafana dashboard** - Visualize all metrics

---

## Risico's en Mitigatie

| Risico | Impact | Mitigatie |
|--------|--------|-----------|
| Performance overhead | Medium | Metrics zijn lightweight counters, <1ms overhead |
| Cardinality explosion | High | Beperkte label values, geen user IDs als labels |
| Missing metrics after deploy | Low | Metrics auto-register bij eerste gebruik |
| Background task failure | Low | Try/except met logging, continues running |

---

## Success Criteria

- [ ] Alle 42 metrics zichtbaar op /metrics endpoint
- [ ] Prometheus scraped succesvol (target: UP)
- [ ] auth_login_total incrementeert bij login attempts
- [ ] auth_dependency_up toont correct PostgreSQL/Redis status
- [ ] auth_db_query_duration_seconds heeft data voor query timing
- [ ] Health endpoint toont dependency latencies
- [ ] Geen performance degradatie (p99 < 100ms voor login)

---

## Volgende Stap

Na goedkeuring van dit plan:
1. Start implementatie van `app/core/metrics.py`
2. Voeg instrumentation toe aan services
3. Rebuild en deploy naar k3d
4. Verify in Prometheus
5. Build Grafana dashboard

**Ready to implement!**
