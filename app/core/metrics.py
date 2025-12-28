"""
Auth-Service Prometheus Metrics Module
======================================
Best-in-class metrics for AI-driven monitoring.

This module defines all custom Prometheus metrics for the auth-service,
organized by category for maximum observability and actionable insights.

Categories:
1. Auth Business Metrics - Login/signup outcomes with failure reasons
2. Token Operations - Issue/refresh/revoke lifecycle tracking
3. MFA Metrics - TOTP verification and session tracking
4. Email Verification - Verification flow tracking
5. Security Events - Lockouts, bans, failed attempts
6. Rate Limiting - Per-endpoint rate limit tracking
7. Dependency Health - PostgreSQL/Redis real-time status
8. Database Performance - Query latency and connection pool stats

Usage:
    from app.core.metrics import auth_login_total, track_db_query

    # Increment counter
    auth_login_total.labels(result='success', reason='-', org_context='true').inc()

    # Track DB query
    async with track_db_query('select', 'users'):
        await db.execute(stmt)
"""

import time
import contextlib
from typing import Optional, Callable
from functools import wraps

from prometheus_client import Counter, Gauge, Histogram, Info

# =============================================================================
# 1. AUTH BUSINESS METRICS
# =============================================================================

auth_login_total = Counter(
    'auth_login_total',
    'Total login attempts with outcome and reason',
    ['result', 'reason', 'org_context']
)
"""
Labels:
    result: 'success' | 'failure' | 'mfa_required'
    reason: '-' (success) | 'invalid_password' | 'user_not_found' | 'account_locked' |
            'user_banned' | 'user_not_verified' | 'user_not_verified_expired'
    org_context: 'true' | 'false' (whether login included organization context)
"""

auth_signup_total = Counter(
    'auth_signup_total',
    'Total signup attempts with outcome',
    ['result', 'reason']
)
"""
Labels:
    result: 'success' | 'failure'
    reason: '-' (success) | 'email_exists' | 'org_not_found' | 'validation_error'
"""

auth_password_reset_total = Counter(
    'auth_password_reset_total',
    'Password reset operations by stage',
    ['stage', 'result']
)
"""
Labels:
    stage: 'requested' | 'code_verified' | 'completed'
    result: 'success' | 'failure'
"""

# =============================================================================
# 2. TOKEN OPERATIONS
# =============================================================================

auth_token_operations_total = Counter(
    'auth_token_operations_total',
    'Token lifecycle operations',
    ['operation', 'result', 'reason']
)
"""
Labels:
    operation: 'issue' | 'refresh' | 'revoke'
    result: 'success' | 'failure'
    reason: '-' | 'expired' | 'invalid' | 'reused' | 'logout' | 'logout_all' | 'password_reset'
"""

auth_token_issued_total = Counter(
    'auth_token_issued_total',
    'Tokens issued by type and method',
    ['token_type', 'method']
)
"""
Labels:
    token_type: 'access' | 'refresh'
    method: 'login' | 'refresh' | 'signup' | 'mfa' | 'service_account'
"""

# =============================================================================
# 3. MFA METRICS
# =============================================================================

auth_mfa_total = Counter(
    'auth_mfa_total',
    'MFA operations and outcomes',
    ['operation', 'result']
)
"""
Labels:
    operation: 'session_created' | 'verify_attempt' | 'verify_success' | 'verify_failure'
    result: 'success' | 'failure' | 'rate_limited' | 'expired' | 'invalid_code' | 'invalid_state'
"""

auth_mfa_rate_limit_exceeded_total = Counter(
    'auth_mfa_rate_limit_exceeded_total',
    'MFA verification attempts blocked by rate limiting'
)

# =============================================================================
# 4. EMAIL VERIFICATION
# =============================================================================

auth_email_verification_total = Counter(
    'auth_email_verification_total',
    'Email verification operations',
    ['operation', 'method', 'result']
)
"""
Labels:
    operation: 'sent' | 'verified' | 'resent'
    method: 'code' | 'link'
    result: 'success' | 'failure' | 'expired' | 'invalid'
"""

auth_soft_onboarding_login_total = Counter(
    'auth_soft_onboarding_login_total',
    'Logins by unverified users during soft onboarding',
    ['status']
)
"""
Labels:
    status: 'within_grace' | 'expired_grace'
"""

# =============================================================================
# 5. SECURITY EVENTS
# =============================================================================

auth_security_events_total = Counter(
    'auth_security_events_total',
    'Security-related account events',
    ['event_type']
)
"""
Labels:
    event_type: 'lockout' | 'unlock' | 'ban' | 'unban' | 'failed_attempt' |
                'token_reuse_detected' | 'suspicious_activity'
"""

auth_failed_login_attempts_total = Counter(
    'auth_failed_login_attempts_total',
    'Failed login attempts by reason (detailed tracking)',
    ['reason']
)
"""
Labels:
    reason: 'invalid_password' | 'user_not_found' | 'account_locked' | 'user_banned' |
            'user_not_verified' | 'user_not_verified_expired'
"""

# =============================================================================
# 6. RATE LIMITING
# =============================================================================

auth_rate_limit_total = Counter(
    'auth_rate_limit_total',
    'Rate limit events by endpoint',
    ['endpoint', 'result']
)
"""
Labels:
    endpoint: 'login' | 'signup' | 'refresh' | 'forgot_password' | 'verify_email' |
              'resend_verification' | 'mfa' | 'service_token'
    result: 'allowed' | 'blocked'
"""

# =============================================================================
# 7. DEPENDENCY HEALTH
# =============================================================================

auth_dependency_up = Gauge(
    'auth_dependency_up',
    'Dependency health status (1=up, 0=down)',
    ['name']
)
"""
Labels:
    name: 'postgresql' | 'redis' | 'activity_db'
"""

auth_dependency_check_latency_seconds = Histogram(
    'auth_dependency_check_latency_seconds',
    'Time to perform dependency health check',
    ['name'],
    buckets=[.001, .005, .01, .025, .05, .075, .1, .25, .5, .75, 1.0, 2.5]
)
"""
Labels:
    name: 'postgresql' | 'redis' | 'activity_db'
"""

auth_dependency_last_check_timestamp = Gauge(
    'auth_dependency_last_check_timestamp',
    'Unix timestamp of last successful health check',
    ['name']
)
"""
Labels:
    name: 'postgresql' | 'redis' | 'activity_db'
"""

# =============================================================================
# 8. DATABASE PERFORMANCE
# =============================================================================

auth_db_query_duration_seconds = Histogram(
    'auth_db_query_duration_seconds',
    'Database query duration by type and table',
    ['query_type', 'table'],
    buckets=[.001, .005, .01, .025, .05, .075, .1, .25, .5, .75, 1.0, 2.5, 5.0]
)
"""
Labels:
    query_type: 'select' | 'insert' | 'update' | 'delete'
    table: 'users' | 'refresh_tokens' | 'audit_logs' | 'email_verification_codes' |
           'password_reset_codes' | 'organizations' | 'organization_members' | 'service_accounts'
"""

auth_db_query_total = Counter(
    'auth_db_query_total',
    'Total database queries by type, table, and result',
    ['query_type', 'table', 'result']
)
"""
Labels:
    query_type: 'select' | 'insert' | 'update' | 'delete'
    table: (see above)
    result: 'success' | 'error'
"""

auth_db_pool_size = Gauge(
    'auth_db_pool_size',
    'Database connection pool configured size',
    ['database']
)
"""
Labels:
    database: 'idp_db' | 'activity_db'
"""

auth_db_pool_checked_in = Gauge(
    'auth_db_pool_checked_in',
    'Database connections currently available (checked in)',
    ['database']
)

auth_db_pool_checked_out = Gauge(
    'auth_db_pool_checked_out',
    'Database connections currently in use (checked out)',
    ['database']
)

auth_db_pool_overflow = Gauge(
    'auth_db_pool_overflow',
    'Current overflow connections beyond pool size',
    ['database']
)

auth_db_pool_invalid = Gauge(
    'auth_db_pool_invalid',
    'Number of invalid/disposed connections',
    ['database']
)

# =============================================================================
# 9. SERVICE INFO
# =============================================================================

auth_service_info = Info(
    'auth_service',
    'Auth service version and configuration info'
)

# =============================================================================
# HELPER FUNCTIONS
# =============================================================================

@contextlib.asynccontextmanager
async def track_db_query(query_type: str, table: str):
    """
    Async context manager to track database query duration and result.

    Usage:
        async with track_db_query('select', 'users'):
            result = await db.execute(stmt)

    Args:
        query_type: Type of query ('select', 'insert', 'update', 'delete')
        table: Target table name
    """
    start = time.perf_counter()
    result = 'success'
    try:
        yield
    except Exception:
        result = 'error'
        raise
    finally:
        duration = time.perf_counter() - start
        auth_db_query_duration_seconds.labels(
            query_type=query_type,
            table=table
        ).observe(duration)
        auth_db_query_total.labels(
            query_type=query_type,
            table=table,
            result=result
        ).inc()


def track_db_query_sync(query_type: str, table: str):
    """
    Decorator for tracking database query duration (sync version).

    Usage:
        @track_db_query_sync('select', 'users')
        def get_user():
            ...
    """
    def decorator(func: Callable):
        @wraps(func)
        def wrapper(*args, **kwargs):
            start = time.perf_counter()
            result = 'success'
            try:
                return func(*args, **kwargs)
            except Exception:
                result = 'error'
                raise
            finally:
                duration = time.perf_counter() - start
                auth_db_query_duration_seconds.labels(
                    query_type=query_type,
                    table=table
                ).observe(duration)
                auth_db_query_total.labels(
                    query_type=query_type,
                    table=table,
                    result=result
                ).inc()
        return wrapper
    return decorator


def collect_pool_metrics(engine, database_name: str):
    """
    Collect SQLAlchemy connection pool metrics.

    Args:
        engine: SQLAlchemy async engine
        database_name: Name for labeling ('idp_db' or 'activity_db')
    """
    pool = engine.pool
    auth_db_pool_size.labels(database=database_name).set(pool.size())
    auth_db_pool_checked_in.labels(database=database_name).set(pool.checkedin())
    auth_db_pool_checked_out.labels(database=database_name).set(pool.checkedout())
    auth_db_pool_overflow.labels(database=database_name).set(pool.overflow())
    auth_db_pool_invalid.labels(database=database_name).set(pool.invalidatedcount())


def init_metrics():
    """
    Initialize metrics with default values.
    Call this during application startup.
    """
    # Initialize dependency gauges to 0 (unknown state)
    for dep in ['postgresql', 'redis', 'activity_db']:
        auth_dependency_up.labels(name=dep).set(0)
        auth_dependency_last_check_timestamp.labels(name=dep).set(0)

    # Initialize pool metrics to 0
    for db in ['idp_db', 'activity_db']:
        auth_db_pool_size.labels(database=db).set(0)
        auth_db_pool_checked_in.labels(database=db).set(0)
        auth_db_pool_checked_out.labels(database=db).set(0)
        auth_db_pool_overflow.labels(database=db).set(0)
        auth_db_pool_invalid.labels(database=db).set(0)

    # Set service info
    auth_service_info.info({
        'version': '1.0.0',
        'service': 'auth-service',
        'metrics_version': '2.0.0'
    })


# =============================================================================
# METRIC HELPER CLASSES
# =============================================================================

class LoginMetrics:
    """Helper class for login-related metrics."""

    @staticmethod
    def success(org_context: bool = False):
        """Record successful login."""
        auth_login_total.labels(
            result='success',
            reason='-',
            org_context=str(org_context).lower()
        ).inc()

    @staticmethod
    def failure(reason: str, org_context: bool = False):
        """Record failed login with reason."""
        auth_login_total.labels(
            result='failure',
            reason=reason,
            org_context=str(org_context).lower()
        ).inc()
        auth_failed_login_attempts_total.labels(reason=reason).inc()

    @staticmethod
    def mfa_required(org_context: bool = False):
        """Record login that requires MFA."""
        auth_login_total.labels(
            result='mfa_required',
            reason='-',
            org_context=str(org_context).lower()
        ).inc()


class TokenMetrics:
    """Helper class for token-related metrics."""

    @staticmethod
    def issued(method: str):
        """Record tokens issued."""
        auth_token_issued_total.labels(token_type='access', method=method).inc()
        auth_token_issued_total.labels(token_type='refresh', method=method).inc()
        auth_token_operations_total.labels(
            operation='issue',
            result='success',
            reason='-'
        ).inc()

    @staticmethod
    def refreshed():
        """Record successful token refresh."""
        auth_token_issued_total.labels(token_type='access', method='refresh').inc()
        auth_token_issued_total.labels(token_type='refresh', method='refresh').inc()
        auth_token_operations_total.labels(
            operation='refresh',
            result='success',
            reason='-'
        ).inc()

    @staticmethod
    def refresh_failed(reason: str):
        """Record failed token refresh."""
        auth_token_operations_total.labels(
            operation='refresh',
            result='failure',
            reason=reason
        ).inc()

    @staticmethod
    def revoked(reason: str):
        """Record token revocation."""
        auth_token_operations_total.labels(
            operation='revoke',
            result='success',
            reason=reason
        ).inc()


class MFAMetrics:
    """Helper class for MFA-related metrics."""

    @staticmethod
    def session_created():
        """Record MFA session creation."""
        auth_mfa_total.labels(operation='session_created', result='success').inc()

    @staticmethod
    def verify_attempt():
        """Record MFA verification attempt."""
        auth_mfa_total.labels(operation='verify_attempt', result='success').inc()

    @staticmethod
    def verify_success():
        """Record successful MFA verification."""
        auth_mfa_total.labels(operation='verify_success', result='success').inc()

    @staticmethod
    def verify_failure(reason: str):
        """Record failed MFA verification."""
        auth_mfa_total.labels(operation='verify_failure', result=reason).inc()

    @staticmethod
    def rate_limited():
        """Record MFA rate limit exceeded."""
        auth_mfa_total.labels(operation='verify_attempt', result='rate_limited').inc()
        auth_mfa_rate_limit_exceeded_total.inc()


class SignupMetrics:
    """Helper class for signup-related metrics."""

    @staticmethod
    def success():
        """Record successful signup."""
        auth_signup_total.labels(result='success', reason='-').inc()

    @staticmethod
    def failure(reason: str):
        """Record failed signup."""
        auth_signup_total.labels(result='failure', reason=reason).inc()


class EmailVerificationMetrics:
    """Helper class for email verification metrics."""

    @staticmethod
    def sent(method: str):
        """Record verification email sent."""
        auth_email_verification_total.labels(
            operation='sent',
            method=method,
            result='success'
        ).inc()

    @staticmethod
    def verified(method: str):
        """Record successful verification."""
        auth_email_verification_total.labels(
            operation='verified',
            method=method,
            result='success'
        ).inc()

    @staticmethod
    def verification_failed(method: str, reason: str):
        """Record failed verification."""
        auth_email_verification_total.labels(
            operation='verified',
            method=method,
            result=reason
        ).inc()

    @staticmethod
    def resent(method: str):
        """Record verification email resent."""
        auth_email_verification_total.labels(
            operation='resent',
            method=method,
            result='success'
        ).inc()


class SecurityMetrics:
    """Helper class for security event metrics."""

    @staticmethod
    def account_locked():
        """Record account lockout."""
        auth_security_events_total.labels(event_type='lockout').inc()

    @staticmethod
    def account_unlocked():
        """Record account unlock."""
        auth_security_events_total.labels(event_type='unlock').inc()

    @staticmethod
    def token_reuse_detected():
        """Record token reuse security event."""
        auth_security_events_total.labels(event_type='token_reuse_detected').inc()

    @staticmethod
    def failed_attempt():
        """Record generic failed attempt."""
        auth_security_events_total.labels(event_type='failed_attempt').inc()


class PasswordResetMetrics:
    """Helper class for password reset metrics."""

    @staticmethod
    def requested():
        """Record password reset request."""
        auth_password_reset_total.labels(stage='requested', result='success').inc()

    @staticmethod
    def code_verified():
        """Record password reset code verification."""
        auth_password_reset_total.labels(stage='code_verified', result='success').inc()

    @staticmethod
    def completed():
        """Record password reset completion."""
        auth_password_reset_total.labels(stage='completed', result='success').inc()

    @staticmethod
    def failed(stage: str):
        """Record password reset failure."""
        auth_password_reset_total.labels(stage=stage, result='failure').inc()
