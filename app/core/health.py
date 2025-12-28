"""
Auth-Service Health Check Module
================================
Dependency health checks for PostgreSQL, Redis, and Activity DB.

This module provides async health check functions that:
1. Test connectivity to each dependency
2. Measure response latency
3. Update Prometheus metrics automatically

Usage:
    from app.core.health import check_all_dependencies, HealthStatus

    status = await check_all_dependencies(engine, activity_engine, redis_client)
    if not status.all_healthy:
        logger.warning(f"Degraded: {status.unhealthy_deps}")
"""

import time
import logging
from dataclasses import dataclass, field
from typing import Optional
from datetime import datetime, timezone

from sqlalchemy.ext.asyncio import AsyncEngine
from sqlalchemy import text
from redis.asyncio import Redis

from app.core.metrics import (
    auth_dependency_up,
    auth_dependency_check_latency_seconds,
    auth_dependency_last_check_timestamp,
    collect_pool_metrics
)

logger = logging.getLogger(__name__)


@dataclass
class DependencyHealth:
    """Health status for a single dependency."""
    name: str
    healthy: bool
    latency_ms: float
    error: Optional[str] = None
    checked_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


@dataclass
class HealthStatus:
    """Aggregated health status for all dependencies."""
    postgresql: DependencyHealth
    redis: DependencyHealth
    activity_db: DependencyHealth

    @property
    def all_healthy(self) -> bool:
        """Returns True if all dependencies are healthy."""
        return self.postgresql.healthy and self.redis.healthy and self.activity_db.healthy

    @property
    def unhealthy_deps(self) -> list[str]:
        """Returns list of unhealthy dependency names."""
        unhealthy = []
        if not self.postgresql.healthy:
            unhealthy.append('postgresql')
        if not self.redis.healthy:
            unhealthy.append('redis')
        if not self.activity_db.healthy:
            unhealthy.append('activity_db')
        return unhealthy

    @property
    def status(self) -> str:
        """Returns overall status string."""
        if self.all_healthy:
            return 'ok'
        elif any([self.postgresql.healthy, self.redis.healthy]):
            return 'degraded'
        return 'critical'

    def to_dict(self) -> dict:
        """Convert to dictionary for JSON response."""
        return {
            'status': self.status,
            'all_healthy': self.all_healthy,
            'dependencies': {
                'postgresql': {
                    'healthy': self.postgresql.healthy,
                    'latency_ms': round(self.postgresql.latency_ms, 2),
                    'error': self.postgresql.error
                },
                'redis': {
                    'healthy': self.redis.healthy,
                    'latency_ms': round(self.redis.latency_ms, 2),
                    'error': self.redis.error
                },
                'activity_db': {
                    'healthy': self.activity_db.healthy,
                    'latency_ms': round(self.activity_db.latency_ms, 2),
                    'error': self.activity_db.error
                }
            }
        }


async def check_postgresql(engine: AsyncEngine) -> DependencyHealth:
    """
    Check PostgreSQL connectivity and measure latency.

    Executes a simple SELECT 1 query to verify database is responsive.

    Args:
        engine: SQLAlchemy async engine for the IDP database

    Returns:
        DependencyHealth with status and latency
    """
    start = time.perf_counter()
    error = None
    healthy = False

    try:
        async with engine.connect() as conn:
            await conn.execute(text("SELECT 1"))
        healthy = True
    except Exception as e:
        error = str(e)[:200]  # Truncate long errors
        logger.error(f"PostgreSQL health check failed: {e}")

    latency = time.perf_counter() - start
    latency_ms = latency * 1000

    # Update Prometheus metrics
    auth_dependency_up.labels(name='postgresql').set(1 if healthy else 0)
    auth_dependency_check_latency_seconds.labels(name='postgresql').observe(latency)
    if healthy:
        auth_dependency_last_check_timestamp.labels(name='postgresql').set(time.time())

    return DependencyHealth(
        name='postgresql',
        healthy=healthy,
        latency_ms=latency_ms,
        error=error
    )


async def check_redis(redis_client: Redis) -> DependencyHealth:
    """
    Check Redis connectivity using PING command.

    Args:
        redis_client: Redis async client instance

    Returns:
        DependencyHealth with status and latency
    """
    start = time.perf_counter()
    error = None
    healthy = False

    try:
        result = await redis_client.ping()
        healthy = result is True or result == 'PONG'
    except Exception as e:
        error = str(e)[:200]
        logger.error(f"Redis health check failed: {e}")

    latency = time.perf_counter() - start
    latency_ms = latency * 1000

    # Update Prometheus metrics
    auth_dependency_up.labels(name='redis').set(1 if healthy else 0)
    auth_dependency_check_latency_seconds.labels(name='redis').observe(latency)
    if healthy:
        auth_dependency_last_check_timestamp.labels(name='redis').set(time.time())

    return DependencyHealth(
        name='redis',
        healthy=healthy,
        latency_ms=latency_ms,
        error=error
    )


async def check_activity_db(engine: AsyncEngine) -> DependencyHealth:
    """
    Check Activity database connectivity and measure latency.

    Args:
        engine: SQLAlchemy async engine for the Activity database

    Returns:
        DependencyHealth with status and latency
    """
    start = time.perf_counter()
    error = None
    healthy = False

    try:
        async with engine.connect() as conn:
            await conn.execute(text("SELECT 1"))
        healthy = True
    except Exception as e:
        error = str(e)[:200]
        logger.error(f"Activity DB health check failed: {e}")

    latency = time.perf_counter() - start
    latency_ms = latency * 1000

    # Update Prometheus metrics
    auth_dependency_up.labels(name='activity_db').set(1 if healthy else 0)
    auth_dependency_check_latency_seconds.labels(name='activity_db').observe(latency)
    if healthy:
        auth_dependency_last_check_timestamp.labels(name='activity_db').set(time.time())

    return DependencyHealth(
        name='activity_db',
        healthy=healthy,
        latency_ms=latency_ms,
        error=error
    )


async def check_all_dependencies(
    idp_engine: AsyncEngine,
    activity_engine: AsyncEngine,
    redis_client: Redis
) -> HealthStatus:
    """
    Check all dependencies and collect pool metrics.

    This is the main health check function that should be called
    periodically by the background task.

    Args:
        idp_engine: SQLAlchemy engine for IDP database
        activity_engine: SQLAlchemy engine for Activity database
        redis_client: Redis async client

    Returns:
        HealthStatus with all dependency statuses
    """
    # Run health checks
    pg_health = await check_postgresql(idp_engine)
    redis_health = await check_redis(redis_client)
    activity_health = await check_activity_db(activity_engine)

    # Collect pool metrics
    try:
        collect_pool_metrics(idp_engine, 'idp_db')
    except Exception as e:
        logger.warning(f"Failed to collect IDP pool metrics: {e}")

    try:
        collect_pool_metrics(activity_engine, 'activity_db')
    except Exception as e:
        logger.warning(f"Failed to collect Activity pool metrics: {e}")

    return HealthStatus(
        postgresql=pg_health,
        redis=redis_health,
        activity_db=activity_health
    )


async def quick_health_check(
    idp_engine: AsyncEngine,
    redis_client: Redis
) -> dict:
    """
    Quick health check for the /health endpoint.

    Only checks primary dependencies (PostgreSQL and Redis),
    not the activity database.

    Returns:
        Simple dict with status for JSON response
    """
    pg_health = await check_postgresql(idp_engine)
    redis_health = await check_redis(redis_client)

    all_healthy = pg_health.healthy and redis_health.healthy

    return {
        'status': 'ok' if all_healthy else 'degraded',
        'dependencies': {
            'postgresql': {
                'healthy': pg_health.healthy,
                'latency_ms': round(pg_health.latency_ms, 2)
            },
            'redis': {
                'healthy': redis_health.healthy,
                'latency_ms': round(redis_health.latency_ms, 2)
            }
        }
    }
