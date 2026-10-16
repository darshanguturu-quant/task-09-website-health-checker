"""Centralized configuration, SLAs, timeouts, and scoring thresholds."""

from __future__ import annotations

from pydantic import BaseModel, Field


class TimeoutConfig(BaseModel):
    """Execution time budgets per tier to guarantee bounded latency."""
    dns_timeout: float = Field(default=3.0, description="DNS resolution timeout in seconds")
    http_connect_timeout: float = Field(default=3.0, description="TCP socket connection timeout in seconds")
    http_total_timeout: float = Field(default=6.0, description="Total HTTP request duration timeout in seconds")
    tls_timeout: float = Field(default=4.0, description="TLS handshake timeout in seconds")
    browser_navigation_timeout: float = Field(default=8.0, description="Playwright page load/idle timeout in seconds")
    claude_cli_timeout: float = Field(default=15.0, description="Claude CLI reasoning timeout in seconds")


class ScoringWeights(BaseModel):
    """Weight distribution across 4 core operational health dimensions."""
    reachability: float = Field(default=0.30, description="Network reachability & HTTP status weight")
    security: float = Field(default=0.25, description="SSL/TLS validity & security headers weight")
    performance: float = Field(default=0.20, description="TTFB & response latency weight")
    client_integrity: float = Field(default=0.25, description="Client-side DOM & console integrity weight")


class ThresholdConfig(BaseModel):
    """Operational boundaries for status classification."""
    ttfb_healthy_ms: float = Field(default=500.0, description="Healthy TTFB boundary in ms")
    ttfb_degraded_ms: float = Field(default=1500.0, description="Degraded TTFB boundary in ms")
    ttfb_critical_ms: float = Field(default=3000.0, description="Critical TTFB boundary in ms")
    ssl_expiry_warning_days: int = Field(default=30, description="Days before SSL expiration to issue warning")
    ssl_expiry_critical_days: int = Field(default=7, description="Days before SSL expiration to issue critical alert")
    health_score_healthy: float = Field(default=90.0, description="Minimum score for HEALTHY tier")
    health_score_degraded: float = Field(default=70.0, description="Minimum score for DEGRADED tier")
    max_redirect_hops: int = Field(default=5, description="Maximum allowed HTTP redirect hops")


class Settings(BaseModel):
    """Master application settings."""
    app_name: str = "AIntropy Website Health Checker"
    version: str = "1.0.0"
    user_agent: str = "AIntropy-HealthChecker/1.0 (+https://aintropy.ai)"
    default_output_dir: str = "reports"
    claude_executable: str = "claude"
    allow_local_testing: bool = False
    
    timeouts: TimeoutConfig = Field(default_factory=TimeoutConfig)
    weights: ScoringWeights = Field(default_factory=ScoringWeights)
    thresholds: ThresholdConfig = Field(default_factory=ThresholdConfig)


# Global default settings instance
default_settings = Settings()
settings = default_settings
