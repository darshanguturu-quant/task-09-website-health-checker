"""Unit tests for system configuration and settings."""

from src.config import Settings, default_settings


def test_default_settings():
    assert default_settings.timeouts.dns_timeout == 3.0
    assert default_settings.timeouts.http_connect_timeout == 3.0
    assert default_settings.timeouts.browser_navigation_timeout == 8.0
    assert default_settings.timeouts.claude_cli_timeout == 15.0

    # Weights must sum to 1.0
    total_weights = (
        default_settings.weights.reachability
        + default_settings.weights.security
        + default_settings.weights.performance
        + default_settings.weights.client_integrity
    )
    assert abs(total_weights - 1.0) < 1e-6

    assert default_settings.thresholds.health_score_healthy == 90.0
    assert default_settings.thresholds.health_score_degraded == 70.0
    assert default_settings.thresholds.ssl_expiry_warning_days == 30
    assert default_settings.thresholds.ssl_expiry_critical_days == 7


def test_custom_settings_override():
    custom = Settings(allow_local_testing=True)
    assert custom.allow_local_testing is True
    assert custom.app_name == "AIntropy Website Health Checker"
