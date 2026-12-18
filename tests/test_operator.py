import importlib.util
import logging
import os
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest
from kubernetes.client.rest import ApiException

# Load operator/operator.py directly to avoid colliding with Python's built-in `operator` module
OPERATOR_PATH = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "..", "operator", "operator.py")
)
spec = importlib.util.spec_from_file_location("kubeguard_operator", OPERATOR_PATH)
op = importlib.util.module_from_spec(spec)
spec.loader.exec_module(op)


LOGGER = logging.getLogger("test-kubeguard")


def make_pod(name: str, mem_limit: str = "128Mi", waiting_reason: str | None = None, terminated_reason: str | None = None):
    cs = SimpleNamespace(
        state=SimpleNamespace(waiting=SimpleNamespace(reason=waiting_reason) if waiting_reason else None),
        last_state=SimpleNamespace(
            terminated=SimpleNamespace(reason=terminated_reason) if terminated_reason else None
        ),
    )
    container = SimpleNamespace(
        name="demo-app",
        resources=SimpleNamespace(limits={"memory": mem_limit, "cpu": "200m"}),
    )
    return SimpleNamespace(
        metadata=SimpleNamespace(name=name, deletion_timestamp=None),
        spec=SimpleNamespace(containers=[container]),
        status=SimpleNamespace(container_statuses=[cs]),
    )


def test_parse_finite_float_filters_nan_and_inf():
    assert op._parse_finite_float("0.42") == pytest.approx(0.42)
    assert op._parse_finite_float("NaN") is None
    assert op._parse_finite_float("Inf") is None
    assert op._parse_finite_float("-Inf") is None
    assert op._parse_finite_float("bad") is None


def test_build_conditions_preserves_last_transition_time():
    existing = [
        {"type": "Ready", "status": "True", "lastTransitionTime": "2026-12-01T00:00:00Z"},
        {"type": "CircuitOpen", "status": "False", "lastTransitionTime": "2026-12-01T00:00:00Z"},
    ]
    conds = op.build_conditions(
        existing_conditions=existing,
        phase="Healthy",
        message="All good",
        remediation_count=0,
        max_restarts=2,
        now_iso="2026-12-18T12:00:00Z",
    )
    by_type = {c["type"]: c for c in conds}
    assert by_type["Ready"]["lastTransitionTime"] == "2026-12-01T00:00:00Z"
    assert by_type["CircuitOpen"]["status"] == "False"


def test_predict_memory_oom_ignores_cold_start_and_stale_pods():
    active_pods = [make_pod("demo-app-live", mem_limit="128Mi")]
    limit_bytes = 128 * 1024 * 1024

    def fake_vector(promql, logger):
        if "predict_linear" in promql:
            return [
                # Cold-start pod at ~25% of limit (should be ignored)
                {"metric": {"pod": "demo-app-live"}, "value": [0, str(limit_bytes * 1.5)]},
                # Stale/deleted pod not in active_pods (should be ignored)
                {"metric": {"pod": "demo-app-ghost"}, "value": [0, str(limit_bytes * 2.0)]},
            ]
        return [
            {"metric": {"pod": "demo-app-live"}, "value": [0, str(limit_bytes * 0.25)]},
            {"metric": {"pod": "demo-app-ghost"}, "value": [0, str(limit_bytes * 0.80)]},
        ]

    with patch.object(op, "query_prometheus_vector", side_effect=fake_vector):
        at_risk = op.predict_memory_oom_by_pod("default", "demo-app", active_pods, 0.9, LOGGER)

    assert at_risk == []


def test_predict_memory_oom_flags_real_leak():
    active_pods = [make_pod("demo-app-leak", mem_limit="128Mi")]
    limit_bytes = 128 * 1024 * 1024

    def fake_vector(promql, logger):
        if "predict_linear" in promql:
            return [{"metric": {"pod": "demo-app-leak"}, "value": [0, str(limit_bytes * 1.05)]}]
        return [{"metric": {"pod": "demo-app-leak"}, "value": [0, str(limit_bytes * 0.65)]}]

    with patch.object(op, "query_prometheus_vector", side_effect=fake_vector):
        at_risk = op.predict_memory_oom_by_pod("default", "demo-app", active_pods, 0.9, LOGGER)

    assert len(at_risk) == 1
    assert at_risk[0][0] == "demo-app-leak"


def test_k8s_call_with_retry_retries_429_then_succeeds():
    fn = MagicMock(side_effect=[ApiException(status=429), ApiException(status=503), "ok"])
    with patch("time.sleep") as mock_sleep:
        result = op.k8s_call_with_retry(fn, logger=LOGGER, max_retries=3, base_backoff=0.1)

    assert result == "ok"
    assert fn.call_count == 3
    assert mock_sleep.call_count == 2


def test_k8s_call_with_retry_does_not_retry_403():
    fn = MagicMock(side_effect=ApiException(status=403))
    with pytest.raises(ApiException):
        op.k8s_call_with_retry(fn, logger=LOGGER, max_retries=3, base_backoff=0.1)
    assert fn.call_count == 1


def test_monitor_high_p95_triggers_scale_out_non_disruptive():
    spec = {
        "targetDeployment": "demo-app",
        "maxReplicas": 3,
        "p95LatencyThresholdMs": 200.0,
        "cooldownSeconds": 60,
        "maxRestartsPerHour": 2,
    }
    pods = [make_pod("demo-app-1"), make_pod("demo-app-2")]

    with (
        patch.object(op, "get_active_pods", return_value=pods),
        patch.object(op, "get_deployment_replica_count", return_value=2),
        patch.object(op, "detect_oom_or_crash", return_value=None),
        patch.object(op, "predict_memory_oom_by_pod", return_value=[]),
        patch.object(op, "get_5xx_error_rate", return_value=0.0),
        patch.object(op, "get_p95_latency_ms", return_value=450.0),
        patch.object(op, "get_cpu_throttle_by_pod", return_value={}),
        patch.object(op, "scale_out_deployment", return_value=(2, 3)) as mock_scale,
        patch.object(op, "update_policy_status") as mock_status,
    ):
        op.monitor_healing_policy("demo-app-policy", "default", spec, {}, LOGGER)

    mock_scale.assert_called_once()
    patch_body = mock_status.call_args.args[2]
    assert patch_body["lastTier"] == "Tier1a"
    assert patch_body["remediationCount"] == 0  # Non-disruptive


def test_monitor_high_5xx_triggers_rollout_and_trips_breaker():
    spec = {
        "targetDeployment": "demo-app",
        "errorRateThreshold": 0.20,
        "cooldownSeconds": 60,
        "maxRestartsPerHour": 2,
    }
    pods = [make_pod("demo-app-1"), make_pod("demo-app-2")]
    # Already has 1 recent disruptive remediation
    status = {"remediationTimestamps": [op.time.time() - 120]}

    with (
        patch.object(op, "get_active_pods", return_value=pods),
        patch.object(op, "get_deployment_replica_count", return_value=2),
        patch.object(op, "detect_oom_or_crash", return_value=None),
        patch.object(op, "predict_memory_oom_by_pod", return_value=[]),
        patch.object(op, "get_5xx_error_rate", return_value=0.65),
        patch.object(op, "get_p95_latency_ms", return_value=50.0),
        patch.object(op, "get_cpu_throttle_by_pod", return_value={}),
        patch.object(op, "safe_capture_forensics", return_value="forensics/test.log"),
        patch.object(op, "trigger_rollout_restart") as mock_restart,
        patch.object(op, "update_policy_status") as mock_status,
    ):
        op.monitor_healing_policy("demo-app-policy", "default", spec, status, LOGGER)

    mock_restart.assert_called_once()
    patch_body = mock_status.call_args.args[2]
    assert patch_body["lastTier"] == "Tier3"
    assert patch_body["phase"] == "CircuitBroken"
    assert patch_body["remediationCount"] == 2


def test_monitor_skips_tick_during_cooldown():
    spec = {
        "targetDeployment": "demo-app",
        "cooldownSeconds": 60,
        "maxRestartsPerHour": 2,
    }
    status = {"lastActionTimestamp": op.time.time() - 10}  # 50s left in cooldown

    with (
        patch.object(op, "get_active_pods") as mock_pods,
        patch.object(op, "update_policy_status") as mock_status,
    ):
        op.monitor_healing_policy("demo-app-policy", "default", spec, status, LOGGER)

    mock_pods.assert_not_called()
    mock_status.assert_not_called()


def test_detect_oom_killed_reads_last_state_terminated():
    pod = make_pod("demo-app-oom", terminated_reason="OOMKilled")
    result = op.detect_oom_or_crash([pod])
    assert result is not None
    pod_name, reason, is_oom = result
    assert pod_name == "demo-app-oom"
    assert is_oom is True
    assert "OOMKilled" in reason


def test_monitor_single_throttled_pod_evicts_when_cpu_budget_maxed():
    spec = {
        "targetDeployment": "demo-app",
        "cpuThrottleThreshold": 0.25,
        "cpuBudgetLimit": "400m",
        "maxReplicas": 3,
        "cooldownSeconds": 60,
        "maxRestartsPerHour": 2,
    }
    pods = [make_pod("demo-app-hot"), make_pod("demo-app-ok")]

    with (
        patch.object(op, "get_active_pods", return_value=pods),
        patch.object(op, "get_deployment_replica_count", return_value=2),
        patch.object(op, "detect_oom_or_crash", return_value=None),
        patch.object(op, "predict_memory_oom_by_pod", return_value=[]),
        patch.object(op, "get_5xx_error_rate", return_value=0.0),
        patch.object(op, "get_p95_latency_ms", return_value=50.0),
        patch.object(op, "get_cpu_throttle_by_pod", return_value={"demo-app-hot": 0.65, "demo-app-ok": 0.02}),
        patch.object(op, "patch_resource_limits", return_value=None),  # Budget maxed
        patch.object(op, "safe_capture_forensics", return_value="forensics/hot.log"),
        patch.object(op, "evict_pod") as mock_evict,
        patch.object(op, "update_policy_status") as mock_status,
    ):
        op.monitor_healing_policy("demo-app-policy", "default", spec, {}, LOGGER)

    mock_evict.assert_called_once()
    assert mock_evict.call_args.args[1] == "demo-app-hot"
    patch_body = mock_status.call_args.args[2]
    assert patch_body["lastTier"] == "Tier2"
    assert patch_body["remediationCount"] == 1


def test_patch_resource_limits_respects_budget_cap():
    deploy = SimpleNamespace(
        spec=SimpleNamespace(
            template=SimpleNamespace(
                spec=SimpleNamespace(
                    containers=[
                        SimpleNamespace(
                            name="demo-app",
                            resources=SimpleNamespace(limits={"cpu": "400m", "memory": "128Mi"}),
                        )
                    ]
                )
            )
        )
    )
    mock_apps = MagicMock()
    mock_apps.read_namespaced_deployment.return_value = deploy

    with patch.object(op.kubernetes.client, "AppsV1Api", return_value=mock_apps):
        # Already at 400m CPU budget -> returns None, no patch call
        assert op.patch_resource_limits("default", "demo-app", "cpu", "400m", "test", LOGGER) is None
        mock_apps.patch_namespaced_deployment.assert_not_called()

        # Memory 128Mi < 256Mi budget -> steps up to 192Mi
        result = op.patch_resource_limits("default", "demo-app", "memory", "256Mi", "test", LOGGER)
        assert result == ("128Mi", "192Mi")
        mock_apps.patch_namespaced_deployment.assert_called_once()
