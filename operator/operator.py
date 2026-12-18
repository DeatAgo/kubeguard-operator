import datetime
import logging
import math
import os
import time
from typing import Any, Callable
import kopf
import kubernetes
from kubernetes.client.rest import ApiException
import requests

# Cluster-level configuration
PROMETHEUS_URL = os.getenv("PROMETHEUS_URL", "http://localhost:9090")
OOM_HORIZON_SECONDS = int(os.getenv("OOM_HORIZON_SECONDS", "120"))
MIN_POD_AGE_SECONDS = int(os.getenv("MIN_POD_AGE_SECONDS", "90"))
FORENSICS_DIR = os.getenv("FORENSICS_DIR", "forensics")

CRD_GROUP = "kubeguard.io"
CRD_VERSION = "v1alpha1"
CRD_PLURAL = "healingpolicies"

CPU_STEP_MILLICORES = 100
MEMORY_STEP_BYTES = 64 * 1024 * 1024  # 64Mi
MAX_ACTION_HISTORY = 10

RETRYABLE_STATUS_CODES = {429, 500, 502, 503, 504}
K8S_MAX_RETRIES = 3
K8S_BASE_BACKOFF_SECONDS = 0.5


def init_kubernetes_client() -> None:
    """Load in-cluster Kubernetes config if running in a Pod, otherwise local kubeconfig."""
    try:
        kubernetes.config.load_incluster_config()
    except kubernetes.config.ConfigException:
        kubernetes.config.load_kube_config()


@kopf.on.startup()
def on_startup(logger: logging.Logger, **_) -> None:
    """Initialize Kubernetes client at runtime so the module stays importable for unit tests."""
    init_kubernetes_client()
    logger.info(f"KubeGuard operator started | Prometheus: {PROMETHEUS_URL}")


def k8s_call_with_retry(
    func: Callable[..., Any],
    *args: Any,
    logger: logging.Logger | None = None,
    max_retries: int = K8S_MAX_RETRIES,
    base_backoff: float = K8S_BASE_BACKOFF_SECONDS,
    **kwargs: Any,
) -> Any:
    """Execute a Kubernetes API call with exponential backoff on HTTP 429 and 5xx errors."""
    for attempt in range(max_retries + 1):
        try:
            return func(*args, **kwargs)
        except ApiException as exc:
            if exc.status not in RETRYABLE_STATUS_CODES or attempt == max_retries:
                raise
            sleep_seconds = base_backoff * (2 ** attempt)
            headers = getattr(exc, "headers", None)
            retry_after = headers.get("Retry-After") if hasattr(headers, "get") else None
            if isinstance(retry_after, (str, int, float)):
                try:
                    sleep_seconds = max(0.0, min(float(retry_after), 10.0))
                except ValueError:
                    pass
            if logger:
                logger.warning(
                    f"Transient K8s API error (HTTP {exc.status}); "
                    f"retrying in {sleep_seconds:.1f}s (attempt {attempt + 1}/{max_retries})"
                )
            time.sleep(sleep_seconds)


def utc_now_rfc3339() -> str:
    """Return current UTC timestamp formatted for Kubernetes status.conditions."""
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def build_conditions(
    existing_conditions: list[dict] | None,
    phase: str,
    message: str,
    remediation_count: int,
    max_restarts: int,
    now_iso: str | None = None,
) -> list[dict]:
    """Build standard Ready and CircuitOpen conditions while preserving lastTransitionTime."""
    timestamp = now_iso or utc_now_rfc3339()
    prev_by_type = {c.get("type"): c for c in (existing_conditions or []) if isinstance(c, dict)}

    if phase == "Healthy":
        desired = [
            ("Ready", "True", "AllSLIsHealthy", message),
            (
                "CircuitOpen",
                "False",
                "WithinRestartBudget",
                f"Disruptive remediations within budget ({remediation_count}/{max_restarts}).",
            ),
        ]
    elif phase == "CircuitBroken":
        desired = [
            ("Ready", "False", "CircuitBreakerOpen", message),
            ("CircuitOpen", "True", "RestartBudgetExhausted", message),
        ]
    else:
        desired = [
            ("Ready", "False", "RemediationInProgress", message),
            (
                "CircuitOpen",
                "False",
                "WithinRestartBudget",
                f"Disruptive remediations within budget ({remediation_count}/{max_restarts}).",
            ),
        ]

    conditions: list[dict] = []
    for cond_type, cond_status, reason, msg in desired:
        prev = prev_by_type.get(cond_type)
        if prev and prev.get("status") == cond_status and prev.get("lastTransitionTime"):
            transition_time = prev["lastTransitionTime"]
        else:
            transition_time = timestamp
        conditions.append({
            "type": cond_type,
            "status": cond_status,
            "reason": reason,
            "message": msg,
            "lastTransitionTime": transition_time,
        })
    return conditions


def update_policy_status(
    namespace: str,
    policy_name: str,
    status_patch: dict,
    logger: logging.Logger,
) -> None:
    """Persist live remediation state into HealingPolicy.status."""
    custom_api = kubernetes.client.CustomObjectsApi()
    try:
        k8s_call_with_retry(
            custom_api.patch_namespaced_custom_object_status,
            group=CRD_GROUP,
            version=CRD_VERSION,
            namespace=namespace,
            plural=CRD_PLURAL,
            name=policy_name,
            body={"status": status_patch},
            logger=logger,
        )
    except Exception as exc:
        logger.warning(f"[{namespace}/{policy_name}] Failed to patch status: {exc}")


def _parse_finite_float(raw: Any) -> float | None:
    try:
        value = float(raw)
    except (TypeError, ValueError):
        return None
    return value if math.isfinite(value) else None


def query_prometheus_vector(promql: str, logger: logging.Logger) -> list[dict]:
    """Execute an instant PromQL query and return the raw result vector."""
    try:
        resp = requests.get(
            f"{PROMETHEUS_URL}/api/v1/query",
            params={"query": promql},
            timeout=5.0,
        )
        resp.raise_for_status()
        return resp.json().get("data", {}).get("result", [])
    except Exception as exc:
        logger.warning(f"Prometheus query failed ({PROMETHEUS_URL}): {exc}")
        return []


def query_prometheus(promql: str, logger: logging.Logger) -> float | None:
    """Execute an instant PromQL query and return a finite scalar float result."""
    results = query_prometheus_vector(promql, logger)
    if not results:
        return None
    return _parse_finite_float(results[0]["value"][1])


def get_active_pods(namespace: str, app_label: str, logger: logging.Logger | None = None) -> list:
    """Return non-terminating Pods matching app=<app_label>."""
    v1 = kubernetes.client.CoreV1Api()
    pods = k8s_call_with_retry(
        v1.list_namespaced_pod,
        namespace=namespace,
        label_selector=f"app={app_label}",
        logger=logger,
    )
    return [p for p in pods.items if p.metadata.deletion_timestamp is None]


def get_deployment_replica_count(
    namespace: str,
    deployment_name: str,
    logger: logging.Logger | None = None,
) -> int:
    """Read desired replicas from the target Deployment."""
    apps_v1 = kubernetes.client.AppsV1Api()
    deploy = k8s_call_with_retry(
        apps_v1.read_namespaced_deployment,
        name=deployment_name,
        namespace=namespace,
        logger=logger,
    )
    return deploy.spec.replicas if deploy.spec.replicas is not None else 1


def get_5xx_error_rate(app_label: str, logger: logging.Logger) -> float:
    """Query Prometheus for the 1-minute 5xx error ratio on /api/work."""
    promql = (
        f'sum(rate(http_requests_total{{job="{app_label}",exported_endpoint="/api/work",status=~"5.."}}[1m])) '
        f'/ sum(rate(http_requests_total{{job="{app_label}",exported_endpoint="/api/work"}}[1m]))'
    )
    val = query_prometheus(promql, logger)
    return 0.0 if val is None else val


def get_p95_latency_ms(app_label: str, logger: logging.Logger) -> float:
    """Query Prometheus for the 1-minute p95 request latency in milliseconds on /api/work."""
    promql = (
        'histogram_quantile(0.95, '
        f'sum(rate(http_request_duration_seconds_bucket{{job="{app_label}",exported_endpoint="/api/work"}}[1m])) by (le)) * 1000'
    )
    val = query_prometheus(promql, logger)
    return 0.0 if val is None else val


def get_mature_pod_names(active_pods: list, min_age_seconds: int = MIN_POD_AGE_SECONDS) -> set[str]:
    """Return names of active Pods that have been running at least min_age_seconds."""
    now_utc = datetime.datetime.now(datetime.timezone.utc)
    mature_names: set[str] = set()
    for p in active_pods:
        start_time = getattr(p.status, "start_time", None)
        if start_time is not None:
            if start_time.tzinfo is None:
                start_time = start_time.replace(tzinfo=datetime.timezone.utc)
            if (now_utc - start_time).total_seconds() < min_age_seconds:
                continue
        mature_names.add(p.metadata.name)
    return mature_names


def get_cpu_throttle_by_pod(
    namespace: str,
    app_label: str,
    active_pod_names: set[str],
    logger: logging.Logger,
) -> dict[str, float]:
    """Query per-Pod 1-minute cgroup CFS CPU throttling ratios for active mature Pods."""
    if not active_pod_names:
        return {}
    selector = f'namespace="{namespace}", pod=~"{app_label}-.*", container="{app_label}"'
    promql = (
        f"max by (pod) (rate(container_cpu_cfs_throttled_periods_total{{{selector}}}[1m]) "
        f"/ rate(container_cpu_cfs_periods_total{{{selector}}}[1m]))"
    )
    ratios: dict[str, float] = {}
    for item in query_prometheus_vector(promql, logger):
        pod_name = item.get("metric", {}).get("pod")
        if not pod_name or pod_name not in active_pod_names:
            continue
        value = _parse_finite_float(item["value"][1])
        if value is not None:
            ratios[pod_name] = value
    return ratios


def get_pod_memory_limit_bytes(active_pods: list) -> int | None:
    """Read the memory limit (in bytes) from the first active Pod with a memory limit."""
    for pod in active_pods:
        for container in pod.spec.containers:
            if container.resources and container.resources.limits:
                mem_str = container.resources.limits.get("memory")
                if mem_str:
                    return int(kubernetes.utils.parse_quantity(mem_str))
    return None


def predict_memory_oom_by_pod(
    namespace: str,
    app_label: str,
    active_pods: list,
    memory_safety_ratio: float,
    logger: logging.Logger,
) -> list[tuple[str, float, float, float]]:
    """
    Proactively predict per-Pod OOM risk via predict_linear on working-set memory.
    Returns list of (pod_name, current_mb, predicted_mb, limit_mb), worst first.
    """
    limit_bytes = get_pod_memory_limit_bytes(active_pods)
    if not limit_bytes:
        return []

    active_names = get_mature_pod_names(active_pods)
    if not active_names:
        return []

    selector = f'namespace="{namespace}", pod=~"{app_label}-.*", container="{app_label}"'
    current_promql = f"max by (pod) (container_memory_working_set_bytes{{{selector}}})"
    predict_promql = (
        f"max by (pod) (predict_linear(container_memory_working_set_bytes{{{selector}}}[1m], "
        f"{OOM_HORIZON_SECONDS}))"
    )

    current_map: dict[str, float] = {}
    for item in query_prometheus_vector(current_promql, logger):
        pod_name = item.get("metric", {}).get("pod")
        val = _parse_finite_float(item["value"][1])
        if pod_name in active_names and val is not None:
            current_map[pod_name] = val

    threshold_bytes = limit_bytes * memory_safety_ratio
    at_risk: list[tuple[str, float, float, float]] = []
    limit_mb = limit_bytes / (1024 * 1024)

    for item in query_prometheus_vector(predict_promql, logger):
        pod_name = item.get("metric", {}).get("pod")
        if pod_name not in current_map:
            continue
        pred_bytes = _parse_finite_float(item["value"][1])
        if pred_bytes is None:
            continue
        curr_bytes = current_map[pod_name]
        # Ignore cold-start memory ramps until usage reaches at least 70% of the limit
        if curr_bytes < (limit_bytes * 0.7):
            continue
        if pred_bytes > curr_bytes and pred_bytes >= threshold_bytes:
            at_risk.append((
                pod_name,
                curr_bytes / (1024 * 1024),
                pred_bytes / (1024 * 1024),
                limit_mb,
            ))

    at_risk.sort(key=lambda entry: entry[2], reverse=True)
    return at_risk


def detect_oom_or_crash(active_pods: list) -> tuple[str, str, bool] | None:
    """Reactive fallback: inspect active Pods for CrashLoopBackOff or OOMKilled."""
    for pod in active_pods:
        pod_name = pod.metadata.name
        statuses = pod.status.container_statuses or []
        for cs in statuses:
            if cs.state and cs.state.waiting and cs.state.waiting.reason == "CrashLoopBackOff":
                return (pod_name, f"Pod {pod_name} is in CrashLoopBackOff", False)
            if cs.last_state and cs.last_state.terminated:
                if cs.last_state.terminated.reason == "OOMKilled":
                    return (pod_name, f"Pod {pod_name} suffered OOMKilled (exit code 137)", True)
    return None


def capture_forensics(
    namespace: str,
    app_label: str,
    reason: str,
    logger: logging.Logger,
    target_pod: str | None = None,
) -> str:
    """Save tail logs and Warning Events from either a single Pod or all target Pods."""
    os.makedirs(FORENSICS_DIR, exist_ok=True)
    v1 = kubernetes.client.CoreV1Api()
    timestamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%d-%H%M%S")
    prefix = target_pod if target_pod else app_label
    filepath = os.path.join(FORENSICS_DIR, f"{prefix}-{timestamp}.log")

    if target_pod:
        pods = [k8s_call_with_retry(v1.read_namespaced_pod, name=target_pod, namespace=namespace, logger=logger)]
    else:
        pods = k8s_call_with_retry(
            v1.list_namespaced_pod,
            namespace=namespace,
            label_selector=f"app={app_label}",
            logger=logger,
        ).items

    pod_names = {p.metadata.name for p in pods}
    events = k8s_call_with_retry(v1.list_namespaced_event, namespace=namespace, logger=logger)
    relevant_events = [
        e for e in events.items
        if e.involved_object and e.involved_object.name in pod_names
    ]

    with open(filepath, "w", encoding="utf-8") as f:
        f.write(f"=== KubeGuard Forensic Snapshot ({timestamp} UTC) ===\n")
        f.write(f"Namespace: {namespace} | App: {app_label} | Scope: {target_pod or 'all'}\n")
        f.write(f"Trigger Reason: {reason}\n\n")

        f.write("--- Kubernetes Pod Events ---\n")
        if not relevant_events:
            f.write("(none)\n")
        for ev in relevant_events:
            f.write(f"[{ev.type}] {ev.involved_object.name} | {ev.reason}: {ev.message}\n")

        for pod in pods:
            p_name = pod.metadata.name
            f.write(f"\n--- Pod Logs (last 50 lines): {p_name} ---\n")
            try:
                logs = k8s_call_with_retry(
                    v1.read_namespaced_pod_log,
                    name=p_name,
                    namespace=namespace,
                    tail_lines=50,
                    logger=logger,
                )
                f.write(logs or "(empty)\n")
            except Exception as exc:
                f.write(f"(failed to read logs: {exc})\n")

    logger.info(f"[FORENSICS] Saved pre-remediation snapshot to {filepath}")
    return filepath


def safe_capture_forensics(
    namespace: str,
    target_deploy: str,
    reason: str,
    logger: logging.Logger,
    target_pod: str | None = None,
) -> str | None:
    """Capture forensics without blocking remediation if a Pod vanished mid-check."""
    try:
        return capture_forensics(namespace, target_deploy, reason, logger, target_pod=target_pod)
    except Exception as exc:
        logger.warning(f"Forensic capture failed ({target_pod or target_deploy}): {exc}")
        return None


# --- Tiered Remediation Effectors ---

def scale_out_deployment(
    namespace: str,
    deployment_name: str,
    max_replicas: int,
    logger: logging.Logger,
) -> tuple[int, int] | None:
    """Tier 1a: Increment Deployment replicas by 1 up to max_replicas."""
    apps_v1 = kubernetes.client.AppsV1Api()
    deploy = k8s_call_with_retry(
        apps_v1.read_namespaced_deployment,
        name=deployment_name,
        namespace=namespace,
        logger=logger,
    )
    current = deploy.spec.replicas if deploy.spec.replicas is not None else 1
    if current >= max_replicas:
        return None

    new_replicas = current + 1
    k8s_call_with_retry(
        apps_v1.patch_namespaced_deployment_scale,
        name=deployment_name,
        namespace=namespace,
        body={"spec": {"replicas": new_replicas}},
        logger=logger,
    )
    logger.warning(f"[TIER 1a: SCALE OUT] {namespace}/{deployment_name} replicas {current} -> {new_replicas}")
    return (current, new_replicas)


def patch_resource_limits(
    namespace: str,
    deployment_name: str,
    resource_type: str,
    budget_limit_str: str,
    reason: str,
    logger: logging.Logger,
) -> tuple[str, str] | None:
    """Tier 1b: Step up 'cpu' (+100m) or 'memory' (+64Mi) limit bounded by HealingPolicy budget."""
    apps_v1 = kubernetes.client.AppsV1Api()
    deploy = k8s_call_with_retry(
        apps_v1.read_namespaced_deployment,
        name=deployment_name,
        namespace=namespace,
        logger=logger,
    )
    containers = deploy.spec.template.spec.containers
    container = next((c for c in containers if c.name == deployment_name), containers[0])

    if not container.resources or not container.resources.limits:
        return None
    current_str = container.resources.limits.get(resource_type)
    if not current_str:
        return None

    if resource_type == "cpu":
        current_m = int(kubernetes.utils.parse_quantity(current_str) * 1000)
        budget_m = int(kubernetes.utils.parse_quantity(budget_limit_str) * 1000)
        if current_m >= budget_m:
            return None
        new_value = f"{min(current_m + CPU_STEP_MILLICORES, budget_m)}m"
    elif resource_type == "memory":
        current_b = int(kubernetes.utils.parse_quantity(current_str))
        budget_b = int(kubernetes.utils.parse_quantity(budget_limit_str))
        if current_b >= budget_b:
            return None
        new_b = min(current_b + MEMORY_STEP_BYTES, budget_b)
        new_value = f"{max(1, new_b // (1024 * 1024))}Mi"
    else:
        return None

    patch_body = {
        "spec": {
            "template": {
                "metadata": {
                    "annotations": {
                        "kubeguard.io/remediation-reason": reason,
                        "kubeguard.io/patched-at": utc_now_rfc3339(),
                    }
                },
                "spec": {
                    "containers": [
                        {
                            "name": container.name,
                            "resources": {
                                "limits": {
                                    resource_type: new_value,
                                }
                            },
                        }
                    ]
                },
            }
        }
    }

    k8s_call_with_retry(
        apps_v1.patch_namespaced_deployment,
        name=deployment_name,
        namespace=namespace,
        body=patch_body,
        logger=logger,
    )
    logger.warning(
        f"[TIER 1b: PATCH {resource_type.upper()}] {namespace}/{deployment_name} "
        f"({container.name}) {current_str} -> {new_value} (budget {budget_limit_str})"
    )
    return (current_str, new_value)


def evict_pod(namespace: str, pod_name: str, reason: str, logger: logging.Logger) -> None:
    """Tier 2: Surgically delete a single misbehaving Pod so sibling replicas stay up."""
    v1 = kubernetes.client.CoreV1Api()
    try:
        k8s_call_with_retry(v1.delete_namespaced_pod, name=pod_name, namespace=namespace, logger=logger)
        logger.warning(f"[TIER 2: EVICT POD] Deleted {namespace}/{pod_name} | Reason: {reason}")
    except ApiException as exc:
        if exc.status == 404:
            logger.info(f"[TIER 2: EVICT POD] {namespace}/{pod_name} already gone.")
        else:
            raise


def trigger_rollout_restart(namespace: str, deployment_name: str, reason: str, logger: logging.Logger) -> None:
    """Tier 3: Patch Pod template annotation to trigger a Deployment-wide rollout restart."""
    apps_v1 = kubernetes.client.AppsV1Api()
    now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()

    patch_body = {
        "spec": {
            "template": {
                "metadata": {
                    "annotations": {
                        "kubectl.kubernetes.io/restartedAt": now_iso,
                        "kubeguard.io/remediation-reason": reason,
                    }
                }
            }
        }
    }

    k8s_call_with_retry(
        apps_v1.patch_namespaced_deployment,
        name=deployment_name,
        namespace=namespace,
        body=patch_body,
        logger=logger,
    )
    logger.warning(f"[TIER 3: ROLLOUT RESTART] {namespace}/{deployment_name} | Reason: {reason}")


def record_action(
    namespace: str,
    policy_name: str,
    status: dict | None,
    tier: str,
    action_name: str,
    action_summary: str,
    reason: str,
    recent_timestamps: list[float],
    now: float,
    max_restarts_per_hour: int,
    disruptive: bool,
    logger: logging.Logger,
    forensic_path: str | None = None,
    target_pod: str | None = None,
) -> None:
    """Persist action metadata, standard conditions, cooldown timestamp, and breaker budget."""
    updated_timestamps = recent_timestamps + [now] if disruptive else recent_timestamps
    new_phase = "CircuitBroken" if len(updated_timestamps) >= max_restarts_per_hour else "Healing"
    last_action = f"[{tier}:{action_name}] {action_summary}"

    existing_conditions = (status or {}).get("conditions") or []
    conditions = build_conditions(
        existing_conditions=existing_conditions,
        phase=new_phase,
        message=last_action,
        remediation_count=len(updated_timestamps),
        max_restarts=max_restarts_per_hour,
    )

    history = list((status or {}).get("actionHistory") or [])
    history.append({
        "timestamp": now,
        "tier": tier,
        "action": action_name,
        "target": target_pod or "deployment",
        "reason": reason,
    })

    patch: dict = {
        "phase": new_phase,
        "conditions": conditions,
        "remediationCount": len(updated_timestamps),
        "remediationTimestamps": updated_timestamps,
        "lastAction": last_action,
        "lastTier": tier,
        "lastActionTimestamp": now,
        "actionHistory": history[-MAX_ACTION_HISTORY:],
    }
    if forensic_path:
        patch["lastForensicPath"] = forensic_path

    update_policy_status(namespace, policy_name, patch, logger)


@kopf.timer(CRD_GROUP, CRD_VERSION, CRD_PLURAL, interval=15.0)
def monitor_healing_policy(
    name: str,
    namespace: str,
    spec: dict,
    status: dict,
    logger: logging.Logger,
    **_,
):
    """Tiered control loop driven by HealingPolicy CRD with persistent .status circuit breaking."""
    target_deploy = spec["targetDeployment"]
    mem_ratio = spec.get("memoryThresholdPercent", 90) / 100.0
    error_threshold = float(spec.get("errorRateThreshold", 0.20))
    p95_threshold_ms = float(spec.get("p95LatencyThresholdMs", 200.0))
    cpu_threshold = float(spec.get("cpuThrottleThreshold", 0.25))
    mem_budget = str(spec.get("memoryBudgetLimit", "256Mi"))
    cpu_budget = str(spec.get("cpuBudgetLimit", "400m"))
    max_replicas = int(spec.get("maxReplicas", 3))
    cooldown_seconds = int(spec.get("cooldownSeconds", 60))
    max_restarts = int(spec.get("maxRestartsPerHour", 2))

    now = time.time()
    window_seconds = 3600.0

    raw_timestamps = (status or {}).get("remediationTimestamps") or []
    recent_timestamps = [ts for ts in raw_timestamps if now - ts < window_seconds]
    existing_conditions = (status or {}).get("conditions") or []

    # Circuit Breaker: counts disruptive actions (evict_pod / rollout_restart) per hour
    if len(recent_timestamps) >= max_restarts:
        breaker_msg = (
            f"{len(recent_timestamps)}/{max_restarts} disruptive remediations "
            f"in last hour for {target_deploy}. Escalation required."
        )
        has_circuit_open = any(
            c.get("type") == "CircuitOpen" and c.get("status") == "True"
            for c in existing_conditions
        )
        if (status or {}).get("phase") != "CircuitBroken" or not has_circuit_open:
            conditions = build_conditions(
                existing_conditions=existing_conditions,
                phase="CircuitBroken",
                message=breaker_msg,
                remediation_count=len(recent_timestamps),
                max_restarts=max_restarts,
            )
            update_policy_status(
                namespace,
                name,
                {
                    "phase": "CircuitBroken",
                    "conditions": conditions,
                    "remediationCount": len(recent_timestamps),
                    "remediationTimestamps": recent_timestamps,
                },
                logger,
            )
        logger.error(f"[{namespace}/{name}] CIRCUIT BROKEN: {breaker_msg}")
        return

    # Cooldown applies across ALL tiers so Prometheus windows stabilize before re-acting
    last_action_ts = float((status or {}).get("lastActionTimestamp") or 0.0)
    if not last_action_ts and recent_timestamps:
        last_action_ts = recent_timestamps[-1]

    if last_action_ts and (now - last_action_ts) < cooldown_seconds:
        remaining = int(cooldown_seconds - (now - last_action_ts))
        logger.info(f"[{namespace}/{name}] In cooldown ({remaining}s remaining), skipping evaluation.")
        return

    active_pods = get_active_pods(namespace, target_deploy, logger=logger)
    active_count = len(active_pods)
    desired_replicas = get_deployment_replica_count(namespace, target_deploy, logger=logger)

    # 1. Reactive check: OOMKilled or CrashLoopBackOff
    crash_info = detect_oom_or_crash(active_pods)
    if crash_info:
        pod_name, reason, is_oom = crash_info
        forensic_path = safe_capture_forensics(namespace, target_deploy, reason, logger, target_pod=pod_name)

        if is_oom:
            patched = patch_resource_limits(namespace, target_deploy, "memory", mem_budget, reason, logger)
            if patched:
                record_action(
                    namespace, name, status, "Tier1b", "patch_memory_limit",
                    f"memory {patched[0]}->{patched[1]} ({reason})", reason,
                    recent_timestamps, now, max_restarts, False, logger,
                    forensic_path=forensic_path, target_pod=pod_name,
                )
                return

        if active_count > 1:
            evict_pod(namespace, pod_name, reason, logger)
            record_action(
                namespace, name, status, "Tier2", "evict_pod",
                f"evicted {pod_name} ({reason})", reason,
                recent_timestamps, now, max_restarts, True, logger,
                forensic_path=forensic_path, target_pod=pod_name,
            )
            return

        trigger_rollout_restart(namespace, target_deploy, reason, logger)
        record_action(
            namespace, name, status, "Tier3", "rollout_restart",
            reason, reason, recent_timestamps, now, max_restarts, True, logger,
            forensic_path=forensic_path,
        )
        return

    # 2. Proactive OOM prevention (per-Pod predict_linear)
    at_risk_pods = predict_memory_oom_by_pod(namespace, target_deploy, active_pods, mem_ratio, logger)
    if at_risk_pods:
        worst_pod, curr_mb, pred_mb, lim_mb = at_risk_pods[0]
        reason = (
            f"Proactive OOM on {worst_pod}: {curr_mb:.1f}MB -> predicted {pred_mb:.1f}MB "
            f"in {OOM_HORIZON_SECONDS}s (limit {lim_mb:.0f}MB)"
        )

        # Single leaking Pod with healthy sibling(s): evict only that Pod
        if len(at_risk_pods) == 1 and active_count > 1:
            forensic_path = safe_capture_forensics(namespace, target_deploy, reason, logger, target_pod=worst_pod)
            evict_pod(namespace, worst_pod, reason, logger)
            record_action(
                namespace, name, status, "Tier2", "evict_pod",
                f"evicted {worst_pod} (mem {curr_mb:.0f}->{pred_mb:.0f}MB)", reason,
                recent_timestamps, now, max_restarts, True, logger,
                forensic_path=forensic_path, target_pod=worst_pod,
            )
            return

        # Fleet-wide memory growth or single replica: bump memory limit first
        patched = patch_resource_limits(namespace, target_deploy, "memory", mem_budget, reason, logger)
        if patched:
            forensic_path = safe_capture_forensics(namespace, target_deploy, reason, logger)
            record_action(
                namespace, name, status, "Tier1b", "patch_memory_limit",
                f"memory {patched[0]}->{patched[1]} ({len(at_risk_pods)} pod(s) at risk)", reason,
                recent_timestamps, now, max_restarts, False, logger,
                forensic_path=forensic_path,
            )
            return

        if active_count > 1:
            forensic_path = safe_capture_forensics(namespace, target_deploy, reason, logger, target_pod=worst_pod)
            evict_pod(namespace, worst_pod, reason, logger)
            record_action(
                namespace, name, status, "Tier2", "evict_pod",
                f"evicted {worst_pod} (budget maxed)", reason,
                recent_timestamps, now, max_restarts, True, logger,
                forensic_path=forensic_path, target_pod=worst_pod,
            )
            return

        forensic_path = safe_capture_forensics(namespace, target_deploy, reason, logger)
        trigger_rollout_restart(namespace, target_deploy, reason, logger)
        record_action(
            namespace, name, status, "Tier3", "rollout_restart",
            reason, reason, recent_timestamps, now, max_restarts, True, logger,
            forensic_path=forensic_path,
        )
        return

    # 3. Telemetry SLI checks
    error_rate = get_5xx_error_rate(target_deploy, logger)
    p95_ms = get_p95_latency_ms(target_deploy, logger)
    mature_pod_names = get_mature_pod_names(active_pods)
    cpu_by_pod = get_cpu_throttle_by_pod(namespace, target_deploy, mature_pod_names, logger)
    max_cpu_throttle = max(cpu_by_pod.values(), default=0.0)

    logger.info(
        f"[{namespace}/{name} -> {target_deploy}] Healthy | "
        f"replicas: {desired_replicas}/{max_replicas} | 5xx: {error_rate:.2%} | "
        f"p95: {p95_ms:.1f}ms | max CPU throttle: {max_cpu_throttle:.2%} | "
        f"Restarts (1h): {len(recent_timestamps)}/{max_restarts}"
    )

    # 3a. Fleet-wide 5xx storm -> Tier 3 Rollout Restart
    if error_rate > error_threshold:
        reason = f"High 5xx error rate ({error_rate:.1%} > {error_threshold:.0%})"
        forensic_path = safe_capture_forensics(namespace, target_deploy, reason, logger)
        trigger_rollout_restart(namespace, target_deploy, reason, logger)
        record_action(
            namespace, name, status, "Tier3", "rollout_restart",
            reason, reason, recent_timestamps, now, max_restarts, True, logger,
            forensic_path=forensic_path,
        )
        return

    # 3b. CPU CFS throttling (checked before p95 since throttling often causes latency spikes)
    throttled_pods = sorted(
        [(pod, ratio) for pod, ratio in cpu_by_pod.items() if ratio > cpu_threshold],
        key=lambda entry: entry[1],
        reverse=True,
    )
    if throttled_pods:
        worst_pod, worst_ratio = throttled_pods[0]
        reason = (
            f"CPU CFS throttle {worst_ratio:.1%} > {cpu_threshold:.0%} "
            f"({len(throttled_pods)}/{active_count} pods)"
        )

        # Multiple Pods throttled -> spread load first via scale-out
        if len(throttled_pods) > 1 and desired_replicas < max_replicas:
            scaled = scale_out_deployment(namespace, target_deploy, max_replicas, logger)
            if scaled:
                record_action(
                    namespace, name, status, "Tier1a", "scale_out",
                    f"replicas {scaled[0]}->{scaled[1]} ({reason})", reason,
                    recent_timestamps, now, max_restarts, False, logger,
                )
                return

        # Step up CPU limit within budget
        patched = patch_resource_limits(namespace, target_deploy, "cpu", cpu_budget, reason, logger)
        if patched:
            record_action(
                namespace, name, status, "Tier1b", "patch_cpu_limit",
                f"cpu {patched[0]}->{patched[1]} ({reason})", reason,
                recent_timestamps, now, max_restarts, False, logger,
            )
            return

        # Single runaway Pod with healthy sibling(s) -> surgical eviction
        if len(throttled_pods) == 1 and active_count > 1:
            forensic_path = safe_capture_forensics(namespace, target_deploy, reason, logger, target_pod=worst_pod)
            evict_pod(namespace, worst_pod, reason, logger)
            record_action(
                namespace, name, status, "Tier2", "evict_pod",
                f"evicted {worst_pod} (cpu throttle {worst_ratio:.0%})", reason,
                recent_timestamps, now, max_restarts, True, logger,
                forensic_path=forensic_path, target_pod=worst_pod,
            )
            return

        # Remaining capacity -> scale out
        scaled = scale_out_deployment(namespace, target_deploy, max_replicas, logger)
        if scaled:
            record_action(
                namespace, name, status, "Tier1a", "scale_out",
                f"replicas {scaled[0]}->{scaled[1]} ({reason})", reason,
                recent_timestamps, now, max_restarts, False, logger,
            )
            return

        # Fallback: restart fleet
        forensic_path = safe_capture_forensics(namespace, target_deploy, reason, logger)
        trigger_rollout_restart(namespace, target_deploy, reason, logger)
        record_action(
            namespace, name, status, "Tier3", "rollout_restart",
            reason, reason, recent_timestamps, now, max_restarts, True, logger,
            forensic_path=forensic_path,
        )
        return

    # 3c. High p95 latency -> scale out -> CPU limit bump -> rollout restart
    if p95_ms > p95_threshold_ms:
        reason = f"High p95 latency ({p95_ms:.1f}ms > {p95_threshold_ms:.0f}ms)"

        scaled = scale_out_deployment(namespace, target_deploy, max_replicas, logger)
        if scaled:
            record_action(
                namespace, name, status, "Tier1a", "scale_out",
                f"replicas {scaled[0]}->{scaled[1]} ({reason})", reason,
                recent_timestamps, now, max_restarts, False, logger,
            )
            return

        patched = patch_resource_limits(namespace, target_deploy, "cpu", cpu_budget, reason, logger)
        if patched:
            record_action(
                namespace, name, status, "Tier1b", "patch_cpu_limit",
                f"cpu {patched[0]}->{patched[1]} ({reason})", reason,
                recent_timestamps, now, max_restarts, False, logger,
            )
            return

        forensic_path = safe_capture_forensics(namespace, target_deploy, reason, logger)
        trigger_rollout_restart(namespace, target_deploy, reason, logger)
        record_action(
            namespace, name, status, "Tier3", "rollout_restart",
            reason, reason, recent_timestamps, now, max_restarts, True, logger,
            forensic_path=forensic_path,
        )
        return

    # Mark Healthy while keeping lastAction / lastTier / actionHistory intact
    existing_ready_true = any(
        c.get("type") == "Ready" and c.get("status") == "True"
        for c in existing_conditions
    )
    if (status or {}).get("phase") != "Healthy" or not existing_ready_true:
        conditions = build_conditions(
            existing_conditions=existing_conditions,
            phase="Healthy",
            message="All monitored SLIs are within HealingPolicy thresholds.",
            remediation_count=len(recent_timestamps),
            max_restarts=max_restarts,
        )
        update_policy_status(
            namespace,
            name,
            {
                "phase": "Healthy",
                "conditions": conditions,
                "remediationCount": len(recent_timestamps),
                "remediationTimestamps": recent_timestamps,
            },
            logger,
        )
