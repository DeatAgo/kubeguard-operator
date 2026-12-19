# KubeGuard Operator

A CRD-driven, closed-loop Kubernetes self-healing operator built with Python (`kopf`), Prometheus telemetry, least-privilege RBAC, and a Go-based chaos/load generator (`loadgen`).

KubeGuard monitors target Deployments via a `HealingPolicy` (`kubeguard.io/v1alpha1`) custom resource, captures forensic snapshots (Pod events + tail logs) on disruptive and memory-remediation paths, escalates through a 4-tier remediation ladder, exposes standard `status.conditions`, and stops flapping with a persistent rolling 1-hour circuit breaker.

## Architecture

```mermaid
flowchart LR
    LG["Go loadgen<br/>(traffic & chaos)"] --> APP["demo-app Deployment<br/>(/api/work, /metrics)"]
    APP -->|"ServiceMonitor"| PROM["Prometheus<br/>(kube-prometheus-stack)"]
    HP["HealingPolicy CRD<br/>(kubeguard.io/v1alpha1)"] --> OP["kubeguard-operator<br/>(in-cluster, kopf)"]
    PROM -->|"Cluster DNS PromQL"| OP
    OP -->|"Tail logs & events"| FOR["/app/forensics<br/>(emptyDir)"]
    OP -->|"Tier1a/1b/2/3 actions"| K8S["Kubernetes API<br/>(retry + backoff)"]
    K8S --> APP
    OP -->|"conditions, actionHistory,<br/>circuit breaker"| HP
```

## Key Features

- **CRD-driven control loop (`HealingPolicy`):** Reconciles every 15s (`@kopf.timer`) using configurable SLI thresholds, resource budgets, replica limits, cooldowns, and restart caps.
- **Multi-signal telemetry (reactive + proactive):**
  - Reactive container state checks for `CrashLoopBackOff` and `OOMKilled` (via `last_state.terminated`, which persists after kubelet restarts the killed container).
  - Proactive OOM forecasting via PromQL `predict_linear` on `container_memory_working_set_bytes` (filtered to live Pods aged at least `90s` via `get_mature_pod_names()`, finite floats, and gated by a `70%` cold-start memory guard).
  - Fleet-wide `5xx` error rate and `p95` latency histogram on `/api/work`.
  - Per-Pod cgroup CPU CFS throttling ratios (filtered to live Pods aged at least `90s` via `get_mature_pod_names()`).
- **4-tier remediation ladder:** Prefers non-disruptive fixes (`scale_out`, bounded CPU/memory bumps) before single-Pod eviction or fleet-wide rollout restarts.
- **Persistent circuit breaker & cooldown:** Separates `lastActionTimestamp` (applies `cooldownSeconds` across all tiers) from `remediationTimestamps` (counts only disruptive `Tier2`/`Tier3` actions against `maxRestartsPerHour`).
- **Standard observability:** Writes `Ready` and `CircuitOpen` `status.conditions` (preserving `lastTransitionTime`) plus a rolling 10-entry `actionHistory`.
- **Resilient Kubernetes client:** `k8s_call_with_retry()` applies exponential backoff on HTTP `429`, `500`, `502`, `503`, and `504` (honoring `Retry-After`, capped at 10s), while `init_kubernetes_client()` runs in `@kopf.on.startup()` to keep the module importable for unit tests.
- **In-cluster least-privilege RBAC:** Dedicated `ServiceAccount` bound to a namespace-scoped `Role` for `default` plus a read-only `ClusterRole` (`get`, `list`, `watch` on `customresourcedefinitions` and `namespaces`) so Kopf starts cleanly without `403` retry storms.

## Remediation Ladder

Checks execute in priority order; at most one action runs per 15s tick before entering cooldown.

| Tier & Action | Disruptive (Counts Toward Breaker)? | Trigger Conditions |
| :--- | :--- | :--- |
| **`Tier1a: scale_out`** | No | High `p95` latency; multiple Pods CPU-throttled (`desired_replicas < max_replicas`); single-Pod throttle fallback after CPU budget is maxed (when `active_count == 1`) |
| **`Tier1b: patch_cpu_limit`** | No | CPU CFS throttling (`+100m` up to `cpuBudgetLimit`); high `p95` latency after `maxReplicas` is reached |
| **`Tier1b: patch_memory_limit`** | No | `OOMKilled` (exit 137); fleet-wide or single-replica proactive OOM (`+64Mi` up to `memoryBudgetLimit`) |
| **`Tier2: evict_pod`** | Yes | Single-Pod proactive OOM; `CrashLoopBackOff` (skips memory patch); `OOMKilled` or fleet-wide proactive OOM (memory budget maxed); single-Pod CPU throttle (CPU budget maxed) — guarded by `active_count > 1` |
| **`Tier3: rollout_restart`** | Yes | Fleet-wide `5xx` error storm; single-replica (`active_count == 1`) `CrashLoopBackOff`, `OOMKilled`, or proactive OOM (after memory budget is maxed for OOM paths); fallback when replica headroom and resource budgets are exhausted |

### Default Policy Parameters (in `operator/operator.py`)

| Setting | Default | Environment Variable / Spec Field |
| :--- | :--- | :--- |
| Prometheus endpoint | `http://localhost:9090` (in-cluster: `http://kps-kube-prometheus-stack-prometheus.monitoring.svc.cluster.local:9090`) | `PROMETHEUS_URL` |
| OOM prediction horizon | `120` s | `OOM_HORIZON_SECONDS` |
| Minimum Pod age for OOM prediction and CPU throttling | `90` s | `MIN_POD_AGE_SECONDS` |
| Forensics directory | `forensics` (in-cluster: `/app/forensics`) | `FORENSICS_DIR` |
| Memory / CPU budgets | `256Mi` (`+64Mi`) / `400m` (`+100m`) | `memoryBudgetLimit` / `cpuBudgetLimit` |
| Max replicas | `3` | `maxReplicas` |
| Memory / Error / `p95` / CPU thresholds | `90` (`90%`) / `0.20` (`20%`) / `200.0` (`200ms`) / `0.25` (`25%`) | `memoryThresholdPercent`, `errorRateThreshold`, `p95LatencyThresholdMs`, `cpuThrottleThreshold` |
| Cooldown / Breaker budget | `60s` / `2` disruptive actions per `3600s` | `cooldownSeconds` / `maxRestartsPerHour` |

## Quick Start (Minikube)

### Prerequisites
- `minikube` (Docker driver), `kubectl`, `helm`, `docker`, and `go`

### One-Command Setup

```bash
chmod +x scripts/setup.sh
./scripts/setup.sh
```

### Manual Setup (Step-by-Step)

```bash
# 1. Start Minikube
minikube start --driver=docker

# 2. Build images on host Docker and load them into Minikube
docker build -t kubeguard-operator:v1 operator/
docker build -t demo-app:v1 demo-app/
minikube image load kubeguard-operator:v1
minikube image load demo-app:v1

# 3. Install kube-prometheus-stack (release name `kps` in namespace `monitoring`)
helm repo add prometheus-community https://prometheus-community.github.io/helm-charts --force-update
helm repo update prometheus-community
helm upgrade --install kps prometheus-community/kube-prometheus-stack -n monitoring --create-namespace --wait --timeout 5m

# 4. Deploy CRD, target app (Service type: LoadBalancer), operator, and policy
kubectl apply -f manifests/crd-healingpolicy.yaml
kubectl wait --for=condition=Established crd/healingpolicies.kubeguard.io --timeout=60s
kubectl apply -f manifests/demo-app.yaml
kubectl apply -f manifests/operator.yaml
kubectl apply -f manifests/demo-healingpolicy.yaml

# 5. Build the Go chaos/load generator
cd loadtest && go build -o loadgen . && cd ..

# 6. Verify readiness
kubectl wait --for=condition=Ready=True hp/demo-app-policy --timeout=90s
kubectl logs -f deployment/kubeguard-operator -n default
```

## Chaos Verification

`demo-app` is exposed via `type: LoadBalancer`. Start `minikube tunnel` in a dedicated terminal so Minikube assigns `127.0.0.1:8000` and routes traffic across all surviving Pods (even during `Tier2` evictions and `Tier3` rollouts):

```bash
minikube tunnel
```

Confirm the external IP in another terminal:

```bash
kubectl get svc demo-app -n default
```

Trigger faults against `http://127.0.0.1:8000`:

> **Note:** Chaos state (`memory`, `latency`, `cpu`, `error`) is stored in-memory per Pod. A single `loadgen -chaos` call through the `LoadBalancer` Service only hits **one** replica, which is useful for simulating a single noisy Pod. To reliably poison or clear **all** replicas, loop over the Pods with `kubectl exec` (`memory` has no clear endpoint and resets when the Pod is replaced).

```bash
# Single-Pod chaos (hits one replica behind the LoadBalancer)
./loadtest/loadgen -url http://127.0.0.1:8000 -chaos memory -mb 30
./loadtest/loadgen -url http://127.0.0.1:8000 -chaos latency -ms 350
./loadtest/loadgen -url http://127.0.0.1:8000 -chaos cpu -enable=true
./loadtest/loadgen -url http://127.0.0.1:8000 -chaos error -enable=true

# All-Pod memory leak -> Tier1b patch_memory_limit (then Tier2/Tier3 once budget is maxed)
for pod in $(kubectl get pods -l app=demo-app -o name); do
  kubectl exec "$pod" -- python3 -c "import urllib.request; print(urllib.request.urlopen(urllib.request.Request('http://127.0.0.1:8000/chaos/memory?mb=30', method='POST')).read().decode())"
done

# All-Pod latency spike -> Tier1a scale_out (and Tier1b CPU bump once maxReplicas is reached; Tier3 fallback)
for pod in $(kubectl get pods -l app=demo-app -o name); do
  kubectl exec "$pod" -- python3 -c "import urllib.request; print(urllib.request.urlopen(urllib.request.Request('http://127.0.0.1:8000/chaos/latency?ms=350', method='POST')).read().decode())"
done
./loadtest/loadgen -url http://127.0.0.1:8000 -rps 10 -workers 5 -duration 25s
# Clear latency on all Pods
for pod in $(kubectl get pods -l app=demo-app -o name); do
  kubectl exec "$pod" -- python3 -c "import urllib.request; print(urllib.request.urlopen(urllib.request.Request('http://127.0.0.1:8000/chaos/latency?ms=0', method='POST')).read().decode())"
done

# All-Pod CPU CFS throttling -> Tier1a scale_out -> Tier1b patch_cpu_limit (Tier3 fallback)
for pod in $(kubectl get pods -l app=demo-app -o name); do
  kubectl exec "$pod" -- python3 -c "import urllib.request; print(urllib.request.urlopen(urllib.request.Request('http://127.0.0.1:8000/chaos/cpu?enable=true', method='POST')).read().decode())"
done
# Clear CPU chaos on all Pods
for pod in $(kubectl get pods -l app=demo-app -o name); do
  kubectl exec "$pod" -- python3 -c "import urllib.request; print(urllib.request.urlopen(urllib.request.Request('http://127.0.0.1:8000/chaos/cpu?enable=false', method='POST')).read().decode())"
done

# All-Pod 5xx storm -> Tier3 rollout_restart (trips CircuitBroken after 2 disruptive actions within 1h)
for pod in $(kubectl get pods -l app=demo-app -o name); do
  kubectl exec "$pod" -- python3 -c "import urllib.request; print(urllib.request.urlopen(urllib.request.Request('http://127.0.0.1:8000/chaos/error?enable=true', method='POST')).read().decode())"
done
./loadtest/loadgen -url http://127.0.0.1:8000 -rps 10 -workers 5 -duration 25s
# Clear error mode on all Pods (Tier3 rollout_restart also replaces them cleanly)
for pod in $(kubectl get pods -l app=demo-app -o name); do
  kubectl exec "$pod" -- python3 -c "import urllib.request; print(urllib.request.urlopen(urllib.request.Request('http://127.0.0.1:8000/chaos/error?enable=false', method='POST')).read().decode())"
done
```

Inspect live policy state and in-cluster forensic logs:

```bash
kubectl get hp demo-app-policy -o yaml
kubectl exec deployment/kubeguard-operator -n default -- ls -lt /app/forensics

# View the latest forensic snapshot directly
kubectl exec deployment/kubeguard-operator -n default -- sh -c 'cat "$(ls -t /app/forensics/*.log | head -n 1)"'
```

## Verified Output & Cold-Start Lesson Learned

Healthy in-cluster reconciliation log (zero startup `403` errors after adding the read-only `ClusterRole`):

```text
[default/demo-app-policy -> demo-app] Healthy | replicas: 2/3 | 5xx: 0.00% | p95: 0.0ms | max CPU throttle: 0.00% | Restarts (1h): 0/2
```

Real `HealingPolicy.status` snapshot captured during multi-tier chaos testing:

```yaml
actionHistory:
- action: scale_out
  reason: High p95 latency (487.5ms > 200ms)
  target: deployment
  tier: Tier1a
  timestamp: 1.7975022474585066e+09
- action: patch_cpu_limit
  reason: High p95 latency (487.5ms > 200ms)
  target: deployment
  tier: Tier1b
  timestamp: 1.7975023077346258e+09
- action: patch_memory_limit
  reason: 'Proactive OOM on demo-app-6dd7c874d5-2p66x: 32.5MB -> predicted 135.6MB in 120s (limit 128MB)'
  target: deployment
  tier: Tier1b
  timestamp: 1.7975023678383234e+09
- action: evict_pod
  reason: 'Proactive OOM on demo-app-7f89644c9c-mm8zd: 32.7MB -> predicted 335.2MB in 120s (limit 192MB)'
  target: demo-app-7f89644c9c-mm8zd
  tier: Tier2
  timestamp: 1.7975024774979184e+09
conditions:
- lastTransitionTime: "2026-12-17T10:15:48Z"
  message: All monitored SLIs are within HealingPolicy thresholds.
  reason: AllSLIsHealthy
  status: "True"
  type: Ready
- lastTransitionTime: "2026-12-17T10:03:45Z"
  message: Disruptive remediations within budget (1/2).
  reason: WithinRestartBudget
  status: "False"
  type: CircuitOpen
```

**Bug caught during verification:** Notice actions 3 and 4 above fired when newly started Pods ramped from `0 -> ~33MB` (and later `~64MB` on a `128Mi` limit) during startup, giving `predict_linear(...[1m], 120)` a steep false-positive slope. A cold-start guard (`if curr_bytes < (limit_bytes * 0.7): continue`) was added inside `predict_memory_oom_by_pod()` (covered by `test_predict_memory_oom_ignores_cold_start_and_stale_pods`), and a minimum Pod age guard (`MIN_POD_AGE_SECONDS = 90`) was added via the shared `get_mature_pod_names()` helper used by both `predict_memory_oom_by_pod()` and `get_cpu_throttle_by_pod()`.

## Resetting Between Runs

```bash
kubectl apply -f manifests/demo-app.yaml
kubectl delete hp demo-app-policy
kubectl apply -f manifests/demo-healingpolicy.yaml
```

## Testing & CI

Run the 12 mocked unit tests locally (no cluster required):

```bash
pip install -r operator/requirements.txt pytest
pytest -v tests/test_operator.py
```

Tests cover finite-float parsing, `lastTransitionTime` preservation, stale-Pod filtering, the 70% cold-start OOM guard and leak detection, retry/backoff behavior (`429`/`503` vs `403`), cooldown gating, `OOMKilled` detection via `last_state.terminated`, CPU budget capping, and `Tier1a` / `Tier2` / `Tier3` + circuit-breaker routing.

GitHub Actions (`.github/workflows/ci.yml`) runs on pushes and PRs to `main`:
- **`python-tests` (Python 3.12):** `py_compile` + `pytest -v tests/test_operator.py`
- **`go-loadgen-build` (Go 1.27):** `go build ./...` in `loadtest/`

## Repository Structure

```text
kubeguard-operator/
├── .github/workflows/ci.yml       # Python tests + Go loadgen CI
├── demo-app/                      # FastAPI target app with chaos endpoints & /metrics
│   ├── Dockerfile
│   ├── main.py
│   └── requirements.txt
├── loadtest/                      # Go load & chaos CLI
│   ├── go.mod
│   └── main.go
├── manifests/
│   ├── crd-healingpolicy.yaml     # HealingPolicy CRD (v1alpha1)
│   ├── demo-app.yaml              # Deployment, LoadBalancer Service, ServiceMonitor
│   ├── demo-healingpolicy.yaml    # Sample HealingPolicy instance
│   └── operator.yaml              # ServiceAccount, Role/ClusterRole + bindings, Deployment
├── operator/
│   ├── Dockerfile
│   ├── operator.py                # Control loop, PromQL queries, forensics, effectors
│   └── requirements.txt
├── scripts/
│   └── setup.sh                   # One-command Minikube bootstrap
└── tests/
    └── test_operator.py           # 12 mocked pytest unit tests
```

## Design Tradeoffs & Known v1.0 Limits

- **Go `loadgen` + Python (`kopf`) operator:** Go's lightweight goroutines make it fast and predictable to run concurrent HTTP workers (`-workers` / `-rps`) for load and chaos injection without adding client-side bottlenecks. Python/`kopf` keeps the control-plane loop simple to read, maintain, and extend later for AIOps or reinforcement-learning remediation experiments.
- **Template patching (`Tier1b`) vs. In-Place Pod Resize:** `Tier1b` does **not** raise a running container's resource limit in place—it patches `spec.template.spec.containers[].resources.limits`, which triggers a Deployment rolling update to replace Pods with the higher upper bound. That rollout guarantees the new limits persist across future evictions or rescheduling (unlike ephemeral resize), while `Tier1b` remains excluded from the disruptive `Tier2`/`Tier3` circuit-breaker counter.
- **Scoped RBAC vs. `cluster-admin`:** Write permissions are strictly confined to the `default` namespace; the `ClusterRole` only grants read-only access to `customresourcedefinitions` and `namespaces` required by Kopf at startup.
- **Current v1.0 limitations:**
  - `5xx` and `p95` SLIs are fleet-wide rather than per-Pod.
  - Operates in a single namespace (`default`).
  - No automatic scale-down or budget step-down after recovery yet.
  - In-cluster forensic snapshots live on an `emptyDir` volume (persist across container restarts, cleared if the Pod is deleted or rescheduled).
  - Proactive OOM `Tier1b: patch_memory_limit` captures forensic snapshots immediately after patching the Deployment template rather than before, and `Tier1a` / CPU `Tier1b` / latency `Tier1b` paths do not capture snapshots.
