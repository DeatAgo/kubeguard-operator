import os
import threading
import time
from fastapi import FastAPI, Response
from prometheus_client import Counter, Histogram, generate_latest, CONTENT_TYPE_LATEST

app = FastAPI(title="KubeGuard Target Demo App")

REQUEST_COUNT = Counter(
    "http_requests_total",
    "Total HTTP requests",
    ["method", "endpoint", "status"],
)

REQUEST_LATENCY = Histogram(
    "http_request_duration_seconds",
    "HTTP request latency in seconds",
    ["method", "endpoint"],
    buckets=(0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5),
)

memory_hog = []
force_error_mode = False
artificial_latency_ms = 0
cpu_stress_enabled = False


def _cpu_burn_worker() -> None:
    """Background worker burning CPU cycles when cpu_stress_enabled is True."""
    while cpu_stress_enabled:
        _ = sum(i * i for i in range(10000))


@app.get("/healthz")
def healthz():
    return {"status": "ok"}


@app.get("/api/work")
def work():
    start = time.perf_counter()
    try:
        if artificial_latency_ms > 0:
            time.sleep(artificial_latency_ms / 1000.0)

        if force_error_mode:
            REQUEST_COUNT.labels(method="GET", endpoint="/api/work", status="500").inc()
            return Response(
                content='{"error": "simulated failure"}',
                status_code=500,
                media_type="application/json",
            )

        REQUEST_COUNT.labels(method="GET", endpoint="/api/work", status="200").inc()
        return {
            "status": "healthy",
            "allocated_mb": len(memory_hog) * 10,
            "latency_ms": artificial_latency_ms,
            "cpu_stress": cpu_stress_enabled,
        }
    finally:
        elapsed = time.perf_counter() - start
        REQUEST_LATENCY.labels(method="GET", endpoint="/api/work").observe(elapsed)


@app.post("/chaos/memory")
def allocate_memory(mb: int = 20):
    chunks = max(1, mb // 10)
    for _ in range(chunks):
        memory_hog.append(bytearray(10 * 1024 * 1024))
    return {"allocated_total_mb": len(memory_hog) * 10}


@app.post("/chaos/error")
def toggle_error(enable: bool = True):
    global force_error_mode
    force_error_mode = enable
    return {"force_error_mode": force_error_mode}


@app.post("/chaos/latency")
def set_latency(ms: int = 300):
    global artificial_latency_ms
    artificial_latency_ms = max(0, ms)
    return {"artificial_latency_ms": artificial_latency_ms}


@app.post("/chaos/cpu")
def toggle_cpu_stress(enable: bool = True):
    global cpu_stress_enabled
    was_enabled = cpu_stress_enabled
    cpu_stress_enabled = enable
    if enable and not was_enabled:
        threading.Thread(target=_cpu_burn_worker, daemon=True).start()
    return {"cpu_stress_enabled": cpu_stress_enabled}


@app.get("/metrics")
def metrics():
    return Response(content=generate_latest(), media_type=CONTENT_TYPE_LATEST)
