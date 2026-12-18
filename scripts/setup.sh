#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
NAMESPACE="${NAMESPACE:-default}"
MON_NAMESPACE="${MON_NAMESPACE:-monitoring}"
HELM_RELEASE="${HELM_RELEASE:-kps}"

require_cmd() {
  if ! command -v "$1" >/dev/null 2>&1; then
    echo "Missing required command: $1" >&2
    exit 1
  fi
}

extract_image() {
  awk '$1 == "image:" {print $2; exit}' "$1" | tr -d "\"'\r"
}

for cmd in minikube kubectl helm docker go; do
  require_cmd "$cmd"
done

echo "[1/7] Ensuring Minikube is running..."
if ! minikube status >/dev/null 2>&1; then
  minikube start --driver=docker
fi

DEMO_IMAGE="$(extract_image "$ROOT_DIR/manifests/demo-app.yaml")"
OPERATOR_IMAGE="$(extract_image "$ROOT_DIR/manifests/operator.yaml")"

echo "[2/7] Building container images on host Docker..."
echo "      demo-app -> $DEMO_IMAGE"
docker build -t "$DEMO_IMAGE" "$ROOT_DIR/demo-app"
echo "      operator -> $OPERATOR_IMAGE"
docker build -t "$OPERATOR_IMAGE" "$ROOT_DIR/operator"

echo "[3/7] Loading images into Minikube..."
minikube image load "$DEMO_IMAGE"
minikube image load "$OPERATOR_IMAGE"

echo "[4/7] Ensuring Prometheus stack ($HELM_RELEASE in $MON_NAMESPACE)..."
if ! helm status "$HELM_RELEASE" -n "$MON_NAMESPACE" >/dev/null 2>&1; then
  helm repo add prometheus-community https://prometheus-community.github.io/helm-charts --force-update
  helm repo update prometheus-community
  helm upgrade --install "$HELM_RELEASE" prometheus-community/kube-prometheus-stack \
    --namespace "$MON_NAMESPACE" \
    --create-namespace \
    --wait \
    --timeout 5m
fi
until kubectl get pod -l app.kubernetes.io/name=prometheus -n "$MON_NAMESPACE" --no-headers 2>/dev/null | grep -q .; do
  echo "      Waiting for Prometheus pod to be created..."
  sleep 3
done
kubectl wait --for=condition=ready pod \
  -l app.kubernetes.io/name=prometheus \
  -n "$MON_NAMESPACE" \
  --timeout=180s

echo "[5/7] Applying CRD, demo-app, HealingPolicy, and operator manifests..."
kubectl apply -f "$ROOT_DIR/manifests/crd-healingpolicy.yaml"
kubectl wait --for=condition=Established crd/healingpolicies.kubeguard.io --timeout=60s

kubectl apply -f "$ROOT_DIR/manifests/demo-app.yaml"
kubectl apply -f "$ROOT_DIR/manifests/operator.yaml"
kubectl apply -f "$ROOT_DIR/manifests/demo-healingpolicy.yaml"

echo "[6/7] Waiting for rollouts and initial reconciliation..."
kubectl rollout status deployment/demo-app -n "$NAMESPACE" --timeout=120s
kubectl rollout status deployment/kubeguard-operator -n "$NAMESPACE" --timeout=120s
kubectl wait --for=condition=Ready=True hp/demo-app-policy -n "$NAMESPACE" --timeout=90s

echo "[7/7] Building Go load generator..."
if [[ ! -x "$ROOT_DIR/loadtest/loadgen" ]]; then
  (cd "$ROOT_DIR/loadtest" && go build -o loadgen .)
fi

cat <<'EOF'

KubeGuard is running in-cluster and demo-app-policy is Ready.

Useful next commands:
  kubectl logs -f deployment/kubeguard-operator -n default
  kubectl get hp demo-app-policy -n default
  kubectl get svc demo-app -n default

To expose demo-app on 127.0.0.1:8000 (leave open in its own terminal):
  minikube tunnel

Then in another terminal, trigger chaos:
  ./loadtest/loadgen -url http://127.0.0.1:8000 -chaos latency -ms 350
  ./loadtest/loadgen -url http://127.0.0.1:8000 -rps 10 -workers 5 -duration 25s
EOF
