#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
URL="http://127.0.0.1:8787"
STANDALONE=0
PROBE_PORT="19999"
SKIP_NETWORK=0

usage() {
  cat <<'EOF'
Uso: ./scripts/test-live.sh [opções]

Executa cenários seguros e controlados de detecção de ataques em tempo real
contra um Artha Hub já em execução ou em ambiente temporário isolado.

Opções:
  --url <URL>           URL do Artha Hub (padrão: http://127.0.0.1:8787)
  --standalone          Sobe Hub + Agent temporários em 127.0.0.1:18787 e limpa ao sair
  --probe-port <PORTA>  Porta TCP aberta brevemente no teste NewListener (padrão: 19999)
  --skip-network        Evita tráfego externo de fallback (ex.: example.com e 1.1.1.1)
  -h, --help            Exibe esta ajuda
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --url)
      URL="${2:?--url requer uma URL}"
      shift 2
      ;;
    --standalone)
      STANDALONE=1
      shift
      ;;
    --probe-port)
      PROBE_PORT="${2:?--probe-port requer um número}"
      shift 2
      ;;
    --skip-network)
      SKIP_NETWORK=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "[artha-live] Opção desconhecida: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

URL="${URL%/}"
HUB_PID=""
AGENT_PID=""
PROBE_PID=""
TMP_DIR=""

cleanup() {
  if [[ -n "$PROBE_PID" ]]; then
    kill "$PROBE_PID" 2>/dev/null || true
    wait "$PROBE_PID" 2>/dev/null || true
  fi
  if [[ -n "$AGENT_PID" ]]; then
    kill "$AGENT_PID" 2>/dev/null || true
    wait "$AGENT_PID" 2>/dev/null || true
  fi
  if [[ -n "$HUB_PID" ]]; then
    kill "$HUB_PID" 2>/dev/null || true
    wait "$HUB_PID" 2>/dev/null || true
  fi
  if [[ -n "$TMP_DIR" && -d "$TMP_DIR" ]]; then
    rm -rf "$TMP_DIR"
  fi
}
trap cleanup SIGINT SIGTERM EXIT

TMP_DIR="$(mktemp -d /tmp/artha-live.XXXXXX)"

PASS_COUNT=0
SKIP_COUNT=0
FAIL_COUNT=0
SUMMARY=()

record_result() {
  local status="$1"
  local name="$2"
  local detail="$3"
  SUMMARY+=("$status|$name|$detail")
  case "$status" in
    PASS) PASS_COUNT=$((PASS_COUNT + 1)) ;;
    SKIP) SKIP_COUNT=$((SKIP_COUNT + 1)) ;;
    FAIL) FAIL_COUNT=$((FAIL_COUNT + 1)) ;;
  esac
  printf '[%s] %s — %s\n' "$status" "$name" "$detail"
}

alert_exists() {
  local kind="$1"
  local needle="$2"
  local json_body
  json_body="$(curl -fsS --max-time 2 "$URL/api/alerts" 2>/dev/null || true)"
  if [[ -z "$json_body" ]]; then
    return 1
  fi
  python3 -c '
import json, sys
alerts = json.loads(sys.argv[1])
kind, needle = sys.argv[2], sys.argv[3].lower()
for a in alerts:
    if a.get("kind") != kind:
        continue
    if not needle:
        print(a.get("title", ""))
        sys.exit(0)
    hay = json.dumps(a, ensure_ascii=False).lower()
    if needle in hay:
        print(a.get("title", ""))
        sys.exit(0)
sys.exit(1)
' "$json_body" "$kind" "$needle" 2>/dev/null
}

wait_for_alert() {
  local kind="$1"
  local needle="$2"
  local attempts="${3:-15}"
  local hit=""
  for _ in $(seq 1 "$attempts"); do
    if hit="$(alert_exists "$kind" "$needle")"; then
      printf '%s' "$hit"
      return 0
    fi
    sleep 0.25
  done
  return 1
}

if [[ "$STANDALONE" -eq 1 ]]; then
  BIND="127.0.0.1:18787"
  URL="http://$BIND"
  HUB_BIN="$ROOT_DIR/target/release/artha-hub"
  AGENT_BIN="$ROOT_DIR/target/release/artha-agent"
  STATIC_DIR="$ROOT_DIR/web/dist"
  INTEL_FILE="$ROOT_DIR/config/threat-intel.example.txt"

  if [[ ! -x "$HUB_BIN" || ! -x "$AGENT_BIN" ]]; then
    echo "[artha-live] Compilando binários release..."
    (cd "$ROOT_DIR" && cargo build --release)
  fi

  TMP_DB="$TMP_DIR/artha.db"
  TMP_LOG_DIR="$TMP_DIR/logs"
  mkdir -p "$TMP_LOG_DIR"

  echo "[artha-live] Subindo Artha Hub + Agent temporários em $URL (--no-notify)..."
  "$HUB_BIN" --bind "$BIND" --db "$TMP_DB" --static-dir "$STATIC_DIR" --no-notify --threat-intel "$INTEL_FILE" >"$TMP_LOG_DIR/hub.log" 2>&1 &
  HUB_PID=$!

  READY=0
  for _ in $(seq 1 40); do
    if curl -fsS --max-time 1 "$URL/api/health" >/dev/null 2>&1; then
      READY=1
      break
    fi
    sleep 0.2
  done
  if [[ "$READY" -ne 1 ]]; then
    echo "[artha-live] Erro: Hub temporário não subiu em $URL." >&2
    cat "$TMP_LOG_DIR/hub.log" >&2 || true
    exit 1
  fi

  "$AGENT_BIN" --hub-url "ws://$BIND/ws/agent" >"$TMP_LOG_DIR/agent.log" 2>&1 &
  AGENT_PID=$!
fi

# 1. Saúde & Dispositivo Online
HEALTH_JSON="$(curl -fsS --max-time 3 "$URL/api/health" || true)"
if [[ -z "$HEALTH_JSON" ]]; then
  record_result "FAIL" "Saúde & Dispositivo" "Não foi possível acessar $URL/api/health (inicie com ./scripts/start.sh ou use --standalone)"
  exit 1
fi

INTEL_COUNT="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1]).get("threat_intel_indicators", 0))' "$HEALTH_JSON")"

ONLINE_INFO=""
for _ in $(seq 1 25); do
  ONLINE_INFO="$(curl -fsS --max-time 2 "$URL/api/devices" 2>/dev/null | python3 -c '
import json, sys
devs = json.load(sys.stdin)
online = [d for d in devs if d.get("online")]
if not online:
    sys.exit(1)
d = online[0]
caps = d.get("capabilities", {})
print(d.get("hostname", "?"), "1" if caps.get("deep_packet") else "0")
' 2>/dev/null || true)"
  if [[ -n "$ONLINE_INFO" ]]; then
    break
  fi
  sleep 0.25
done

if [[ -z "$ONLINE_INFO" ]]; then
  record_result "FAIL" "Saúde & Dispositivo" "Nenhum agente online encontrado em $URL/api/devices"
  exit 1
fi

HOSTNAME_ONLINE="${ONLINE_INFO% *}"
DEEP_PACKET="${ONLINE_INFO#* }"
record_result "PASS" "Saúde & Dispositivo" "host=$HOSTNAME_ONLINE, deep_packet=$DEEP_PACKET, threat_intel_indicators=$INTEL_COUNT"

# Garante que o baseline inicial (2 coletas de 500ms) já fechou
if [[ "$STANDALONE" -eq 1 ]]; then
  sleep 2
fi

# 2. NewListener (porta aberta temporariamente fora de loopback)
python3 -m http.server "$PROBE_PORT" --bind 0.0.0.0 >/dev/null 2>&1 &
PROBE_PID=$!
if HIT="$(wait_for_alert "new_listener" "$PROBE_PORT" 16)"; then
  record_result "PASS" "NewListener" "$HIT"
else
  record_result "FAIL" "NewListener" "Alerta não apareceu para porta TCP $PROBE_PORT"
fi
kill "$PROBE_PID" 2>/dev/null || true
wait "$PROBE_PID" 2>/dev/null || true
PROBE_PID=""

# 3. SuspiciousProcessNetwork (executável em /tmp/)
TMP_CURL="$TMP_DIR/artha-live-test-curl"
cp /usr/bin/curl "$TMP_CURL"
chmod +x "$TMP_CURL"

"$TMP_CURL" -sS --connect-timeout 2 --max-time 3 http://192.0.2.1 -o /dev/null >/dev/null 2>&1 &
CURL_PID=$!
if HIT="$(wait_for_alert "suspicious_process_network" "artha-live-test-curl" 12)"; then
  record_result "PASS" "SuspiciousProcessNetwork" "$HIT"
  kill "$CURL_PID" 2>/dev/null || true
  wait "$CURL_PID" 2>/dev/null || true
else
  wait "$CURL_PID" 2>/dev/null || true
  if [[ "$SKIP_NETWORK" -eq 0 ]]; then
    "$TMP_CURL" -sS --limit-rate 1K --connect-timeout 3 --max-time 3 https://example.com -o /dev/null >/dev/null 2>&1 &
    CURL_PID=$!
    if HIT="$(wait_for_alert "suspicious_process_network" "artha-live-test-curl" 14)"; then
      record_result "PASS" "SuspiciousProcessNetwork" "$HIT (via fallback example.com)"
    else
      record_result "FAIL" "SuspiciousProcessNetwork" "Executável em /tmp/ não gerou alerta (verifique saída de rede)"
    fi
    kill "$CURL_PID" 2>/dev/null || true
    wait "$CURL_PID" 2>/dev/null || true
  else
    record_result "SKIP" "SuspiciousProcessNetwork" "192.0.2.1 não reteve socket e --skip-network está ativo"
  fi
fi
rm -f "$TMP_CURL"
TMP_CURL=""

# 4. ThreatIntelMatch (RFC 5737 / RFC 2606)
if [[ "$INTEL_COUNT" -gt 0 ]]; then
  curl -sS --connect-timeout 2 --max-time 3 http://203.0.113.66 -o /dev/null >/dev/null 2>&1 &
  TI_PID=$!
  if [[ "$DEEP_PACKET" -eq 1 ]]; then
    getent hosts malware-test.invalid >/dev/null 2>&1 || true
  fi
  if HIT="$(wait_for_alert "threat_intel_match" "" 14)"; then
    record_result "PASS" "ThreatIntelMatch" "$HIT"
  else
    record_result "FAIL" "ThreatIntelMatch" "Nenhum alerta threat_intel_match detectado (203.0.113.66 pode ter retornado erro imediato sem rota)"
  fi
  kill "$TI_PID" 2>/dev/null || true
  wait "$TI_PID" 2>/dev/null || true
else
  record_result "SKIP" "ThreatIntelMatch" "Hub sem indicadores carregados (use --demo-intel ou --threat-intel)"
fi

# 5. SuspiciousTls (TLS sem SNI — requer CAP_NET_RAW)
if [[ "$DEEP_PACKET" -ne 1 ]]; then
  record_result "SKIP" "SuspiciousTls" "Requer Modo Profundo (execute ./scripts/grant-caps.sh)"
elif [[ "$SKIP_NETWORK" -eq 1 ]]; then
  record_result "SKIP" "SuspiciousTls" "Ignorado por --skip-network"
else
  curl -sk --connect-timeout 2 --max-time 3 https://1.1.1.1 -o /dev/null >/dev/null 2>&1 || true
  if HIT="$(wait_for_alert "suspicious_tls" "1.1.1.1" 14)"; then
    record_result "PASS" "SuspiciousTls" "$HIT"
  else
    record_result "FAIL" "SuspiciousTls" "TLS sem SNI para 1.1.1.1 não gerou alerta"
  fi
fi

echo ""
echo "=== Resumo do Teste em Tempo Real ==="
for row in "${SUMMARY[@]}"; do
  IFS='|' read -r st nm dt <<< "$row"
  printf '  %-4s  %-26s  %s\n' "$st" "$nm" "$dt"
done
echo "Total: PASS=$PASS_COUNT SKIP=$SKIP_COUNT FAIL=$FAIL_COUNT"

if [[ "$FAIL_COUNT" -gt 0 ]]; then
  exit 1
fi
