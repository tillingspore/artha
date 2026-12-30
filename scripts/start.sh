#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CONFIG="${ARTHA_CONFIG:-}"
BIND=""
DB_PATH=""
STATIC_DIR="${ARTHA_STATIC_DIR:-$ROOT_DIR/web/dist}"
THREAT_INTEL="${ARTHA_THREAT_INTEL:-}"
TOKEN="${ARTHA_TOKEN:-}"
POLL_MS=""
NO_NOTIFY=0
NO_PCAP=0
NO_AUTH=0
OPEN_BROWSER=0
REBUILD=0

usage() {
  cat <<'EOF'
Uso: ./scripts/start.sh [opções]

Inicia o Artha Hub e o Artha Agent localmente.

Opções:
  --config <ARQUIVO>       Configuração TOML para Hub e Agent (ou $ARTHA_CONFIG)
  --bind <IP:PORTA>        Endereço HTTP/WS do Hub (padrão: 127.0.0.1:8787 ou $ARTHA_HUB_BIND)
  --db <CAMINHO>           Arquivo SQLite do Hub (padrão: ./artha.db ou $ARTHA_DB)
  --threat-intel <ARQ>     Base local de Threat Intelligence (texto ou JSON; ou $ARTHA_THREAT_INTEL)
  --demo-intel             Atalho para carregar ./config/threat-intel.example.txt
  --token <TOKEN>          Token de autenticação Hub <-> Agent (ou $ARTHA_TOKEN)
  --poll-ms <MS>           Intervalo de coleta do agente em ms (padrão: 500)
  --no-notify              Desativa notificações desktop (notify-send)
  --no-pcap                Desativa captura profunda AF_PACKET no agente
  --no-auth                Desativa leitura de falhas de autenticação via journalctl
  --open                   Abre http://<BIND> no navegador padrão (xdg-open)
  --rebuild                Força recompilação de target/release e web/dist
  -h, --help               Exibe esta ajuda
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --config)
      CONFIG="${2:?--config requer um arquivo}"
      shift 2
      ;;
    --bind)
      BIND="${2:?--bind requer um valor}"
      shift 2
      ;;
    --db)
      DB_PATH="${2:?--db requer um valor}"
      shift 2
      ;;
    --threat-intel)
      THREAT_INTEL="${2:?--threat-intel requer um caminho}"
      shift 2
      ;;
    --demo-intel)
      THREAT_INTEL="$ROOT_DIR/config/threat-intel.example.txt"
      shift
      ;;
    --token)
      TOKEN="${2:?--token requer um valor}"
      shift 2
      ;;
    --poll-ms)
      POLL_MS="${2:?--poll-ms requer um número}"
      shift 2
      ;;
    --no-notify)
      NO_NOTIFY=1
      shift
      ;;
    --no-pcap)
      NO_PCAP=1
      shift
      ;;
    --no-auth)
      NO_AUTH=1
      shift
      ;;
    --open)
      OPEN_BROWSER=1
      shift
      ;;
    --rebuild)
      REBUILD=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "[artha] Opção desconhecida: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

HUB_BIN="$ROOT_DIR/target/release/artha-hub"
AGENT_BIN="$ROOT_DIR/target/release/artha-agent"

if [[ "$REBUILD" -eq 1 || ! -x "$HUB_BIN" || ! -x "$AGENT_BIN" ]]; then
  echo "[artha] Compilando binários release (artha-hub e artha-agent)..."
  (cd "$ROOT_DIR" && cargo build --release)
fi

if [[ "$REBUILD" -eq 1 || ! -f "$STATIC_DIR/index.html" ]]; then
  echo "[artha] Compilando Dashboard Web em web/dist..."
  (cd "$ROOT_DIR/web" && { [[ -d node_modules ]] || npm install; } && npm run build)
fi

if [[ -n "$THREAT_INTEL" && ! -f "$THREAT_INTEL" ]]; then
  echo "[artha] Erro: arquivo de Threat Intelligence não encontrado: $THREAT_INTEL" >&2
  exit 1
fi

if [[ "$NO_PCAP" -eq 1 ]]; then
  echo "[artha] Modo de captura: Desativado (--no-pcap)"
elif command -v getcap >/dev/null 2>&1 && getcap "$AGENT_BIN" 2>/dev/null | grep -q 'cap_net_raw'; then
  echo "[artha] Modo de captura: PROFUNDO (CAP_NET_RAW ativo — UDP P2P, DNS, TLS SNI, Port Scan/Flood)"
else
  echo "[artha] Modo de captura: PADRÃO (sem privilégios — execute ./scripts/grant-caps.sh para Modo Profundo)"
fi

HUB_ARGS=()
AGENT_ARGS=()
if [[ -n "$CONFIG" ]]; then
  HUB_ARGS+=(--config "$CONFIG")
  AGENT_ARGS+=(--config "$CONFIG")
fi
if [[ -n "$BIND" ]]; then
  HUB_ARGS+=(--bind "$BIND")
fi
if [[ -n "$DB_PATH" ]]; then
  HUB_ARGS+=(--db "$DB_PATH")
fi
if [[ -n "$POLL_MS" ]]; then
  AGENT_ARGS+=(--poll-ms "$POLL_MS")
fi
if [[ -n "$THREAT_INTEL" ]]; then
  HUB_ARGS+=(--threat-intel "$THREAT_INTEL")
  echo "[artha] Threat Intelligence: $THREAT_INTEL"
fi
IFS= read -r BIND < <("$HUB_BIN" "${HUB_ARGS[@]}" --print-bind)
if [[ "$BIND" == 0.0.0.0:* ]]; then
  LOCAL_TARGET="127.0.0.1:${BIND#0.0.0.0:}"
elif [[ "$BIND" == \[::\]:* ]]; then
  LOCAL_TARGET="[::1]:${BIND#\[::\]:}"
else
  LOCAL_TARGET="$BIND"
fi
if [[ "$LOCAL_TARGET" != "$BIND" ]]; then
  echo "[artha] Hub escutando em $BIND (healthcheck, agente local e navegador via $LOCAL_TARGET)"
fi
if [[ "$NO_NOTIFY" -eq 1 ]]; then
  HUB_ARGS+=(--no-notify)
fi

if [[ "$NO_PCAP" -eq 1 ]]; then
  AGENT_ARGS+=(--no-pcap)
fi
if [[ "$NO_AUTH" -eq 1 ]]; then
  AGENT_ARGS+=(--no-auth)
fi

HUB_PID=""
AGENT_PID=""
CLEANED=0

cleanup() {
  if [[ "$CLEANED" -eq 1 ]]; then
    return
  fi
  CLEANED=1
  echo ""
  echo "[artha] Encerrando Artha Hub e Agent..."
  if [[ -n "$AGENT_PID" ]]; then
    kill "$AGENT_PID" 2>/dev/null || true
    wait "$AGENT_PID" 2>/dev/null || true
  fi
  if [[ -n "$HUB_PID" ]]; then
    kill "$HUB_PID" 2>/dev/null || true
    wait "$HUB_PID" 2>/dev/null || true
  fi
}
trap cleanup SIGINT SIGTERM EXIT

export ARTHA_DEFAULT_DB="$ROOT_DIR/artha.db"
export ARTHA_DEFAULT_STATIC_DIR="$ROOT_DIR/web/dist"
export ARTHA_DEFAULT_HUB_URL="ws://$LOCAL_TARGET/ws/agent"

if [[ -n "$TOKEN" ]]; then
  ARTHA_TOKEN="$TOKEN" "$HUB_BIN" "${HUB_ARGS[@]}" &
else
  "$HUB_BIN" "${HUB_ARGS[@]}" &
fi
HUB_PID=$!

# Aguarda a resposta HTTP local (403 também indica que o modo Cloudflare-only está pronto).
HEALTH_OK=0
for (( attempt = 0; attempt < 40; attempt++ )); do
  if ! kill -0 "$HUB_PID" 2>/dev/null; then
    echo "[artha] Erro: artha-hub encerrou inesperadamente." >&2
    exit 1
  fi
  if curl -sS --max-time 1 "http://$LOCAL_TARGET/api/health" >/dev/null 2>&1; then
    HEALTH_OK=1
    break
  fi
  sleep 0.2
done

if [[ "$HEALTH_OK" -ne 1 ]]; then
  echo "[artha] Erro: artha-hub não respondeu em http://$LOCAL_TARGET/api/health dentro de 8s." >&2
  exit 1
fi

if [[ -n "$TOKEN" ]]; then
  ARTHA_TOKEN="$TOKEN" "$AGENT_BIN" "${AGENT_ARGS[@]}" &
else
  "$AGENT_BIN" "${AGENT_ARGS[@]}" &
fi
AGENT_PID=$!

echo "[artha] Dashboard Web disponível em: http://$LOCAL_TARGET"
if [[ "$LOCAL_TARGET" != "$BIND" ]]; then
  echo "[artha] Bind do Hub: $BIND"
fi
echo "[artha] Teste de alertas em outro terminal: ./scripts/test-live.sh --url http://$LOCAL_TARGET"
echo "[artha] Pressione Ctrl+C para encerrar."

if [[ "$OPEN_BROWSER" -eq 1 ]] && command -v xdg-open >/dev/null 2>&1; then
  xdg-open "http://$LOCAL_TARGET" >/dev/null 2>&1 &
fi

wait -n "$HUB_PID" "$AGENT_PID" 2>/dev/null || wait "$HUB_PID" "$AGENT_PID" || true
