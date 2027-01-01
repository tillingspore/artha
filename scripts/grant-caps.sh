#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
AGENT_BIN="$ROOT_DIR/target/release/artha-agent"

if [[ ! -x "$AGENT_BIN" ]]; then
  echo "[artha] Compilando artha-agent em modo release..."
  (cd "$ROOT_DIR" && cargo build --release --bin artha-agent)
fi

ENFORCE=false
if [[ "${1:-}" == "--enforce" ]]; then
  ENFORCE=true
elif [[ $# -gt 0 ]]; then
  echo "[artha] Uso: $0 [--enforce]" >&2
  exit 2
fi

if [[ "$ENFORCE" == true ]]; then
  echo "[artha] AVISO: --enforce concede cap_net_admin e ativa a aplicação opt-in de bans via nftables."
  echo "[artha] Isso pode interferir no tráfego. O modo padrão permanece passive."
  echo "[artha] O agente eleva apenas CAP_NET_ADMIN como ambient capability para o filho nft (sem cap_setpcap e sem alterar /usr/bin/nft)."
  echo "[artha] Em uso via systemd, prefira AmbientCapabilities=CAP_NET_RAW CAP_NET_ADMIN na unit do serviço."
  echo "[artha] Aplicando cap_net_raw,cap_net_admin=ep em:"
  echo "        $AGENT_BIN"
  sudo setcap cap_net_raw,cap_net_admin=ep "$AGENT_BIN"
else
  echo "[artha] Aplicando capacidade de menor privilégio (cap_net_raw=ep) em:"
  echo "        $AGENT_BIN"
  sudo setcap cap_net_raw=ep "$AGENT_BIN"
fi
echo "[artha] Isso permite captura passiva via AF_PACKET (fluxos UDP P2P, Port Scan SYN/Stealth e Flood)"
if [[ "$ENFORCE" == false ]]; then
  echo "        sem executar o processo inteiro como root e sem conceder cap_net_admin."
fi

echo "[artha] Verificando capacidades:"
getcap "$AGENT_BIN"
