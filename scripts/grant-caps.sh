#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
AGENT_BIN="$ROOT_DIR/target/release/artha-agent"

if [[ ! -x "$AGENT_BIN" ]]; then
  echo "[artha] Compilando artha-agent em modo release..."
  (cd "$ROOT_DIR" && cargo build --release --bin artha-agent)
fi

echo "[artha] Aplicando capacidade de menor privilégio (cap_net_raw=ep) em:"
echo "        $AGENT_BIN"
echo "[artha] Isso permite captura passiva via AF_PACKET (fluxos UDP P2P, Port Scan SYN/Stealth e Flood)"
echo "        sem executar o processo inteiro como root e sem conceder cap_net_admin."
sudo setcap cap_net_raw=ep "$AGENT_BIN"

echo "[artha] Verificando capacidades:"
getcap "$AGENT_BIN"
