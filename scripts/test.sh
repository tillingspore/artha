#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DO_BUILD=0
DO_LIVE=0

usage() {
  cat <<'EOF'
Uso: ./scripts/test.sh [opções]

Executa a suíte oficial de testes automatizados do projeto Artha (Rust + Vitest).

Opções:
  --build     Também executa build de produção (web/dist e cargo build --release)
  --live      Também executa ./scripts/test-live.sh --standalone
  --all       Executa testes + builds + teste ao vivo standalone
  -h, --help  Exibe esta ajuda
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --build)
      DO_BUILD=1
      shift
      ;;
    --live)
      DO_LIVE=1
      shift
      ;;
    --all)
      DO_BUILD=1
      DO_LIVE=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "[artha-test] Opção desconhecida: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

echo "=== [1] Testes Rust (cargo test --workspace) ==="
(cd "$ROOT_DIR" && cargo test --workspace)

echo ""
echo "=== [2] Testes Frontend (web / Vitest) ==="
(cd "$ROOT_DIR/web" && npm test)

if [[ "$DO_BUILD" -eq 1 ]]; then
  echo ""
  echo "=== [3] Build Web (tsc + vite build) ==="
  (cd "$ROOT_DIR/web" && npm run build)

  echo ""
  echo "=== [4] Build Release Rust (cargo build --release) ==="
  (cd "$ROOT_DIR" && cargo build --release)
fi

if [[ "$DO_LIVE" -eq 1 ]]; then
  echo ""
  echo "=== [5] Teste de Detecção em Tempo Real (--standalone) ==="
  "$ROOT_DIR/scripts/test-live.sh" --standalone
fi

echo ""
echo "[artha-test] Todas as etapas selecionadas foram concluídas com sucesso."
