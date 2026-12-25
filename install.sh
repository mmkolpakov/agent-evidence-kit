#!/usr/bin/env bash
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PREFIX_DIR="${AEK_PREFIX:-${PREFIX:-$HOME/.local}}"
BIN_DIR="${AEK_BIN_DIR:-${AGENT_BIN_DIR:-$PREFIX_DIR/bin}}"
LIB_DIR="${AEK_LIB_DIR:-$PREFIX_DIR/share/agent-evidence-kit}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --prefix)
      [[ $# -ge 2 && -n "$2" ]] || { echo "Error: --prefix requires a directory argument." >&2; exit 2; }
      PREFIX_DIR="$2"
      BIN_DIR="$PREFIX_DIR/bin"
      LIB_DIR="$PREFIX_DIR/share/agent-evidence-kit"
      shift 2
      ;;
    --prefix=*)
      PREFIX_DIR="${1#--prefix=}"
      BIN_DIR="$PREFIX_DIR/bin"
      LIB_DIR="$PREFIX_DIR/share/agent-evidence-kit"
      shift
      ;;
    *)
      echo "Usage: $0 [--prefix DIR]" >&2
      exit 2
      ;;
  esac
done

mkdir -p "$BIN_DIR" "$LIB_DIR"
rm -rf "$LIB_DIR/agent_evidence_kit" "$LIB_DIR/schemas" "$LIB_DIR/fragments" "$LIB_DIR/skills"
cp -R "$REPO_DIR/agent_evidence_kit" "$LIB_DIR/agent_evidence_kit"
cp -R "$REPO_DIR/schemas" "$LIB_DIR/schemas"
cp -R "$REPO_DIR/fragments" "$LIB_DIR/fragments"
cp -R "$REPO_DIR/skills" "$LIB_DIR/skills"

cat > "$BIN_DIR/agent-evidence-kit" <<EOF
#!/usr/bin/env bash
exec env PYTHONPATH="$LIB_DIR\${PYTHONPATH:+:\$PYTHONPATH}" python3 -m agent_evidence_kit "\$@"
EOF
chmod +x "$BIN_DIR/agent-evidence-kit"
ln -sf "$BIN_DIR/agent-evidence-kit" "$BIN_DIR/aek"

echo "Installed: $BIN_DIR/agent-evidence-kit (alias: $BIN_DIR/aek)"
