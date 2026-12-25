#!/usr/bin/env bash
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BIN_DIR="${AEK_BIN_DIR:-$HOME/.local/bin}"
LIB_DIR="${AEK_LIB_DIR:-$HOME/.local/share/agent-evidence-kit}"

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
