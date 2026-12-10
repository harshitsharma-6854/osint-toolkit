#!/usr/bin/env bash
set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "$0")" && pwd)"
BIN_DIR="${HOME}/.local/bin"
TARGET_BIN="${BIN_DIR}/osint-recon"

mkdir -p "${BIN_DIR}"
cat > "${TARGET_BIN}" <<EOF
#!/usr/bin/env bash
exec python3 "${PROJECT_DIR}/osint.py" "\$@"
EOF
chmod +x "${TARGET_BIN}" "${PROJECT_DIR}/osint.py" "${PROJECT_DIR}/run.sh"

echo "[+] Installed 'osint-recon' command -> ${TARGET_BIN}"
if [[ ":${PATH}:" != *":${BIN_DIR}:"* ]]; then
  echo "[!] Note: Add ${BIN_DIR} to your PATH if 'osint-recon' is not found:"
  echo "    echo 'export PATH=\"\$HOME/.local/bin:\$PATH\"' >> ~/.zshrc && source ~/.zshrc"
  echo "    (or ~/.bashrc if using bash)"
fi
echo "[+] Run 'osint-recon' from anywhere to open the interactive menu."
