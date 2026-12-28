#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BIN_DIR="${HOME}/.local/bin"
MAN_DIR="${HOME}/.local/share/man/man1"
PRIMARY="${BIN_DIR}/pau"
ALIAS="${BIN_DIR}/portaudit"

chmod +x "${SCRIPT_DIR}/portaudit.py"
mkdir -p "${BIN_DIR}" "${MAN_DIR}"
ln -sf "${SCRIPT_DIR}/portaudit.py" "${PRIMARY}"
ln -sf "${SCRIPT_DIR}/portaudit.py" "${ALIAS}"
ln -sf "${SCRIPT_DIR}/man/pau.1" "${MAN_DIR}/pau.1"
ln -sf "${SCRIPT_DIR}/man/pau.1" "${MAN_DIR}/portaudit.1"

echo "Installed pau -> ${PRIMARY}"
echo "Installed alias portaudit -> ${ALIAS}"
echo "Installed man pages -> ${MAN_DIR}/pau.1, ${MAN_DIR}/portaudit.1"
if [[ ":${PATH}:" != *":${BIN_DIR}:"* ]]; then
  echo "Note: ${BIN_DIR} is not currently in your PATH. Add this to your shell profile:"
  echo "  export PATH=\"\$HOME/.local/bin:\$PATH\""
fi
echo "Run 'pau' for a port exposure audit, 'pau --help' for options, or 'man pau' for the manual page."
