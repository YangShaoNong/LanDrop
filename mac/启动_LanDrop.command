#!/bin/zsh
set -euo pipefail
cd "${0:A:h:h}"
echo "正在启动 LanDrop 局域网快传 (macOS)..."
for py in "$HOME/.landrop-venv/bin/python3" /Library/Frameworks/Python.framework/Versions/Current/bin/python3 /opt/homebrew/bin/python3 /usr/local/bin/python3 /Library/Developer/CommandLineTools/usr/bin/python3; do
  [[ -x "$py" ]] || continue
  if "$py" -EB -c 'import ssl,sys,cryptography; from cryptography import x509; from cryptography.hazmat.primitives.asymmetric import ec; sys.exit(0 if sys.version_info >= (3,10) and ssl.HAS_TLSv1_3 and int(cryptography.__version__.split(".")[0]) >= 43 else 1)' 2>/dev/null; then
    exec "$py" -EB "$PWD/landrop.py" "$@"
  fi
done
echo '需要支持 TLS 1.3 的 Python 3.10+ 和 cryptography 43+。请按 README 设置 ~/.landrop-venv。' >&2
exit 1
