#!/bin/sh
set -eu

REPO="ADPer0705/outpost"
INSTALL_DIR="${INSTALL_DIR:-$HOME/.local/bin}"
UNIT_DIR="${UNIT_DIR:-$HOME/.config/systemd/user}"
WITH_SYSTEMD=0

for arg in "$@"; do
  case "$arg" in
    --with-systemd)
      WITH_SYSTEMD=1
      ;;
    -h|--help)
      cat <<'EOF'
Usage: install.sh [--with-systemd]

Environment variables:
  OUTPOST_VERSION  Tag to install (e.g. v2.1.0). Defaults to latest GitHub release.
  INSTALL_DIR      Destination directory for binaries (default: ~/.local/bin).
EOF
      exit 0
      ;;
    *)
      echo "error: unknown argument '$arg'" >&2
      exit 1
      ;;
  esac
done

need_cmd() {
  if ! command -v "$1" >/dev/null 2>&1; then
    echo "error: required command '$1' not found" >&2
    exit 1
  fi
}

need_cmd curl
need_cmd tar
need_cmd sha256sum
need_cmd install

OS=$(uname -s)
ARCH=$(uname -m)

case "$OS" in
  Linux) OS_TAG="linux" ;;
  *)
    echo "error: unsupported OS '$OS' (Outpost requires Linux for Bubblewrap, seccomp, and Landlock)" >&2
    exit 1
    ;;
esac

case "$ARCH" in
  x86_64|amd64) ARCH_TAG="amd64" ;;
  *)
    echo "error: unsupported architecture '$ARCH' (only linux/amd64 prebuilt releases are published)" >&2
    exit 1
    ;;
esac

if [ -z "${OUTPOST_VERSION:-}" ]; then
  TAG=$(curl -fsSL "https://api.github.com/repos/${REPO}/releases/latest" \
    | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' \
    | head -n 1)
  if [ -z "$TAG" ]; then
    echo "error: failed to resolve latest release tag from GitHub" >&2
    exit 1
  fi
else
  case "$OUTPOST_VERSION" in
    v*) TAG="$OUTPOST_VERSION" ;;
    *)  TAG="v${OUTPOST_VERSION}" ;;
  esac
fi

ASSET="outpost-${TAG}-${OS_TAG}-${ARCH_TAG}.tar.gz"
BASE_URL="https://github.com/${REPO}/releases/download/${TAG}"

TMPDIR=$(mktemp -d)
trap 'rm -rf "$TMPDIR"' EXIT

echo "Downloading Outpost ${TAG} (${OS_TAG}/${ARCH_TAG})..."
curl -fsSL "${BASE_URL}/${ASSET}" -o "${TMPDIR}/${ASSET}"
curl -fsSL "${BASE_URL}/SHA256SUMS" -o "${TMPDIR}/SHA256SUMS"

echo "Verifying SHA-256 checksum..."
(cd "$TMPDIR" && grep "  ${ASSET}\$" SHA256SUMS | sha256sum -c -)

echo "Extracting release archive..."
tar -C "$TMPDIR" -xzf "${TMPDIR}/${ASSET}"

mkdir -p "$INSTALL_DIR"
install -m 0755 "${TMPDIR}/outpost" "${INSTALL_DIR}/outpost"
install -m 0755 "${TMPDIR}/outpost-detector" "${INSTALL_DIR}/outpost-detector"

echo "Installed:"
echo "  ${INSTALL_DIR}/outpost"
echo "  ${INSTALL_DIR}/outpost-detector"

if [ "$WITH_SYSTEMD" -eq 1 ]; then
  if [ -f "${TMPDIR}/outpost.service" ]; then
    mkdir -p "$UNIT_DIR"
    install -m 0644 "${TMPDIR}/outpost.service" "${UNIT_DIR}/outpost.service"
    if command -v systemctl >/dev/null 2>&1; then
      systemctl --user daemon-reload || true
    fi
    echo "  ${UNIT_DIR}/outpost.service"
  fi
fi

echo
"${INSTALL_DIR}/outpost" version
echo
echo "Next steps:"
echo "  1. Ensure ${INSTALL_DIR} is on your PATH"
echo "  2. Initialize config, vault, and audit keys:  outpost init"
echo "  3. Pull ONNX prompt-injection model weights:    outpost models pull --variant int8"
echo "  4. Verify host sandbox and detector readiness:  outpost doctor"
