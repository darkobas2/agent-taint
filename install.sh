#!/usr/bin/env sh
set -eu

TAINT_REPO="${TAINT_REPO:-darkobas2/agent-taint}"
GATE_REPO="${GATE_REPO:-darkobas2/agent-gate}"
INSTALL_DIR="${INSTALL_DIR:-$HOME/.local/bin}"

INSTALL_TAINT=1
INSTALL_GATE=0

usage() {
  cat <<'EOF'
Usage: install.sh [--with-gate | --gate-only] [-h|--help]

Installs SHA256-verified release binaries for taintd (Linux & macOS).

Options:
  --with-gate   Install both agent-taint and agent-gate
  --gate-only   Install only agent-gate
  -h, --help    Show this help message

Environment variables:
  INSTALL_DIR   Destination directory (default: $HOME/.local/bin)
  VERSION       Pin agent-taint release tag (e.g. v0.6.4)
  GATE_VERSION  Pin agent-gate release tag (e.g. v0.3.4)
EOF
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --with-gate)
      INSTALL_TAINT=1
      INSTALL_GATE=1
      ;;
    --gate-only)
      INSTALL_TAINT=0
      INSTALL_GATE=1
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      usage >&2
      exit 1
      ;;
  esac
  shift
done

os="$(uname -s)"
arch="$(uname -m)"

case "${os}" in
  Linux)  os_target="unknown-linux-gnu" ;;
  Darwin) os_target="apple-darwin" ;;
  *) echo "Unsupported OS: ${os}" >&2; exit 1 ;;
esac

case "${arch}" in
  x86_64|amd64)  arch_target="x86_64" ;;
  arm64|aarch64) arch_target="aarch64" ;;
  *) echo "Unsupported architecture: ${arch}" >&2; exit 1 ;;
esac

target="${arch_target}-${os_target}"

if command -v sha256sum >/dev/null 2>&1; then
  hash_tool="sha256sum"
elif command -v shasum >/dev/null 2>&1; then
  hash_tool="shasum"
else
  echo "No sha256sum or shasum available to verify download" >&2
  exit 1
fi

tmpdir="$(mktemp -d)"
trap 'rm -rf "${tmpdir}"' EXIT

install_release_bin() {
  repo="$1"
  bin="$2"
  pin_ver="$3"

  if [ -n "${pin_ver}" ]; then
    tag="${pin_ver}"
  else
    tag="$(curl -fsSL "https://api.github.com/repos/${repo}/releases/latest" | sed -n 's/.*"tag_name": *"\([^"]*\)".*/\1/p' | head -n 1)"
  fi

  if [ -z "${tag}" ]; then
    echo "Failed to resolve latest release tag for ${repo}" >&2
    exit 1
  fi

  work="${tmpdir}/${bin}"
  mkdir -p "${work}"

  archive="${bin}-${tag}-${target}.tar.gz"
  base_url="https://github.com/${repo}/releases/download/${tag}"

  echo "Downloading ${bin} ${tag} (${target})..."
  curl -fsSL "${base_url}/${archive}" -o "${work}/${archive}"
  curl -fsSL "${base_url}/SHA256SUMS" -o "${work}/SHA256SUMS"

  echo "Verifying SHA256 checksum for ${bin}..."
  expected="$(grep " ${archive}\$" "${work}/SHA256SUMS" | awk '{print $1}')"
  if [ -z "${expected}" ]; then
    echo "Checksum entry for ${archive} not found in SHA256SUMS" >&2
    exit 1
  fi

  if [ "${hash_tool}" = "sha256sum" ]; then
    actual="$(sha256sum "${work}/${archive}" | awk '{print $1}')"
  else
    actual="$(shasum -a 256 "${work}/${archive}" | awk '{print $1}')"
  fi

  if [ "${expected}" != "${actual}" ]; then
    echo "Checksum mismatch for ${archive}: expected ${expected}, got ${actual}" >&2
    exit 1
  fi

  tar -xzf "${work}/${archive}" -C "${work}"
  mkdir -p "${INSTALL_DIR}"
  install -m 755 "${work}/${bin}-${tag}-${target}/${bin}" "${INSTALL_DIR}/${bin}"

  echo "Installed ${bin} ${tag} to ${INSTALL_DIR}/${bin}"
}

if [ "${INSTALL_TAINT}" -eq 1 ]; then
  install_release_bin "${TAINT_REPO}" "agent-taint" "${VERSION:-}"
fi

if [ "${INSTALL_GATE}" -eq 1 ]; then
  install_release_bin "${GATE_REPO}" "agent-gate" "${GATE_VERSION:-}"
fi

if [ "${INSTALL_TAINT}" -eq 1 ] && command -v agent-gate >/dev/null 2>&1 && [ -f "${XDG_CONFIG_HOME:-$HOME/.config}/agent-gate/approved.json" ]; then
  echo "Note: agent-gate is installed — run 'agent-gate refresh-guards' to re-pin the upgraded agent-taint binary."
fi

case ":${PATH}:" in
  *":${INSTALL_DIR}:"*) ;;
  *) echo "Add ${INSTALL_DIR} to your PATH: export PATH=\"${INSTALL_DIR}:\$PATH\"" ;;
esac
