#!/usr/bin/env bash
set -euo pipefail

REPO="darkobas2/agent-taint"
BIN="agent-taint"
INSTALL_DIR="${INSTALL_DIR:-$HOME/.local/bin}"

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

if [ -n "${VERSION:-}" ]; then
  tag="${VERSION}"
else
  tag="$(curl -fsSL "https://api.github.com/repos/${REPO}/releases/latest" | sed -n 's/.*"tag_name": *"\([^"]*\)".*/\1/p' | head -n 1)"
fi

if [ -z "${tag}" ]; then
  echo "Failed to resolve latest release tag for ${REPO}" >&2
  exit 1
fi

archive="${BIN}-${tag}-${target}.tar.gz"
base_url="https://github.com/${REPO}/releases/download/${tag}"

tmpdir="$(mktemp -d)"
trap 'rm -rf "${tmpdir}"' EXIT

echo "Downloading ${BIN} ${tag} (${target})..."
curl -fsSL "${base_url}/${archive}" -o "${tmpdir}/${archive}"
curl -fsSL "${base_url}/SHA256SUMS" -o "${tmpdir}/SHA256SUMS"

echo "Verifying SHA256 checksum..."
expected="$(grep " ${archive}\$" "${tmpdir}/SHA256SUMS" | awk '{print $1}')"
if [ -z "${expected}" ]; then
  echo "Checksum entry for ${archive} not found in SHA256SUMS" >&2
  exit 1
fi

if command -v sha256sum >/dev/null 2>&1; then
  actual="$(sha256sum "${tmpdir}/${archive}" | awk '{print $1}')"
elif command -v shasum >/dev/null 2>&1; then
  actual="$(shasum -a 256 "${tmpdir}/${archive}" | awk '{print $1}')"
else
  echo "No sha256sum or shasum available to verify download" >&2
  exit 1
fi

if [ "${expected}" != "${actual}" ]; then
  echo "Checksum mismatch for ${archive}: expected ${expected}, got ${actual}" >&2
  exit 1
fi

tar -xzf "${tmpdir}/${archive}" -C "${tmpdir}"
mkdir -p "${INSTALL_DIR}"
install -m 755 "${tmpdir}/${BIN}-${tag}-${target}/${BIN}" "${INSTALL_DIR}/${BIN}"

echo "Installed ${BIN} ${tag} to ${INSTALL_DIR}/${BIN}"
if command -v agent-gate >/dev/null 2>&1 && [ -f "${XDG_CONFIG_HOME:-$HOME/.config}/agent-gate/approved.json" ]; then
  echo "Note: agent-gate is installed — run 'agent-gate refresh-guards' to re-pin the upgraded ${BIN} binary."
fi
case ":${PATH}:" in
  *":${INSTALL_DIR}:"*) ;;
  *) echo "Add ${INSTALL_DIR} to your PATH: export PATH=\"${INSTALL_DIR}:\$PATH\"" ;;
esac
