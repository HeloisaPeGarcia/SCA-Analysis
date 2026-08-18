#!/usr/bin/env bash
set -euo pipefail

export PATH="${HOME}/.local/bin:/usr/local/bin:${PATH}"

OUT_DIR="${OUTPUT_DIR:-.sca-reports}"
SIGN_ENABLED="${SIGN_SBOM:-false}"

if [ "${SIGN_ENABLED}" != "true" ]; then
  exit 0
fi

echo "::group::SCA | Cryptographic SBOM Signing (Sigstore / Cosign)"

if ! command -v cosign >/dev/null 2>&1; then
  echo "Downloading Cosign binary..."
  OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
  ARCH="$(uname -m)"
  case "${ARCH}" in
    x86_64) ARCH="amd64" ;;
    aarch64|arm64) ARCH="arm64" ;;
    *) echo "Unsupported architecture for Cosign: ${ARCH}"; exit 0 ;;
  esac

  INSTALL_DIR="${HOME}/.local/bin"
  mkdir -p "${INSTALL_DIR}"
  COSIGN_URL="https://github.com/sigstore/cosign/releases/latest/download/cosign-${OS}-${ARCH}"
  if curl -sSfL "${COSIGN_URL}" -o "${INSTALL_DIR}/cosign" 2>/dev/null; then
    chmod +x "${INSTALL_DIR}/cosign"
  fi
fi

if ! command -v cosign >/dev/null 2>&1; then
  echo "Cosign binary unavailable. Skipping cryptographic signing."
  echo "::endgroup::"
  exit 0
fi

CDX_FILE="${OUT_DIR}/sbom-cyclonedx.json"
SPDX_FILE="${OUT_DIR}/sbom-spdx.json"

if [ -f "${CDX_FILE}" ]; then
  echo "Signing CycloneDX SBOM..."
  cosign sign-blob --yes --bundle "${OUT_DIR}/sbom-cyclonedx.bundle" "${CDX_FILE}" 2>/dev/null || {
    echo "Keyless OIDC signing skipped (requires id-token: write permission)."
  }
fi

if [ -f "${SPDX_FILE}" ]; then
  echo "Signing SPDX SBOM..."
  cosign sign-blob --yes --bundle "${OUT_DIR}/sbom-spdx.bundle" "${SPDX_FILE}" 2>/dev/null || true
fi

echo "::endgroup::"
