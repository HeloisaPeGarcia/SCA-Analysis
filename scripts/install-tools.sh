#!/usr/bin/env bash
set -euo pipefail

SYFT_VER="${SYFT_VERSION:-latest}"
GRYPE_VER="${GRYPE_VERSION:-latest}"
OPA_VER="${OPA_VERSION:-latest}"

INSTALL_DIR="${HOME}/.local/bin"
mkdir -p "${INSTALL_DIR}"
export PATH="${INSTALL_DIR}:${PATH}"

echo "::group::SCA | Installing Security Tools"

OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
ARCH="$(uname -m)"
case "${ARCH}" in
  x86_64) ARCH="amd64" ;;
  aarch64|arm64) ARCH="arm64" ;;
  *) echo "::error::Unsupported architecture: ${ARCH}"; exit 1 ;;
esac

echo "Platform: ${OS}/${ARCH}"

if command -v syft >/dev/null 2>&1; then
  echo "Syft already present: $(syft version | head -n 1)"
else
  echo "Installing Syft (${SYFT_VER})..."
  if [ "${SYFT_VER}" = "latest" ]; then
    curl -sSfL https://raw.githubusercontent.com/anchore/syft/main/install.sh | sh -s -- -b "${INSTALL_DIR}"
  else
    VERSION_ARG="${SYFT_VER}"
    [[ "${VERSION_ARG}" != v* ]] && VERSION_ARG="v${VERSION_ARG}"
    curl -sSfL https://raw.githubusercontent.com/anchore/syft/main/install.sh | sh -s -- -b "${INSTALL_DIR}" "${VERSION_ARG}"
  fi
  chmod +x "${INSTALL_DIR}/syft"
fi

if command -v grype >/dev/null 2>&1; then
  echo "Grype already present: $(grype version | head -n 1)"
else
  echo "Installing Grype (${GRYPE_VER})..."
  if [ "${GRYPE_VER}" = "latest" ]; then
    curl -sSfL https://raw.githubusercontent.com/anchore/grype/main/install.sh | sh -s -- -b "${INSTALL_DIR}"
  else
    VERSION_ARG="${GRYPE_VER}"
    [[ "${VERSION_ARG}" != v* ]] && VERSION_ARG="v${VERSION_ARG}"
    curl -sSfL https://raw.githubusercontent.com/anchore/grype/main/install.sh | sh -s -- -b "${INSTALL_DIR}" "${VERSION_ARG}"
  fi
  chmod +x "${INSTALL_DIR}/grype"
fi

if command -v opa >/dev/null 2>&1; then
  echo "OPA already present: $(opa version | head -n 1)"
else
  echo "Installing OPA (${OPA_VER})..."
  OPA_DEST="${INSTALL_DIR}/opa"
  
  if [ "${OPA_VER}" = "latest" ]; then
    DOWNLOAD_URLS=(
      "https://openpolicyagent.org/downloads/latest/opa_${OS}_${ARCH}_static"
      "https://openpolicyagent.org/downloads/latest/opa_${OS}_${ARCH}"
      "https://github.com/open-policy-agent/opa/releases/latest/download/opa_${OS}_${ARCH}_static"
      "https://github.com/open-policy-agent/opa/releases/latest/download/opa_${OS}_${ARCH}"
    )
  else
    VERSION_CLEAN="${OPA_VER#v}"
    DOWNLOAD_URLS=(
      "https://openpolicyagent.org/downloads/v${VERSION_CLEAN}/opa_${OS}_${ARCH}_static"
      "https://openpolicyagent.org/downloads/v${VERSION_CLEAN}/opa_${OS}_${ARCH}"
      "https://github.com/open-policy-agent/opa/releases/download/v${VERSION_CLEAN}/opa_${OS}_${ARCH}_static"
      "https://github.com/open-policy-agent/opa/releases/download/v${VERSION_CLEAN}/opa_${OS}_${ARCH}"
    )
  fi

  SUCCESS=0
  for URL in "${DOWNLOAD_URLS[@]}"; do
    if curl -sSfL "${URL}" -o "${OPA_DEST}" 2>/dev/null; then
      chmod +x "${OPA_DEST}"
      if "${OPA_DEST}" version >/dev/null 2>&1; then
        echo "Successfully downloaded OPA from ${URL}"
        SUCCESS=1
        break
      fi
    fi
  done

  if [ "${SUCCESS}" -ne 1 ]; then
    echo "::error::Failed to download a functional OPA binary from official sources."
    exit 1
  fi
fi

if [ -n "${GITHUB_PATH:-}" ]; then
  echo "${INSTALL_DIR}" >> "${GITHUB_PATH}"
fi

echo "Verifying installations:"
"${INSTALL_DIR}/syft" version
"${INSTALL_DIR}/grype" version
"${INSTALL_DIR}/opa" version

echo "::endgroup::"
