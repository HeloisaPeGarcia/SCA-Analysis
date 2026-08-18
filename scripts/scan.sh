#!/usr/bin/env bash
set -euo pipefail

export PATH="${HOME}/.local/bin:/usr/local/bin:${PATH}"

OUT_DIR="${OUTPUT_DIR:-.sca-reports}"
SYFT_JSON="${OUT_DIR}/syft-packages.json"
GRYPE_JSON="${OUT_DIR}/grype-raw.json"
IGNORE_CFG="${IGNORE_FILE:-}"

if [ ! -f "${SYFT_JSON}" ]; then
  echo "::error::Syft inventory missing."
  exit 1
fi

echo "::group::SCA | Scanning Components for Vulnerabilities"

GRYPE_ARGS=( "sbom:${SYFT_JSON}" "-o" "json" )

if [ -n "${IGNORE_CFG}" ] && [ -f "${IGNORE_CFG}" ]; then
  GRYPE_ARGS+=( "--config" "${IGNORE_CFG}" )
fi

grype "${GRYPE_ARGS[@]}" > "${GRYPE_JSON}" || {
  if [ ! -s "${GRYPE_JSON}" ]; then
    echo "::error::Grype scan failed."
    exit 1
  fi
}

echo "::endgroup::"
