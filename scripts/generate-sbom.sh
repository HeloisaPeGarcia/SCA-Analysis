#!/usr/bin/env bash
set -euo pipefail

export PATH="${HOME}/.local/bin:/usr/local/bin:${PATH}"

FORMAT="${SBOM_FORMAT:-both}"
TARGET_PATH="${SCAN_PATH:-.}"
OUT_DIR="${OUTPUT_DIR:-.sca-reports}"

mkdir -p "${OUT_DIR}"

echo "::group::SCA | Generating Software Bill of Materials (SBOM)"

CDX_PATH="${OUT_DIR}/sbom-cyclonedx.json"
SPDX_PATH="${OUT_DIR}/sbom-spdx.json"

if [ "${FORMAT}" = "cyclonedx" ] || [ "${FORMAT}" = "both" ]; then
  syft scan "${TARGET_PATH}" -o cyclonedx-json > "${CDX_PATH}"
  if [ -n "${GITHUB_OUTPUT:-}" ]; then
    echo "cyclonedx_path=${CDX_PATH}" >> "${GITHUB_OUTPUT}"
  fi
fi

if [ "${FORMAT}" = "spdx" ] || [ "${FORMAT}" = "both" ]; then
  syft scan "${TARGET_PATH}" -o spdx-json > "${SPDX_PATH}"
  if [ -n "${GITHUB_OUTPUT:-}" ]; then
    echo "spdx_path=${SPDX_PATH}" >> "${GITHUB_OUTPUT}"
  fi
fi

SYFT_JSON="${OUT_DIR}/syft-packages.json"
syft scan "${TARGET_PATH}" -o json > "${SYFT_JSON}"

TOTAL_PKGS=$(python3 -c "
import json
try:
    with open('${SYFT_JSON}') as f:
        data = json.load(f)
    print(len(data.get('artifacts', [])))
except Exception:
    print(0)
")

echo "Total components inventoried: ${TOTAL_PKGS}"
echo "::endgroup::"
