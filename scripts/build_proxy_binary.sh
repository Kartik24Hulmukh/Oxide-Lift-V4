#!/usr/bin/env bash
#
# Reproducible PgBouncer build for the coordinator-owned CoW proxy (issue #121
# build-order step 5b).
#
# This script turns the *source-tarball* provenance pinned in
# ``APPROVED_PROXY.source_tarball_sha256`` into a *reviewable executable digest*.
# It does three things and nothing else:
#
#   1. Fetches the pinned source tarball and refuses unless its SHA-256 matches
#      the value pinned in the repository, before extracting a single byte.
#   2. Builds PgBouncer in a deterministic environment.
#   3. Writes the built executable's SHA-256 and its toolchain to a JSON
#      evidence file.
#
# It deliberately does NOT edit APPROVED_PROXY. The digest is recorded in a
# separate, human-reviewed commit only after two independent builds agree on the
# same executable digest. Until that review lands, production proxy launch stays
# refused by the fail-closed gate in oxidelift.shadow.proxy_backend.
#
# The executable is dynamically linked against libevent and OpenSSL. Its digest
# does not pin those shared libraries, so the evidence records their package
# versions and the required sonames for the reviewer.
#
# No database, no credentials and no network isolation are involved here.

set -euo pipefail

# --- Pinned provenance ------------------------------------------------------
# Must match ApprovedBinarySpec.source_tarball_sha256 in
# src/oxidelift/shadow/proxy_backend.py and the pgbouncer.org 1.26.1 release.
readonly PGBOUNCER_VERSION="1.26.1"
readonly SOURCE_SHA256="00886a2994b4844cd37110970df777772cfc42a74c400522c82fba509a3f42d9"
readonly SOURCE_URL="https://www.pgbouncer.org/downloads/files/${PGBOUNCER_VERSION}/pgbouncer-${PGBOUNCER_VERSION}.tar.gz"

# --- Deterministic build environment ---------------------------------------
export LC_ALL=C
export LANG=C
export TZ=UTC
# Fixed epoch so any date-sensitive build step is stable across runs.
export SOURCE_DATE_EPOCH="1728864000" # 2024-10-14T00:00:00Z

# A fixed default work directory matters: the configure prefix and compiler
# file macros embed this path in the executable, so a random directory would
# make two identical builds hash differently.
readonly WORK_DIR="${1:-/tmp/oxidelift-proxy-build}"
readonly EVIDENCE_FILE="${PROXY_BUILD_EVIDENCE:-proxy-build-evidence.json}"
readonly TARBALL="${WORK_DIR}/pgbouncer-${PGBOUNCER_VERSION}.tar.gz"
readonly BUILD_ROOT="${WORK_DIR}/build"

# Strip anything that records the build location or debug information.
export CFLAGS="-O2 -g0 -ffile-prefix-map=${BUILD_ROOT}=/build"
export LDFLAGS="-Wl,--build-id=none"

log() { printf '[build_proxy_binary] %s\n' "$1" >&2; }

require() {
  if ! command -v "$1" >/dev/null 2>&1; then
    log "required tool not found: $1"
    exit 2
  fi
}

require curl
require sha256sum
require tar
require make
require python3

# Resolve the evidence path before changing directory.
EVIDENCE_PATH="$(python3 -c 'import os,sys; print(os.path.abspath(sys.argv[1]))' "${EVIDENCE_FILE}")"
readonly EVIDENCE_PATH

rm -rf "${BUILD_ROOT}"
mkdir -p "${WORK_DIR}" "${BUILD_ROOT}"

# --- 1. Fetch and verify the source BEFORE extraction -----------------------
log "fetching pinned source tarball"
curl --fail --silent --show-error --location \
  --proto '=https' --tlsv1.2 \
  --retry 3 --retry-delay 2 \
  --output "${TARBALL}" \
  "${SOURCE_URL}"

actual_source_sha="$(sha256sum "${TARBALL}" | awk '{print $1}')"
if [ "${actual_source_sha}" != "${SOURCE_SHA256}" ]; then
  log "source tarball digest mismatch"
  log "  expected: ${SOURCE_SHA256}"
  log "  actual:   ${actual_source_sha}"
  log "refusing to build unreviewed source"
  exit 1
fi
log "source tarball digest verified"

# --- 2. Extract and build deterministically ---------------------------------
tar --extract --gzip --file "${TARBALL}" --directory "${BUILD_ROOT}"
readonly SRC_DIR="${BUILD_ROOT}/pgbouncer-${PGBOUNCER_VERSION}"
if [ ! -d "${SRC_DIR}" ]; then
  log "expected source directory not found after extraction"
  exit 1
fi

cd "${SRC_DIR}"
log "configuring"
./configure --prefix="${SRC_DIR}/install" >/dev/null
log "compiling"
make --jobs "$(nproc)" >/dev/null
make install >/dev/null

readonly BUILT_BINARY="${SRC_DIR}/install/bin/pgbouncer"
if [ ! -x "${BUILT_BINARY}" ]; then
  log "built executable not found or not executable"
  exit 1
fi

# --- 3. Record the reviewable executable digest and toolchain ---------------
executable_sha="$(sha256sum "${BUILT_BINARY}" | awk '{print $1}')"
built_version="$("${BUILT_BINARY}" --version 2>&1 | head -n 1 || true)"
compiler_version="$(${CC:-cc} --version 2>/dev/null | head -n 1 || true)"
needed_libs="$(objdump -p "${BUILT_BINARY}" 2>/dev/null | awk '/NEEDED/ {print $2}' | sort | tr '\n' ' ' || true)"
package_versions=""
if command -v dpkg-query >/dev/null 2>&1; then
  package_versions="$(dpkg-query -W -f='${Package}=${Version} ' \
    libevent-dev libssl-dev 2>/dev/null || true)"
fi

EVIDENCE_PATH="${EVIDENCE_PATH}" \
PGBOUNCER_VERSION="${PGBOUNCER_VERSION}" \
ACTUAL_SOURCE_SHA="${actual_source_sha}" \
EXECUTABLE_SHA="${executable_sha}" \
BUILT_VERSION="${built_version}" \
COMPILER_VERSION="${compiler_version}" \
NEEDED_LIBS="${needed_libs}" \
PACKAGE_VERSIONS="${package_versions}" \
BUILDER_IMAGE="${ImageOS:-local}" \
BUILDER_IMAGE_VERSION="${ImageVersion:-unknown}" \
python3 - <<'PY'
import json
import os

env = os.environ
evidence = {
    "schema": "proxy-build-evidence/v1",
    "pgbouncer_version": env["PGBOUNCER_VERSION"],
    "source_sha256": env["ACTUAL_SOURCE_SHA"],
    "executable_sha256": env["EXECUTABLE_SHA"],
    "reported_version": env["BUILT_VERSION"],
    "source_date_epoch": env["SOURCE_DATE_EPOCH"],
    "builder_image": env["BUILDER_IMAGE"],
    "builder_image_version": env["BUILDER_IMAGE_VERSION"],
    "compiler": env["COMPILER_VERSION"],
    "linked_packages": sorted(env["PACKAGE_VERSIONS"].split()),
    "needed_shared_libraries": sorted(env["NEEDED_LIBS"].split()),
    "note": (
        "Reviewable evidence only. Pin executable_sha256 in APPROVED_PROXY only "
        "after two independent builds agree. The digest does not pin the "
        "dynamically linked libraries listed here."
    ),
}
with open(env["EVIDENCE_PATH"], "w", encoding="utf-8") as handle:
    json.dump(evidence, handle, indent=2, sort_keys=True)
    handle.write("\n")
PY

log "executable digest: ${executable_sha}"
log "evidence written to ${EVIDENCE_PATH}"
printf '%s\n' "${executable_sha}"
