#!/usr/bin/env bash
# build.sh — compile systemcore and bundle release artifacts.
#
# Steps:
#   1. Re-generate the gRPC stub from proto/v1/system-core.proto so binary
#      and proto stay in sync.
#   2. go build the daemon and systemcorectl, its command-line client, into the
#      stage directory.
#   3. Stage runtime assets (default tomls, service config templates, the
#      systemd unit, the log rotation) and the install / update / uninstall
#      scripts alongside the binary, and tar the result.
#
# Target arch: linux/amd64 by default; pass `--arm64` to cross-compile for ARM.
#
# Usage:
#   ./build.sh                            # linux/amd64, compile only (no tarball)
#   ./build.sh --arm64                    # cross-compile linux/arm64
#   ./build.sh --dev                      # stamp full UTC datetime instead of YYMMDD
#   ./build.sh --tar                      # additionally pack stage into systemcore_<version>_<arch>.tar.gz
#   ./build.sh --build-dir=/path/to/out   # override build output dir (default: <project>/dist)
#                                         # relative paths resolve against the current working dir
#
# Requires: protoc, protoc-gen-go, protoc-gen-go-grpc, go.

set -euo pipefail

# 記下呼叫 build.sh 當下的工作目錄，供相對的 --build-dir 解析使用。
INVOCATION_DIR="$(pwd)"
cd "$(dirname "$0")"

print_help() {
    cat <<'EOF'
build.sh — compile systemcore and bundle release artifacts.

Usage:
  ./build.sh [options]

Options:
  --amd64              Cross-compile for linux/amd64 (default).
  --arm64              Cross-compile for linux/arm64.
  --dev                Stamp the full UTC datetime (YYMMDDTHHMMSSZ) into the
                       build's version metadata instead of the short YYMMDD
                       form. Useful when producing multiple builds in the same
                       day.
  --tar                Additionally pack the stage into
                       systemcore_<version>_<arch>.tar.gz.
  --build-dir=<path>   Override build output dir (default: <project>/dist).
  -h, --help           Print this help and exit.

Outputs:
  <build-dir>/systemcore/                            Staged release tree
  <build-dir>/systemcore_<version>_<arch>.tar.gz     Tarball (only with --tar)

Requires: protoc, protoc-gen-go, protoc-gen-go-grpc, go.
EOF
}

GOARCH=amd64
BUILD_DIR=""
DEV_DATE=0
DO_TAR=0
for arg in "$@"; do
    case "${arg}" in
        --arm64) GOARCH=arm64 ;;
        --amd64) GOARCH=amd64 ;;
        --dev)   DEV_DATE=1 ;;
        --tar)   DO_TAR=1 ;;
        --build-dir=*)
            BUILD_DIR="${arg#--build-dir=}"
            if [[ -z "${BUILD_DIR}" ]]; then
                echo "--build-dir requires a non-empty path" >&2
                exit 1
            fi
            ;;
        -h|--help) print_help; exit 0 ;;
        *) echo "unknown arg: ${arg}" >&2; echo "(run with --help for usage)" >&2; exit 2 ;;
    esac
done

VERSION="$(git describe --tags --abbrev=0 2>/dev/null || echo dev)"
COMMIT="$(git rev-parse --short HEAD 2>/dev/null || echo unknown)"
case "${VERSION}" in
    dev*) DEV_DATE=1 ;;
esac
if [ "${DEV_DATE}" = "1" ]; then
    DATE="$(date -u +%y%m%dT%H%M%SZ)"
else
    DATE="$(date -u +%y%m%d)"
fi

VERSION_PKG="systemcore/pkg/version"
LDFLAGS="-s -w \
    -X ${VERSION_PKG}.Version=${VERSION} \
    -X ${VERSION_PKG}.Commit=${COMMIT} \
    -X ${VERSION_PKG}.Date=${DATE}"

PROJECT_ROOT="$(pwd)"
PROTO_DIR="${PROJECT_ROOT}/proto/v1"
STUB_DIR="${PROJECT_ROOT}/pkg/api/v1"
# 未指定 --build-dir 時，預設輸出到專案底下的 dist/；
# 指定相對路徑時，以呼叫當下的工作目錄為基準解析。
if [[ -z "${BUILD_DIR}" ]]; then
    BUILD_DIR="${PROJECT_ROOT}/dist"
elif [[ "${BUILD_DIR}" != /* ]]; then
    BUILD_DIR="${INVOCATION_DIR}/${BUILD_DIR}"
fi
STAGE_DIR="${BUILD_DIR}/systemcore"

TOTAL_STEPS=3
if [ "${DO_TAR}" = "1" ]; then
    TOTAL_STEPS=4
fi

echo "[1/${TOTAL_STEPS}] regenerating proto stub from ${PROTO_DIR}/system-core.proto"
mkdir -p "${STUB_DIR}"
protoc \
    --go_out="${STUB_DIR}"      --go_opt=paths=source_relative \
    --go-grpc_out="${STUB_DIR}" --go-grpc_opt=paths=source_relative \
    -I"${PROTO_DIR}" \
    "${PROTO_DIR}/system-core.proto"

echo "[2/${TOTAL_STEPS}] staging release directory at ${STAGE_DIR}"
mkdir -p "${BUILD_DIR}"
rm -rf "${STAGE_DIR}"
mkdir -p "${STAGE_DIR}/conf" "${STAGE_DIR}/template" "${STAGE_DIR}/lib"

echo "[3/${TOTAL_STEPS}] building systemcore and systemcorectl into stage (linux/${GOARCH}) version=${VERSION} commit=${COMMIT} date=${DATE}"
for cmd in systemcore systemcorectl; do
    CGO_ENABLED=0 GOOS=linux GOARCH="${GOARCH}" go build -trimpath -ldflags="${LDFLAGS}" -o "${STAGE_DIR}/${cmd}" "./cmd/${cmd}"
done

cp "${PROJECT_ROOT}/conf/systemcore.toml" "${STAGE_DIR}/conf/systemcore.toml.example"
cp -R "${PROJECT_ROOT}/template/." "${STAGE_DIR}/template/"

cp "${PROJECT_ROOT}/systemd/systemcore.service" \
    "${STAGE_DIR}/systemcore.service"
cp "${PROJECT_ROOT}/logrotate/systemcore" "${STAGE_DIR}/systemcore.logrotate"
# install.sh、update.sh、uninstall.sh 放在 binary 旁邊，lib/common.sh 是它們共用的。
for script in install.sh update.sh uninstall.sh; do
    install -m 0755 "${PROJECT_ROOT}/script/${script}" "${STAGE_DIR}/${script}"
done
install -m 0644 "${PROJECT_ROOT}/script/lib/common.sh" "${STAGE_DIR}/lib/common.sh"

ARCHIVE=""
if [ "${DO_TAR}" = "1" ]; then
    ARCHIVE="${BUILD_DIR}/systemcore_${VERSION}_${GOARCH}.tar.gz"
    echo "[4/${TOTAL_STEPS}] packing ${ARCHIVE}"
    tar -czf "${ARCHIVE}" -C "${BUILD_DIR}" systemcore
fi

echo "done."
echo "  staged:   ${STAGE_DIR}"
if [ -n "${ARCHIVE}" ]; then
    echo "  archive:  ${ARCHIVE}"
fi
