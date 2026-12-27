#!/bin/sh
set -eu

ROOT=$(CDPATH= cd -- "$(dirname "$0")" && pwd)
BUILD_ROOT=${BUILD_ROOT:-"$ROOT/.build"}
OPENSSL_VERSION=3.5.6
OPENSSL_TAG="openssl-${OPENSSL_VERSION}"
OPENSSL_SOURCE=${OPENSSL_SOURCE:-"$BUILD_ROOT/$OPENSSL_TAG"}
PATCH="$ROOT/patches/openssl-cve114015.patch"
JOBS=$(sysctl -n hw.ncpu 2>/dev/null || echo 4)

mkdir -p "$BUILD_ROOT"

if [ ! -d "$OPENSSL_SOURCE/.git" ]; then
  git clone --depth 1 --branch "$OPENSSL_TAG" \
    https://github.com/openssl/openssl.git "$OPENSSL_SOURCE"
fi
if ! git -C "$OPENSSL_SOURCE" apply --reverse --check "$PATCH" \
    >/dev/null 2>&1; then
  git -C "$OPENSSL_SOURCE" apply "$PATCH"
fi

HOST_BUILD="$BUILD_ROOT/build-host"
mkdir -p "$HOST_BUILD"
HOST_SOURCE_REL=$(python3 -c \
  'import os,sys; print(os.path.relpath(sys.argv[1], sys.argv[2]))' \
  "$OPENSSL_SOURCE" "$HOST_BUILD")
(
  cd "$HOST_BUILD"
  unset SDKROOT
  if [ ! -f Makefile ]; then
    "$HOST_SOURCE_REL/Configure" no-shared no-tests no-docs no-apps \
      no-dtls no-srp
  fi
  make -j"$JOBS" build_libs
)

SDKROOT=${SDKROOT:-$(xcrun --sdk iphoneos --show-sdk-path)}
IOS_BUILD="$BUILD_ROOT/build-ios"
mkdir -p "$IOS_BUILD"
CROSS_TOP=$(dirname "$(dirname "$SDKROOT")")
CROSS_SDK=$(basename "$SDKROOT")
IOS_SOURCE_REL=$(python3 -c \
  'import os,sys; print(os.path.relpath(sys.argv[1], sys.argv[2]))' \
  "$OPENSSL_SOURCE" "$IOS_BUILD")
(
  cd "$IOS_BUILD"
  if [ ! -f Makefile ]; then
    CROSS_TOP="$CROSS_TOP" CROSS_SDK="$CROSS_SDK" \
      CC="clang -arch arm64 -miphoneos-version-min=15.0" \
      "$IOS_SOURCE_REL/Configure" ios64-cross no-shared no-tests \
      no-docs no-apps no-dtls no-srp
  fi
  CROSS_TOP="$CROSS_TOP" CROSS_SDK="$CROSS_SDK" \
    make -j"$JOBS" build_libs
)

PLUGIN_BUILD="$BUILD_ROOT/build-ios-plugin"
PLUGIN_BUILD_REL=$(python3 -c \
  'import os,sys; print(os.path.relpath(sys.argv[1], sys.argv[2]))' \
  "$PLUGIN_BUILD" "$ROOT/plugin")
make -C "$ROOT/plugin" -j"$JOBS" \
  SDKROOT="$SDKROOT" \
  OPENSSL_SOURCE="$OPENSSL_SOURCE" \
  OPENSSL_BUILD="$IOS_BUILD" \
  BUILD_DIR="$PLUGIN_BUILD_REL"

OPENSSL_SOURCE="$OPENSSL_SOURCE" \
BUILD_HOST="$HOST_BUILD" \
BUILD_TEST="$BUILD_ROOT/build-host-test" \
  sh "$ROOT/plugin/tests/run_host_tests.sh" \
  > "$BUILD_ROOT/host-tests.log" 2>&1
cat "$BUILD_ROOT/host-tests.log"

if [ -n "${BASE_IPA:-}" ]; then
  ORIGINAL="$BUILD_ROOT/original"
  mkdir -p "$ORIGINAL"
  unzip -qq "$BASE_IPA" -d "$ORIGINAL"
  OUTPUT_IPA=${OUTPUT_IPA:-"$ROOT/output/Loon-3.5.5-CVE114015-r4.ipa"}
  set -- \
    --original "$ORIGINAL" \
    --tunnel-dylib "$PLUGIN_BUILD/CVE114015Tunnel.dylib" \
    --ui-dylib "$PLUGIN_BUILD/CVE114015UI.dylib"
  if [ -n "${LDID:-}" ]; then
    set -- "$@" --ldid "$LDID"
  fi
  set -- "$@" \
    --work "$BUILD_ROOT/package-work" \
    --output "$OUTPUT_IPA"
  python3 "$ROOT/packaging/package.py" "$@"
  echo "IPA: $OUTPUT_IPA"
fi
