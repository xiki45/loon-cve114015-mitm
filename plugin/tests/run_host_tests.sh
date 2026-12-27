#!/bin/sh
set -eu
unset SDKROOT

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname "$0")" && pwd)
PLUGIN=$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)
ROOT=${CVE114015_ROOT:-$(CDPATH= cd -- "$PLUGIN/.." && pwd)}
OPENSSL_SOURCE=${OPENSSL_SOURCE:-"$ROOT/openssl-3.5.6"}
BUILD_HOST=${BUILD_HOST:-"$ROOT/build-host"}
BUILD=${BUILD_TEST:-"$ROOT/build-host-test"}

mkdir -p "$BUILD"

clang -fobjc-arc -fmodules \
  -fmodules-cache-path="$BUILD/ModuleCache" \
  -I"$PLUGIN/include" \
  -c "$PLUGIN/src/CVE114015Common.m" \
  -o "$BUILD/CVE114015Common.o"

clang++ -std=c++17 -fobjc-arc -fmodules \
  -fmodules-cache-path="$BUILD/ModuleCache" \
  -Wno-nullability-completeness \
  -I"$PLUGIN/include" \
  -I"$BUILD_HOST/include" \
  -I"$OPENSSL_SOURCE/include" \
  -o "$BUILD/tls_flight_test" \
  "$PLUGIN/tests/tls_flight_test.mm" \
  "$BUILD/CVE114015Common.o" \
  "$BUILD_HOST/libssl.a" \
  "$BUILD_HOST/libcrypto.a" \
  -framework Foundation -framework Security

"$BUILD/tls_flight_test"

clang++ -std=c++17 -fobjc-arc -fmodules \
  -fmodules-cache-path="$BUILD/ModuleCache" \
  -Wno-nullability-completeness \
  -I"$PLUGIN/include" \
  -I"$BUILD_HOST/include" \
  -I"$OPENSSL_SOURCE/include" \
  -o "$BUILD/tls13_transcript_test" \
  "$PLUGIN/tests/tls13_transcript_test.mm" \
  "$BUILD/CVE114015Common.o" \
  "$BUILD_HOST/libssl.a" \
  "$BUILD_HOST/libcrypto.a" \
  -framework Foundation -framework Security

"$BUILD/tls13_transcript_test"

clang++ -std=c++17 -fobjc-arc -fmodules \
  -fmodules-cache-path="$BUILD/ModuleCache" \
  -Wno-nullability-completeness \
  -I"$PLUGIN/include" \
  -I"$BUILD_HOST/include" \
  -I"$OPENSSL_SOURCE/include" \
  -o "$BUILD/chain_input_test" \
  "$PLUGIN/tests/chain_input_test.mm" \
  "$PLUGIN/src/CVE114015TLSServerCore.mm" \
  "$BUILD/CVE114015Common.o" \
  "$BUILD_HOST/libssl.a" \
  "$BUILD_HOST/libcrypto.a" \
  -framework Foundation -framework Security

"$BUILD/chain_input_test"
