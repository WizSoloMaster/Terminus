#!/bin/bash
# Cross-build the unsigned Terminus IPA on x86_64 Linux (no Xcode needed).
# Usage: IPHONEOS_SDK=/path/to/iPhoneOS27.1.sdk ./scripts/build-linux-ipa.sh
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SDK="${IPHONEOS_SDK:?set IPHONEOS_SDK to an iPhoneOS SDK (27.x)}"
OUT="${OUT:-$ROOT/build/linux}"
PROFILE="${PROFILE:-iphone15,2-24B156}"
CC="${CC:-clang-19}"
LD="${LD:-/usr/bin/ld64.lld-19}"
rm -rf "$OUT"
mkdir -p "$OUT/obj" "$OUT/Payload/Terminus.app"
CFLAGS=(
  -target arm64e-apple-ios27.0 -isysroot "$SDK"
  -iframework "$SDK/System/Library/SubFrameworks"
  -F "$SDK/System/Library/Frameworks"
  -O2 -DNDEBUG -fno-strict-aliasing
  -I"$ROOT/src" -I"$ROOT/sources/krw" -I"$ROOT/sources/kaslr"
  -I"$ROOT/demo/app/remotecall" -I"$ROOT/demo/app"
  -I"$ROOT/third_party/libgrabkernel2/include"
  -I"$ROOT/third_party/partial/include"
)
if [[ "$PROFILE" == "iphone15,2-24B119" ]]; then
  CFLAGS+=(-DRC_TARGET_24B119=1)
fi
SRCS=(
  src/main.m
  demo/app/remotecall/preflight.m
  demo/app/remotecall.m
  demo/app/rc_compat.m
  demo/app/demo_target.m
  sources/krw/krw.m sources/krw/hwx_layout.m sources/krw/krw_api.m
  sources/krw/libkrw_conformance.m sources/krw/transport.m sources/krw/target_profile.m
  sources/kaslr/kaslr_slide.c sources/kaslr/leak.c
  third_party/libgrabkernel2/src/appledb.m
  third_party/libgrabkernel2/src/grabkernel.m
  third_party/libgrabkernel2/src/utils.m
  third_party/partial/src/partial.m
)
OBJS=()
for s in "${SRCS[@]}"; do
  o="$OUT/obj/$(echo "$s" | tr '/' '_').o"
  if [[ "$s" == *.m ]]; then
    "$CC" "${CFLAGS[@]}" -fobjc-arc -c "$ROOT/$s" -o "$o"
  else
    "$CC" "${CFLAGS[@]}" -c "$ROOT/$s" -o "$o"
  fi
  OBJS+=("$o")
done
"$CC" -target arm64e-apple-ios27.0 -isysroot "$SDK" -fuse-ld="$LD" \
  -Wl,-platform_version,ios,27.0,27.1 -Wl,-syslibroot,"$SDK" \
  -F "$SDK/System/Library/Frameworks" \
  -framework UIKit -framework IOKit -framework Foundation -framework CoreGraphics \
  -L "$SDK/usr/lib" -lobjc -lcompression -lz -lSystem \
  "${OBJS[@]}" -o "$OUT/Payload/Terminus.app/Terminus"

APP="$OUT/Payload/Terminus.app"
sed -e 's|\$(DEVELOPMENT_LANGUAGE)|en|g' \
    -e 's|\$(EXECUTABLE_NAME)|Terminus|g' \
    -e 's|\$(PRODUCT_BUNDLE_IDENTIFIER)|com.0xjohnny.Terminus|g' \
    -e 's|\$(PRODUCT_NAME)|Terminus|g' \
    -e 's|\$(MARKETING_VERSION)|1.0|g' \
    -e 's|\$(CURRENT_PROJECT_VERSION)|1|g' \
    "$ROOT/src/info.plist" > "$APP/Info.plist"
printf 'APPL????' > "$APP/PkgInfo"
cp "$ROOT"/resources/*.hwx "$APP/"
if [[ -n "${KERNELCACHE:-}" && -f "$KERNELCACHE" ]]; then
  # Bundled raw fileset kernelcache for the exact profile (offline runs).
  cp "$KERNELCACHE" "$APP/kernelcache.$PROFILE"
fi
if [[ -f "$ROOT/src/assets.xcassets/appicon.appiconset/terminus-1024.png" ]]; then
  cp "$ROOT/src/assets.xcassets/appicon.appiconset/terminus-1024.png" "$APP/AppIcon60x60@3x.png"
fi
# Demo artwork: the RemoteCall overlay loads revealer_squircle.png from the
# app bundle (rc_run -> pathForResource:@"revealer_squircle" ofType:@"png").
if [[ -f "$ROOT/demo/app/revealer_squircle.png" ]]; then
  cp "$ROOT/demo/app/revealer_squircle.png" "$APP/revealer_squircle.png"
fi
(
  cd "$OUT"
  rm -f Terminus-unsigned.ipa
  python3 - <<'PY'
import os, zipfile
with zipfile.ZipFile("Terminus-unsigned.ipa", "w", zipfile.ZIP_DEFLATED) as z:
    for base, dirs, files in os.walk("Payload"):
        for f in sorted(files):
            p = os.path.join(base, f)
            z.write(p, p, compress_type=zipfile.ZIP_DEFLATED, compresslevel=6)
PY
)
echo "built: $OUT/Terminus-unsigned.ipa"
