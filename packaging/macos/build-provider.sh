#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/../.."
arch=$(uname -m)
out="$PWD/target/provider-$arch"
src="$out/hev"
commit=b9b9b7b9b0febe32bb5d8cdb9ffa414d94242b75
mkdir -p "$out"
xcrun clang -std=c11 -Wall -Werror packaging/macos/probe-test.c -o "$out/check-probe"
"$out/check-probe"
if [[ ! -d "$src/.git" ]]; then
    git clone --depth 1 --branch 2.9.3 https://github.com/heiher/hev-socks5-tunnel.git "$src"
fi
[[ "$(git -C "$src" rev-parse HEAD)" = "$commit" ]]
git -C "$src" submodule update --init --recursive
make -C "$src" PP="xcrun clang" CC="xcrun clang" CFLAGS="-arch $arch -mmacosx-version-min=11.0" static
xcrun clang -fobjc-arc -fblocks -arch "$arch" -mmacosx-version-min=11.0 \
    -I"$src/src" packaging/macos/PacketTunnel.m "$src/bin/libhev-socks5-tunnel.a" \
    "$src/third-part/lwip/bin/liblwip.a" "$src/third-part/yaml/bin/libyaml.a" \
    "$src/third-part/hev-task-system/bin/libhev-task-system.a" \
    -framework Foundation -framework NetworkExtension -o "$out/PacketTunnel"
find "$src" -type f \( -iname 'LICENSE*' -o -iname COPYING \) -exec cat {} \; > "$out/ThirdParty.txt"
test -s "$out/ThirdParty.txt"
lipo "$out/PacketTunnel" -verify_arch "$arch"
