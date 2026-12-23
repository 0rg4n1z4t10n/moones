#!/bin/bash
# Builds the C side of tests/layout/layout.lua for every architecture and diffs
# it against LuaJIT's view of tmp/cdef.i on the same architecture.
#
# Usage: tests/layout/run.sh LUAJIT SCHEMA.lua CDEF.i CC SDK_PATH MIN_VERSION ARCH...
set -euo pipefail

luajit=$1 schema=$2 cdef=$3 cc=$4 sdk=$5 min=$6
shift 6
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

"$luajit" "$here/layout.lua" c "$schema" > "$work/layout.c"
status=0
tested=0
for arch in "$@"; do
    if ! arch "-$arch" /usr/bin/true 2>/dev/null; then
        echo "skip $arch: this Mac can't run $arch code"
        continue
    fi
    "$cc" -arch "$arch" -isysroot "$sdk" -mmacosx-version-min="$min" -w -o "$work/layout-$arch" "$work/layout.c"
    arch "-$arch" "$work/layout-$arch" > "$work/c-$arch.txt"
    arch "-$arch" "$luajit" "$here/layout.lua" ffi "$schema" "$cdef" > "$work/ffi-$arch.txt"
    lines=$(wc -l < "$work/c-$arch.txt" | tr -d ' ')
    if diff -u --label "C ($arch)" --label "LuaJIT FFI ($arch)" "$work/c-$arch.txt" "$work/ffi-$arch.txt"; then
        echo "ok   $arch: $lines layout and enum values match"
    else
        echo "FAIL $arch: LuaJIT's view of the Endpoint Security types differs from C"
        status=1
    fi
    tested=$((tested + 1))
done
[[ $tested -gt 0 ]] || { echo "no architecture could be tested"; exit 1; }
exit $status
