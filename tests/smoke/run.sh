#!/bin/bash
# Smoke tests for a MoonES binary that has no Endpoint Security entitlement.
#
# Usage: tests/smoke/run.sh BINARY [LUAJIT]
#
# Every tests/smoke/cases/*.lua file is run as `BINARY file.lua`. Its first lines say
# what to expect:
#   -- expect-status: 1
#   -- expect-stderr: <extended regular expression>
# "-- expect-stderr: @es-client" means the script loaded fine and MoonES got as
# far as es_new_client, which fails without the entitlement (and without root).
# Set MOONES_ES_RESULT to the es_new_client_result_t code expected there, and
# MOONES_EXEC to a command prefix such as "arch -x86_64" to pick a slice.
#
# With LUAJIT given, every Lua file in the repository is also compiled with
# `luajit -b` to catch syntax errors.
set -uo pipefail

bin=${1:?usage: tests/smoke/run.sh BINARY [LUAJIT]}
read -r -a exec_prefix <<< "${MOONES_EXEC:-}"
luajit=${2:-}
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)

es_code=${MOONES_ES_RESULT:-[0-9]+}
es_re="es_new_client\(.*\) failed: ${es_code}\$"

pass=0
fail=0
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT

check() { # name status stderr-regex command...
    local name=$1 want_status=$2 want_re=$3
    shift 3
    "$@" >"$out/stdout" 2>"$out/stderr"
    local status=$?
    if [[ $status == "$want_status" ]] && { [[ -z $want_re ]] || grep -Eq -- "$want_re" "$out/stderr"; }; then
        echo "ok   $name"
        pass=$((pass + 1))
    else
        echo "FAIL $name (status $status, want $want_status; stderr should match: $want_re)"
        sed 's/^/     | /' "$out/stderr" "$out/stdout"
        fail=$((fail + 1))
    fi
}

# The checkout isn't owned by root, so scripts need --allow-unsafe-script.
moones() { ${exec_prefix[@]+"${exec_prefix[@]}"} "$bin" "$@"; }
moones_script() { moones --allow-unsafe-script "$@"; }

check "no arguments" 1 '^usage: .* \[--allow-unsafe-script\] SCRIPT$' moones
check "missing script" 1 'open\(.*does-not-exist\.lua\) failed' moones_script "$out/does-not-exist.lua"
check "script not owned by root" 1 'must be owned by root' moones "$root/dat/example.lua"
check "dat/example.lua" 1 "$es_re" moones_script "$root/dat/example.lua"

for case in "$here"/cases/*.lua; do
    status=$(sed -nE 's/^-- expect-status: *//p' "$case" | head -n 1)
    re=$(sed -nE 's/^-- expect-stderr: *//p' "$case" | head -n 1)
    [[ $re == "@es-client" ]] && re=$es_re
    check "cases/$(basename "$case")" "${status:-1}" "$re" moones_script "$case"
done

if [[ -n $luajit ]]; then
    while IFS= read -r -d '' file; do
        case $file in */tests/smoke/cases/syntax-error.lua | */tests/unit/load-syntax-error.lua) continue ;; esac
        check "luajit -b ${file#"$root"/}" 0 '' "$luajit" -b "$file" "$out/bytecode"
    done < <(find "$root/src" "$root/dat" "$root/tests" -name '*.lua' -print0)
fi

echo "$pass passed, $fail failed"
[[ $fail == 0 ]]
