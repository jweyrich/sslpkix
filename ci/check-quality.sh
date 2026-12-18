#!/usr/bin/env bash
# Runs the checks of the "Code Quality Checks" CI job: clang-format and cppcheck.
# CI runs this script too, so a local run checks the same files with the same options.
#
# Usage: ci/check-quality.sh [--fix] [format] [cppcheck]
#
#   format    Check that every tracked C and C++ file is formatted by clang-format.
#   cppcheck  Run cppcheck on src/, include/, test/ and ci/.
#   --fix     Reformat the files in place instead of reporting them.
#
# With no check named, both run. The script exits with 1 if a check fails.
#
# Tools:
#   clang-format must be exactly CLANG_FORMAT_VERSION, because each release formats some
#   code differently. If the clang-format on PATH is another version, the script runs the
#   pinned one through uvx or pipx, which download it once and cache it.
#   cppcheck should be CPPCHECK_VERSION, the one CI gets from Ubuntu 24.04. Another version
#   can report different findings, so the script warns about it and still runs.
#
# Files that git does not track are left out, as they are absent in CI.

set -euo pipefail

CLANG_FORMAT_VERSION=18.1.8
CPPCHECK_VERSION=2.13.0

usage() {
    sed -n '5,11p' "$0" | sed 's/^# \{0,1\}//'
}

fix=false
run_format=false
run_cppcheck=false
for arg in "$@"; do
    case "$arg" in
        --fix) fix=true ;;
        format) run_format=true ;;
        cppcheck) run_cppcheck=true ;;
        -h | --help)
            usage
            exit 0
            ;;
        *)
            echo "error: unknown argument: $arg" >&2
            usage >&2
            exit 2
            ;;
    esac
done
if ! $run_format && ! $run_cppcheck; then
    run_format=true
    run_cppcheck=true
fi

cd "$(git rev-parse --show-toplevel)"

# Prints the first dotted version number in a tool's --version output.
version_of() {
    "$@" --version 2>/dev/null | sed -n 's/.*[^0-9.]\([0-9][0-9]*\.[0-9][0-9]*\.[0-9][0-9]*\).*/\1/p' | head -n 1
}

failed=()

check_format() {
    local clang_format=()
    if command -v clang-format >/dev/null && [ "$(version_of clang-format)" = "$CLANG_FORMAT_VERSION" ]; then
        clang_format=(clang-format)
    elif command -v uvx >/dev/null; then
        clang_format=(uvx "clang-format@$CLANG_FORMAT_VERSION")
    elif command -v pipx >/dev/null; then
        clang_format=(pipx run --spec "clang-format==$CLANG_FORMAT_VERSION" clang-format)
    else
        echo "error: needs clang-format $CLANG_FORMAT_VERSION, or uvx or pipx to run it" >&2
        failed+=(format)
        return
    fi
    echo "== clang-format $(version_of "${clang_format[@]}") (${clang_format[*]})"

    local mode=(--dry-run --Werror)
    if $fix; then
        mode=(-i)
    fi
    if git ls-files -z -- '*.c' '*.cpp' '*.h' '*.hpp' | xargs -0 "${clang_format[@]}" "${mode[@]}"; then
        echo "== format: OK"
    else
        echo "== format: FAILED. Run ci/check-quality.sh --fix format to reformat the files."
        failed+=(format)
    fi
}

check_cppcheck() {
    if ! command -v cppcheck >/dev/null; then
        echo "error: needs cppcheck $CPPCHECK_VERSION" >&2
        failed+=(cppcheck)
        return
    fi
    local version
    version="$(version_of cppcheck)"
    echo "== cppcheck $version"
    if [ "$version" != "$CPPCHECK_VERSION" ]; then
        echo "warning: CI runs cppcheck $CPPCHECK_VERSION. This version can report different findings." >&2
    fi

    local cmd=(cppcheck --std=c++20 --language=c++
        "--enable=warning,performance,portability"
        -I include
        --suppressions-list=ci/cppcheck-suppressions.txt
        --inline-suppr
        --error-exitcode=1
        src/ include/ test/ ci/)
    # cppcheck finds the files to check itself, so exclude the ones git does not track.
    # It reads headers only where they are included, and -i does not apply to them.
    local path
    while IFS= read -r -d '' path; do
        case "$path" in
            *.h | *.hpp) ;;
            src/* | include/* | test/* | ci/*) cmd+=("-i$path") ;;
        esac
    done < <(git ls-files -z --others --directory)

    if "${cmd[@]}"; then
        echo "== cppcheck: OK"
    else
        echo "== cppcheck: FAILED"
        failed+=(cppcheck)
    fi
}

if $run_format; then
    check_format
fi
if $run_cppcheck; then
    check_cppcheck
fi

if [ ${#failed[@]} -ne 0 ]; then
    echo "Failed: ${failed[*]}" >&2
    exit 1
fi
