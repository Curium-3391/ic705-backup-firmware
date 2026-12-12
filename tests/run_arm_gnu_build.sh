#!/usr/bin/env bash
# Real ARM GNU Toolchain 14.3.Rel1 integration and reproducibility test.
# This script intentionally does not generate any radio-flashable .dat.
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
FW="$ROOT/firmware"

for command_name in arm-none-eabi-gcc arm-none-eabi-ld arm-none-eabi-objcopy make sha256sum python3; do
    command -v "$command_name" >/dev/null || { echo "MISSING TOOL: $command_name" >&2; exit 2; }
done

VERSION="$(arm-none-eabi-gcc --version | head -n 1)"
echo "Compiler: $VERSION"
case "$VERSION" in
    *14.3.1*20250623*) ;;
    *) echo "REFUSED: expected Arm GNU Toolchain 14.3.Rel1 (GCC 14.3.1 20250623)" >&2; exit 2 ;;
esac

scratch="$(mktemp -d)"
trap 'rm -rf -- "$scratch"' EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }
expect_failure() {
    local label="$1"; shift
    if "$@" >"$scratch/negative.log" 2>&1; then
        cat "$scratch/negative.log" >&2
        fail "unexpected success: $label"
    fi
    echo "PASS (rejected): $label"
}

# Determinism and every advertised payload hash are mandatory; GNU Make
# should stop if any version is incorrectly linked, oversized, or mismatched.
for tag in J140 J141 E140 E141; do
    echo "=== GNU ARM LINK + SHA256: $tag ==="
    make -C "$FW" "TARGET=$tag" verify-hash
    if [[ "$tag" == J140 ]]; then out="$FW/build"; else out="$FW/build/${tag,,}"; fi
    test -s "$out/rb3_backup_fw.bin" || fail "missing $tag ARM binary"
    test -s "$out/rb3_backup_fw.elf" || fail "missing $tag ARM ELF"
    file "$out/rb3_backup_fw.elf" || true
    sha256sum "$out/rb3_backup_fw.bin"
    if [[ "$tag" == J140 ]]; then cp "$out/rb3_backup_fw.bin" "$scratch/j140-original.bin"; fi
done

# Same verified J140 source built twice with the exact reference toolchain.
echo '=== REBUILD BASELINE J140 ==='
make -C "$FW" TARGET=J140 clean
make -C "$FW" TARGET=J140 verify-hash
cmp "$scratch/j140-original.bin" "$FW/build/rb3_backup_fw.bin" || fail 'J140 non-reproducible across clean rebuild'

# Concrete reproducer from Curium: mixed clean all must be refused and not
# create a claim or artifacts; a subsequent J140 build must start clean.
echo '=== OWNERSHIP / MAKE GUARD ==='
shared="$scratch/shared"
expect_failure 'mixed clean all (E140)' make -C "$FW" TARGET=E140 "BUILD_DIR=$shared" clean all
test ! -e "$shared" || fail 'mixed clean all left artifacts in fresh dir'
make -C "$FW" TARGET=J140 "BUILD_DIR=$shared" verify-hash
[[ "$(cat "$shared/.rb3_target")" == J140 ]] || fail 'J140 stamp incorrect'
expect_failure 'E140 may not claim J140 build artifacts' make -C "$FW" TARGET=E140 "BUILD_DIR=$shared" all
[[ "$(cat "$shared/.rb3_target")" == J140 ]] || fail 'ownership stamp modified on rejected switch'

# Inverse scenario, the originally reported one.
other="$scratch/other"
make -C "$FW" TARGET=E140 "BUILD_DIR=$other" verify-hash
expect_failure 'J140 may not claim E140 artifacts' make -C "$FW" TARGET=J140 "BUILD_DIR=$other" all
[[ "$(cat "$other/.rb3_target")" == E140 ]] || fail 'E140 ownership lost'

# Dry runs must leave absent and empty directories completely untouched.
missing="$scratch/missing"
make -n -C "$FW" TARGET=E141 "BUILD_DIR=$missing" all > "$scratch/dry-run.log"
test ! -e "$missing" || fail 'make -n created directory'
empty="$scratch/empty"
mkdir -p "$empty"
make -n -C "$FW" TARGET=J141 "BUILD_DIR=$empty" all > "$scratch/dry-run.log"
test -z "$(ls -A "$empty")" || fail 'make -n changed existing empty directory'

# Partial/truncated/unknown/missing ownership metadata all fail closed.
stale="$scratch/stale"
mkdir -p "$stale"
printf 'stale binary' > "$stale/core.o"
expect_failure 'unstamped directory containing artifacts' make -C "$FW" TARGET=E140 "BUILD_DIR=$stale" all
rm "$stale/core.o"
printf 'E1' > "$stale/.rb3_target"
expect_failure 'malformed stamp' make -C "$FW" TARGET=E140 "BUILD_DIR=$stale" all
rm "$stale/.rb3_target"
mkdir "$stale/.rb3_target"
expect_failure 'stamp is a directory' make -C "$FW" TARGET=E140 "BUILD_DIR=$stale" all

# Source tree must never be permitted as BUILD_DIR when invoking clean.
expect_failure 'dangerous firmware source path clean' make -C "$FW" TARGET=E140 "BUILD_DIR=$FW" clean

# CRLF robustness in script generation, checked with its actual expanded rule.
# Archive copies of the reference linker script can legitimately be CRLF.
printf 'INCLUDE rb3_backup_symbols.ld\r\n' \
  | sed -e 's/\r$//' -e 's/^INCLUDE rb3_backup_symbols\.ld$/INCLUDE rb3_backup_symbols_e140.ld/' \
  | grep -Fxq 'INCLUDE rb3_backup_symbols_e140.ld' || fail 'CRLF normalization regression'

# Host-side state machine test with the same hardened Makefile.
make -C "$FW" TARGET=J140 host-test

printf '\nALL ARM GNU COMPILATION / SHA256 / OWNERSHIP CHECKS PASSED\n'
