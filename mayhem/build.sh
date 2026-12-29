#!/usr/bin/env bash
#
# mayhem/build.sh — builds binrw's cargo-fuzz targets (sanitized libFuzzer binaries,
# ASan via RUSTFLAGS) and, with the project's NORMAL flags, its test suite.
#
# Runs inside the commit image as `mayhem` in /mayhem. Toolchain and cargo registry
# live at $CARGO_HOME=/opt/toolchains/rust/cargo (Dockerfile ENV). SPEC §6.5: the PATCH
# tier re-runs this OFFLINE with CARGO_NET_OFFLINE=true, so no `--offline` here.
set -euo pipefail

# clang rejects SOURCE_DATE_EPOCH='' — must be unset or a valid integer.
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

: "${MAYHEM_JOBS:=$(nproc)}"
export CARGO_BUILD_JOBS="$MAYHEM_JOBS"
: "${SRC:=/mayhem}"
# DWARF <= 3 (SPEC §6.2 item 10).
: "${RUST_DEBUG_FLAGS:=-C debuginfo=2 -C force-frame-pointers=yes -Zdwarf-version=3}"

# Rust sanitizes via RUSTFLAGS, not clang's $SANITIZER_FLAGS; an explicit empty
# SANITIZER_FLAGS (the spec's no-sanitizer switch) builds without ASan.
RUST_SAN="-Zsanitizer=address"
if [ "${SANITIZER_FLAGS+set}" = set ] && [ -z "$SANITIZER_FLAGS" ]; then RUST_SAN=""; fi

cd "$SRC"

FUZZ_DIR="mayhem/fuzz"
TRIPLE="x86_64-unknown-linux-gnu"

FUZZ_TARGETS=()
for f in "$FUZZ_DIR"/fuzz_targets/*.rs; do
  FUZZ_TARGETS+=("$(basename "${f%.*}")")
done
[ "${#FUZZ_TARGETS[@]}" -gt 0 ] || { echo "ERROR: no fuzz targets under $FUZZ_DIR/fuzz_targets/" >&2; exit 1; }

# LeakSanitizer off at build time (SPEC §6.2 item 15): a C hook object linked into every fuzz binary.
mkdir -p "$FUZZ_DIR/target"
LSAN_OBJ="$SRC/$FUZZ_DIR/target/lsan_off.o"
${CC:-clang} -c -g -gdwarf-3 mayhem/lsan_off.c -o "$LSAN_OBJ"

# The first CU in .debug_info is what the gate reads and rustc's bundled ASan runtime is DWARF 5, so
# the (DWARF 3) hook object is pre-linked to come first.
# cc-rs builds libFuzzer's C++ with the compiler's default DWARF (5 on clang-19); pin it to 3.
export CFLAGS="${CFLAGS:-} -gdwarf-3" CXXFLAGS="${CXXFLAGS:-} -gdwarf-3"

echo "=== cargo fuzz build (ASan via RUSTFLAGS) ==="
for t in "${FUZZ_TARGETS[@]}"; do
  echo "--- building fuzz target: $t ---"
  RUSTFLAGS="${RUSTFLAGS:-} --cfg fuzzing $RUST_SAN $RUST_DEBUG_FLAGS -Zpre-link-arg=$LSAN_OBJ" \
    cargo fuzz build --fuzz-dir "$FUZZ_DIR" -O --debug-assertions "$t"
  bin="$SRC/$FUZZ_DIR/target/$TRIPLE/release/$t"
  [ -x "$bin" ] || { echo "ERROR: expected fuzz binary not found at $bin" >&2; exit 1; }
  cp "$bin" "/mayhem/$t"
  echo "built /mayhem/$t"
done

# Test suite with the project's NORMAL flags (no sanitizer); test.sh only runs it.
# (`ui` needs trybuild + exact compiler diagnostics, `derive_rustfmt` needs rustfmt.)
echo "=== cargo test --no-run (normal flags) ==="
TEST_ARGS=(--lib)
for f in binrw/tests/*.rs; do
  n="$(basename "${f%.rs}")"
  case "$n" in ui|derive_rustfmt) continue ;; esac
  TEST_ARGS+=(--test "$n")
done
TEST_ARGS+=(--test derive --test io)
env -u RUSTFLAGS cargo test -p binrw --no-run "${TEST_ARGS[@]}"
printf '%s\n' "${TEST_ARGS[@]}" > "$SRC/target/.mayhem-test-args"
# binrw_derive's own unit tests, as upstream's plain `cargo test` runs. Doctests (binrw/src)
# cannot be prebuilt (`--doc --no-run` is rejected by cargo); rustdoc compiles them when test.sh runs them.
env -u RUSTFLAGS cargo test -p binrw_derive --no-run

echo "build.sh complete"
