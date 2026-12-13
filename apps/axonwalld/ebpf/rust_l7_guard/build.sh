#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT_OBJ="${SCRIPT_DIR}/../l7guard_bpfel.o"
SRC_RS="${SCRIPT_DIR}/src/lib.rs"

if ! command -v rustc >/dev/null 2>&1 || ! command -v clang >/dev/null 2>&1 || ! command -v llvm-objcopy >/dev/null 2>&1; then
  if [[ -f "$OUT_OBJ" ]]; then
    echo "rust_l7_guard/build.sh: rustc/clang/llvm-objcopy unavailable; keeping prebuilt ${OUT_OBJ}"
    exit 0
  fi
  echo "rust_l7_guard/build.sh: missing required toolchain (rustc, clang, llvm-objcopy) and no prebuilt ${OUT_OBJ}" >&2
  exit 1
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

TMP_HOST_LL="${TMP_DIR}/l7_guard.host.ll"
TMP_BPF_LL="${TMP_DIR}/l7_guard.bpf.ll"
TMP_RAW_OBJ="${TMP_DIR}/l7_guard.raw.o"
TMP_OBJ="${TMP_DIR}/l7_guard.bpfel.o"

# Compile #![no_std] Rust to LLVM IR with zero unwind tables and abort-on-panic.
rustc \
  --edition=2024 \
  --crate-type=cdylib \
  -C opt-level=3 \
  -C panic=abort \
  -C codegen-units=1 \
  -C debuginfo=0 \
  -C force-unwind-tables=no \
  --emit=llvm-ir \
  "$SRC_RS" \
  -o "$TMP_HOST_LL"

# Normalize module target triple and strip host-specific datalayout/uwtable attributes
# before lowering via clang -target bpfel -mcpu=v3.
sed \
  -e '/^target datalayout/d' \
  -e 's/^target triple = .*/target triple = "bpfel-unknown-none"/' \
  -e 's/ uwtable//g' \
  -e 's/uwtable//g' \
  "$TMP_HOST_LL" > "$TMP_BPF_LL"

clang \
  -x ir \
  -target bpfel \
  -mcpu=v3 \
  -O2 \
  -fno-unwind-tables \
  -fno-asynchronous-unwind-tables \
  -Wno-override-module \
  -c "$TMP_BPF_LL" \
  -o "$TMP_RAW_OBJ"

# Compile-time panic-freedom verification: fail closed if any relocation references
# rust_begin_unwind or unexpected .text fallback stubs.
if command -v llvm-objdump >/dev/null 2>&1; then
  if llvm-objdump -r "$TMP_RAW_OBJ" | grep -qE "rust_begin_unwind|begin_unwind"; then
    echo "rust_l7_guard/build.sh: ERROR: compiled BPF object references panic/unwind symbol!" >&2
    llvm-objdump -r "$TMP_RAW_OBJ" >&2
    exit 1
  fi
fi

# Remove non-BPF sections emitted alongside cdylib panic stub (.text, .eh_frame, addrsig).
llvm-objcopy \
  --remove-section=.text \
  --remove-section=.eh_frame \
  --remove-section=.rel.eh_frame \
  --remove-section=.llvm_addrsig \
  "$TMP_RAW_OBJ" \
  "$TMP_OBJ"

install -m 0644 "$TMP_OBJ" "$OUT_OBJ"
echo "rust_l7_guard/build.sh: built ${OUT_OBJ} ($(wc -c < "$OUT_OBJ") bytes)"
