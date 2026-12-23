#!/bin/sh
# Compile all three libraries with identical flags, without changing either workspace.
set -eu
cd "$(dirname "$0")/../.."
out=crates/ml-dsa-65/target/comparison
mkdir -p "$out"
build_lib() {
    rustc --edition 2024 -O --crate-type lib --crate-name "$1" "$2/src/lib.rs" --out-dir "$out"
}
build_lib slh_dsa crates/slh-dsa
build_lib lean_sphincs_core lean-sphincs/crates/lean-sphincs-core
build_lib ml_dsa_65 crates/ml-dsa-65
rustc --edition 2024 -O --cfg compare crates/ml-dsa-65/examples/benchmark.rs \
    --extern ml_dsa_65="$out/libml_dsa_65.rlib" \
    --extern slh_dsa="$out/libslh_dsa.rlib" \
    --extern lean_sphincs_core="$out/liblean_sphincs_core.rlib" -o "$out/compare"
"$out/compare"
