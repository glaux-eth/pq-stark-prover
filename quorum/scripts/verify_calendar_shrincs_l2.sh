#!/bin/sh
# Run from the repository root. Regenerates the mixed proof and deployment key.
set -eu
export CARGO_NET_OFFLINE=true FOUNDRY_OFFLINE=true FOUNDRY_CONFIG=quorum/foundry.toml
example=calendar-shrincs-stark-l2
crate=calendar-shrincs-recursion
cargo fmt -p calendar-shrincs-air -p "$crate" -- --check
cargo clippy --locked -p "$crate" --all-targets --features fixtures -- -D warnings
cargo test --locked --release -p calendar-shrincs-air -p "$crate"
cargo run --locked --release -p "$crate" --example calendar_codegen -- --check
cargo run --locked --release --manifest-path quorum/Cargo.toml -p quorum-prover -- generate --out-dir quorum/target/generated
forge fmt --check "quorum/examples/$example"
cargo run --locked --release -p "$crate" --features fixtures --example calendar_c16
cargo run --locked --release -p "$crate" --features fixtures --example calendar_c16 -- --check
for profile in default osaka
do
  suffix=""
  if [ "$profile" = osaka ]; then suffix="-osaka"; fi
  FOUNDRY_PROFILE="$profile" FOUNDRY_TEST="quorum/examples/$example" forge test --offline --isolate \
    --out "quorum/target/$example-out$suffix" --cache-path "quorum/target/$example-cache$suffix" \
    --match-path "quorum/examples/$example/*.t.sol" -vv
done
python3 -B -m unittest discover -s quorum/scripts -p test_check_example_runtime.py
python3 -B quorum/scripts/check_example_runtime.py "$example"
