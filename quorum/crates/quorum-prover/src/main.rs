#![forbid(unsafe_code)]

mod bench;
mod command;

use quorum_air::security::budget;
use quorum_prover::{Capacity, by_capacity, codegen, codegen_fp4};
use std::{
    ffi::OsString,
    io,
    path::{Path, PathBuf},
    process::ExitCode,
};

fn print_budget<const M: usize>(profile: &[OsString]) -> bool {
    let budget = if profile == ["--falcon512"] {
        quorum_air::security::budget_falcon::<M>()
    } else if profile == ["--fp4-compact128-v2"] {
        quorum_air::security::budget_compact128_v2::<M>()
    } else if profile == ["--fp4-compact128"] {
        quorum_air::security::budget_compact128::<M>()
    } else if profile == ["--fp4"] {
        quorum_air::security::budget_fp4::<M>()
    } else {
        budget::<M>()
    };
    let [l0, l1a, l1b, l2] = budget
        .layers
        .each_ref()
        .map(|layer| layer.proven_johnson_bits);
    println!(
        "{:>3}  {l0:>10.6}  {l1a:>10.6}  {l1b:>10.6}  {l2:>10.6}  {:>10.6}",
        4 * M,
        budget.union_bits
    );
    budget.meets_minimum()
}

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    match args.as_slice() {
        [command, flag, extra @ ..]
            if command == "security"
                && flag == "--all-capacities"
                && (extra.is_empty()
                    || extra == ["--fp4"]
                    || extra == ["--fp4-compact128"]
                    || extra == ["--fp4-compact128-v2"]
                    || extra == ["--falcon512"]) =>
        {
            println!("Finite classical Johnson soundness (bits)");
            println!("  C          L0         L1a         L1b          L2       Union");
            let mut passes = true;
            for capacity in Capacity::ALL {
                if extra == ["--fp4-compact128-v2"] && capacity == Capacity::C16 {
                    continue;
                }
                passes &= by_capacity!(capacity, print_budget(extra));
            }
            if passes {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        [command, flags @ ..] if command == "bench" => bench::run(flags),
        [command, flags @ ..] if command == "prove" => command::run(flags),
        [command, flag, flags @ ..]
            if (command == "codegen" || command == "generate") && flag == "--fp4" =>
        {
            generate(
                flags,
                "codegen --fp4",
                "../../contracts/src/generated",
                codegen_fp4::generate,
            )
        }
        [command, flag, flags @ ..] if command == "codegen" && flag == "--falcon512" => generate(
            flags,
            "codegen --falcon512",
            "../../examples/falcon512-stark-l2",
            codegen_fp4::falcon::generate,
        ),
        [command, flags @ ..] if command == "generate" => {
            generate(flags, "generate", "solidity", codegen::generate)
        }
        [command, flag] if command == "fixtures" && flag == "--check" => {
            eprintln!("Unimplemented");
            ExitCode::FAILURE
        }
        _ => {
            eprintln!(
                "Usage: quorum-prover security --all-capacities [--fp4|--fp4-compact128|--fp4-compact128-v2|--falcon512]"
            );
            eprintln!("       quorum-prover codegen --fp4|--falcon512 [--out-dir DIR] [--check]");
            eprintln!("       quorum-prover generate [--out-dir DIR] [--check]");
            eprintln!("       {}", bench::USAGE);
            eprintln!("       {}", command::USAGE);
            ExitCode::from(2)
        }
    }
}

/// `default_dir` is relative to this crate.
fn generate(
    mut args: &[OsString],
    command: &str,
    default_dir: &str,
    generator: fn(&Path, bool) -> io::Result<()>,
) -> ExitCode {
    let mut out_dir = None;
    let mut check = false;
    loop {
        match args {
            [flag, dir, rest @ ..]
                if flag == "--out-dir"
                    && out_dir.is_none()
                    && !dir.as_encoded_bytes().starts_with(b"--") =>
            {
                out_dir = Some(PathBuf::from(dir));
                args = rest;
            }
            [flag, rest @ ..] if flag == "--check" && !check => {
                check = true;
                args = rest;
            }
            [] => break,
            _ => {
                eprintln!("Usage: quorum-prover {command} [--out-dir DIR] [--check]");
                return ExitCode::from(2);
            }
        }
    }

    let dir =
        out_dir.unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(default_dir));
    match generator(&dir, check) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}
