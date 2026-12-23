#![forbid(unsafe_code)]

use std::process::{Command, Output};

const HASH: &str = "0xef40dc4e33e50f0d500d72412c44fa9bbe843d29ec2d72502f3ca55a36ea78b0";
const SIGNER: &str = "0x79d9A6d750690dba4E2F862f38b712188E3E567D";

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_quorum-prover"))
        .args([
            "prove",
            "--chain-id",
            "1",
            "--capacity",
            "16",
            "--epoch",
            "1",
            "--blinded",
        ])
        .args(args)
        .output()
        .unwrap()
}

fn rejected(args: &[&str], reason: &str) {
    let output = run(args);
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    let err = String::from_utf8(output.stderr).unwrap();
    assert!(err.starts_with(&format!("prove: {reason}")), "{err}");
}

#[test]
fn safe_inputs_match_on_chain_digest() {
    let output = run(&[
        "--preimage",
        HASH,
        "--signer",
        SIGNER,
        "--valid-after",
        "1",
        "--valid-until",
        "3600",
        "--threshold",
        "9",
        "--test-roster-size",
        "12",
        "--inputs-only",
    ]);
    assert!(output.status.success(), "{:?}", output.stderr);
    let json = String::from_utf8(output.stdout).unwrap();
    assert!(json.contains(&format!(r#""preimage":"{HASH}""#)));
    assert!(json.contains(
        r#""action_digest":"0x0d7a9c56c0c2c974a28534da5f1a39f476b7c0b0e3d865879311a8a5060afa84""#
    ));
    assert!(json.contains(
        r#""statement_hash":"0x81f3d5dac88bf0fa8faf7445d087d98ecbc0356d83f03c280b50a8b15a496617""#
    ));
    assert!(!json.contains("\"proof\""));
}

#[test]
fn malformed_preimages_exit_before_proving() {
    for value in [
        &HASH[2..],
        &HASH[..65],
        &format!("{HASH}00"),
        &HASH.replace('4', "z"),
    ] {
        rejected(
            &["--preimage", value],
            "--preimage: expected 0x followed by 64 hexadecimal digits",
        );
    }
    rejected(
        &["--preimage", "--inputs-only"],
        "missing value for --preimage",
    );
    rejected(
        &["--preimage", HASH, "--preimage", HASH],
        "repeated option --preimage",
    );
}

#[test]
fn invalid_window_and_mixed_modes_fail_closed() {
    for until in ["0", "1"] {
        rejected(
            &[
                "--preimage",
                HASH,
                "--signer",
                SIGNER,
                "--valid-after",
                "2",
                "--valid-until",
                until,
            ],
            "invalid validity window",
        );
    }
    rejected(
        &[
            "--preimage",
            HASH,
            "--signer",
            SIGNER,
            "--controller",
            SIGNER,
        ],
        "choose --signer",
    );
    rejected(
        &["--preimage", HASH, "--signer", SIGNER, "--value", "1"],
        "controller fields",
    );
    rejected(
        &[
            "--preimage",
            HASH,
            "--signer",
            SIGNER,
            "--valid-after",
            "1",
            "--valid-until",
            "1",
            "--threshold",
            "1",
            "--inputs-only",
            "--out",
            "unused",
        ],
        "--inputs-only",
    );
}

#[test]
fn supplied_roster_requires_matching_approvals() {
    let dir = std::env::temp_dir().join(format!("quorum-cli-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let roster = dir.join("roster.bin");
    let signatures = dir.join("signatures.bin");
    std::fs::write(&roster, [[1u8; 32], [2u8; 32]].as_flattened()).unwrap();
    let args = [
        "--preimage",
        HASH,
        "--signer",
        SIGNER,
        "--valid-after",
        "1",
        "--valid-until",
        "1",
        "--threshold",
        "2",
        "--roster",
        roster.to_str().unwrap(),
    ];
    assert!(
        run(&[&args[..], &["--inputs-only"]].concat())
            .status
            .success()
    );
    rejected(
        &[&args[..], &["--signers", "0,0"]].concat(),
        "unknown or duplicate signer",
    );
    rejected(
        &[&args[..], &["--signers", "0"]].concat(),
        "wrong signer count",
    );
    let prove = [
        &args[..],
        &[
            "--signers",
            "0,1",
            "--signatures",
            signatures.to_str().unwrap(),
        ],
    ]
    .concat();
    std::fs::write(&signatures, [0; 32]).unwrap();
    rejected(&prove, "wrong signature length");
    std::fs::write(&signatures, [0; 2 * slh_dsa::SIG_LEN]).unwrap();
    rejected(&prove, "invalid signature for member 0");
    std::fs::remove_file(signatures).unwrap();
    std::fs::remove_file(roster).unwrap();
    std::fs::remove_dir(dir).unwrap();
}

#[test]
fn compact128_signed_domain() {
    let args = [
        "--preimage",
        HASH,
        "--signer",
        SIGNER,
        "--valid-after",
        "1",
        "--valid-until",
        "3600",
        "--threshold",
        "9",
        "--test-roster-size",
        "12",
        "--inputs-only",
        "--fp4-compact128",
    ];
    let result = run(&args);
    assert!(result.status.success());
    let json = String::from_utf8(result.stdout).unwrap();
    assert!(json.contains("3ea2414156bed8fda3921e958bbc78c8493ea0879974963407feee703ef31949"));
    let mut both = args.to_vec();
    both.push("--fp4");
    rejected(&both, "choose one Fp4 profile");
}
