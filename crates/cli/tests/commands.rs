use std::process::Command;

fn run(args: &[&str], ok: bool) -> String {
    let out = Command::new(env!("CARGO_BIN_EXE_pqsp"))
        .args(args)
        .output()
        .unwrap();
    assert_eq!(
        out.status.success(),
        ok,
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap().trim().to_owned()
}

#[test]
fn commands() {
    let seed = "42".repeat(32);
    let msg = "ab".repeat(32);
    let pk = "a23085eedbe3d93c8369c1078cf196e8f1722b3a43e71de55022504c45f328ccaa";
    assert_eq!(
        run(&["keygen", "--seed", &seed], true),
        format!(r#"{{"pk":"{pk}","seed":"{seed}"}}"#)
    );
    let signed = run(&["sign", "--msg", &msg, "--seed", &seed], true);
    let sig = signed
        .strip_prefix(&format!(r#"{{"pk":"{pk}","msg":"{msg}","sig":""#))
        .unwrap()
        .strip_suffix(r#"","sig_bytes":7368}"#)
        .unwrap();
    assert_eq!(sig.len(), 14736);
    let check = |m: &str, s: &str, ok| run(&["verify", "--pk", pk, "--msg", m, "--sig", s], ok);
    assert_eq!(
        check(&msg, sig, true),
        r#"{"valid":true,"perm_count":2042}"#
    );
    assert!(check(&"00".repeat(32), sig, false).contains(r#""valid":false"#));
    assert_eq!(
        check(&msg, &sig[..16], false),
        r#"{"valid":false,"perm_count":0}"#
    );
    run(&["bench", "--count", "0"], false);
    run(&["keygen", "--seed", &"+1".repeat(32)], false);
}

#[test]
fn batch_commands() {
    use bridge::erc4337_glaux_v1::{BatchHeader, HEADER_BYTES, reconstruct_statement};
    use std::{fmt::Write, fs};
    let fast = cfg!(feature = "insecure-fast-test");
    assert_eq!(run(&["--help"], true).contains("--fast"), fast);
    let batch = |args: &[&str], ok| {
        let mut with_fast = args.to_vec();
        with_fast.push("--fast");
        if fast {
            run(&with_fast, ok)
        } else {
            // Valid commands with the extra flag must fail during parsing.
            if ok {
                assert!(run(&with_fast, false).is_empty());
            }
            run(args, ok)
        }
    };
    let dir = std::env::temp_dir().join(format!("pqsp-test-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let path = |name: &str| dir.join(name).into_os_string().into_string().unwrap();
    let proof = path("proof");
    let bridge = path("bridge");
    let signatures = path("signatures");
    let second = path("second");
    let seed = "42".repeat(32);
    let summary = batch(&["prove", "--seed", &seed, "--out", &proof], true);
    let bytes = fs::read(&proof).unwrap();
    let prefix = &bytes[..HEADER_BYTES + 118];
    let header = if fast { [1, 8, 10, 8] } else { [1, 16, 19, 24] };
    assert_eq!(bytes[prefix.len()..prefix.len() + 4], header);
    let h = BatchHeader::decode(&prefix[..HEADER_BYTES]).unwrap();
    let public = h.public_inputs_hash().unwrap();
    let statement = reconstruct_statement(public, h.program_id, 3, prefix).unwrap();
    let signature = pq_sig::keygen_from_seed([0x42; 32]).sign(&statement.inputs[0].1);
    fs::write(&bridge, prefix).unwrap();
    fs::write(&signatures, signature.to_bytes()).unwrap();
    batch(
        &[
            "prove-batch",
            "--bridge",
            &bridge,
            "--signatures",
            &signatures,
            "--out",
            &second,
        ],
        true,
    );
    assert_eq!(fs::read(&second).unwrap(), bytes);
    let hex = |data: &[u8]| {
        let mut s = String::new();
        for b in data {
            write!(s, "{b:02x}").unwrap();
        }
        s
    };
    assert!(summary.contains(&hex(&public)));
    let verify = |hash: &str, ok| {
        batch(
            &[
                "verify-batch",
                "--proof",
                &proof,
                "--public-inputs-hash",
                hash,
                "--program-id",
                &hex(&h.program_id),
            ],
            ok,
        )
    };
    assert_eq!(verify(&hex(&public), true), r#"{"valid":true}"#);
    assert_eq!(verify(&"00".repeat(32), false), r#"{"valid":false}"#);
    for file in [proof, bridge, signatures, second] {
        fs::remove_file(file).unwrap();
    }
    fs::remove_dir(dir).unwrap();
}

#[test]
fn recursive_commands() {
    use bridge::erc4337_glaux_v2::{BatchHeader, HEADER_BYTES, program_id};
    let encode = |v: [u8; 32]| v.map(|b| format!("{b:02x}")).concat();
    let program = encode(program_id());
    let zero = "00".repeat(32);
    for n in [5, 16, 64, 128] {
        let path = format!("../../vectors/v2/n{n}.bin");
        let bytes = std::fs::read(&path).unwrap();
        let header = BatchHeader::decode(&bytes[..HEADER_BYTES]).unwrap();
        let public = encode(header.public_inputs_hash().unwrap());
        let verify = |hash: &str, id: &str, ok| {
            run(
                &[
                    "verify-recursive",
                    "--public-inputs-hash",
                    hash,
                    "--program-id",
                    id,
                    "--proof",
                    &path,
                ],
                ok,
            )
        };
        assert_eq!(verify(&public, &program, true), r#"{"valid":true}"#);
        assert_eq!(
            run(
                &[
                    "verify-recursive",
                    "--program-id",
                    &program,
                    "--proof",
                    &path
                ],
                true
            ),
            r#"{"valid":true}"#
        );
        assert_eq!(verify(&zero, &program, false), r#"{"valid":false}"#);
        verify(&public, &zero, false);
        // A complete proof cannot be passed as a bridge to the prover.
        run(
            &["prove-recursive", "--bridge", &path, "--signatures", &path],
            false,
        );
    }
}

#[test]
fn slh_recursive_commands() {
    use bridge::erc4337_glaux_slh_v1::{BatchHeader, HEADER_BYTES, program_id};
    let encode = |v: [u8; 32]| v.map(|b| format!("{b:02x}")).concat();
    let program = encode(program_id());
    let other = encode(bridge::erc4337_glaux_v2::program_id());
    for name in ["n5", "n16", "entrypoint"] {
        let path = format!("../../vectors/slh/{name}.bin");
        let bytes = std::fs::read(&path).unwrap();
        let h = BatchHeader::decode(&bytes[..HEADER_BYTES]).unwrap();
        let public = encode(h.public_inputs_hash().unwrap());
        let verify = |hash: &str, id: &str, ok| {
            run(
                &[
                    "verify-slh-recursive",
                    "--public-inputs-hash",
                    hash,
                    "--program-id",
                    id,
                    "--proof",
                    &path,
                ],
                ok,
            )
        };
        assert_eq!(verify(&public, &program, true), r#"{"valid":true}"#);
        assert_eq!(
            verify(&"00".repeat(32), &program, false),
            r#"{"valid":false}"#
        );
        verify(&public, &other, false);
        run(
            &["verify-recursive", "--program-id", &other, "--proof", &path],
            false,
        );
        run(
            &[
                "prove-slh-recursive",
                "--bridge",
                &path,
                "--signatures",
                &path,
            ],
            false,
        );
    }
}
