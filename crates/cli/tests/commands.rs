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
