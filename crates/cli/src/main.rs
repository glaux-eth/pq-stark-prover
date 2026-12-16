mod recursive;
mod slh;
mod stark;
use pq_sig::{
    PUBLIC_KEY_BYTES, PublicKey, SIGNATURE_BYTES, Signature, keygen_from_seed, verify_counting,
};
use std::{
    env,
    fmt::Write,
    hint::black_box,
    process::ExitCode,
    time::{Duration, Instant},
};

const USAGE: &str = "pqsp keygen --seed HEX64
pqsp sign --seed HEX64 --msg HEX64
pqsp verify --pk HEX66 --msg HEX64 --sig HEX14736
pqsp bench --count N
pqsp prove --seed HEX64 [--user-op-hash HEX64] [--out FILE]
pqsp prove-batch --bridge FILE --signatures FILE [--out FILE]
pqsp verify-batch --public-inputs-hash HEX64 --program-id HEX64 --proof FILE
pqsp bench-stark --slots N
pqsp prove-recursive --bridge FILE --signatures FILE [--out FILE]
pqsp verify-recursive [--public-inputs-hash HEX64] --program-id HEX64 --proof FILE
pqsp prove-slh-recursive --bridge FILE --signatures FILE [--out FILE]
pqsp verify-slh-recursive [--public-inputs-hash HEX64] --program-id HEX64 --proof FILE";

fn decode<const N: usize>(input: &str) -> Result<[u8; N], &'static str> {
    let s = input.strip_prefix("0x").unwrap_or(input);
    if s.len() != 2 * N || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("invalid hex length or character");
    }
    let mut bytes = [0; N];
    for (i, b) in bytes.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).map_err(|_| "invalid hex")?;
    }
    Ok(bytes)
}
fn hex(input: &[u8]) -> String {
    let mut s = String::with_capacity(input.len() * 2);
    for b in input {
        write!(s, "{b:02x}").unwrap();
    }
    s
}
fn bench(count: u32) -> Result<(), &'static str> {
    if count == 0 {
        return Err("count must be positive");
    }
    let mut times = [Duration::ZERO; 3];
    for i in 0..count {
        let mut seed = [0; 32];
        seed[..4].copy_from_slice(&i.to_be_bytes());
        let msg = black_box([0xab; 32]);
        let start = Instant::now();
        let kp = keygen_from_seed(black_box(seed));
        times[0] += start.elapsed();
        let start = Instant::now();
        let sig = kp.sign(&msg);
        times[1] += start.elapsed();
        let start = Instant::now();
        let (valid, perms) = verify_counting(&kp.public_key, &msg, black_box(&sig));
        times[2] += start.elapsed();
        if valid.is_err() || perms != 2042 {
            return Err("benchmark verification failed");
        }
    }
    let [keygen, sign, verify] = times.map(|t| t.as_secs_f64() * 1000.0 / f64::from(count));
    println!(
        r#"{{"count":{count},"keygen_ms":{keygen:.6},"sign_ms":{sign:.6},"verify_ms":{verify:.6}}}"#
    );
    Ok(())
}
fn run() -> Result<(), &'static str> {
    let args: Vec<_> = env::args().skip(1).collect();
    let Some((cmd, flags)) = args.split_first() else {
        return Err(USAGE);
    };
    let flag = |name: &str| {
        flags
            .as_chunks::<2>()
            .0
            .iter()
            .find(|p| p[0] == name)
            .map(|p| p[1].as_str())
            .ok_or(USAGE)
    };
    match (cmd.as_str(), flags.len()) {
        (
            "prove-recursive" | "verify-recursive" | "prove-slh-recursive" | "verify-slh-recursive",
            _,
        ) => return recursive::run(cmd, flags),
        ("prove" | "prove-batch" | "verify-batch" | "bench-stark", _) => {
            return stark::run(cmd, flags);
        }
        ("--help" | "-h", 0) => {
            println!("{USAGE}");
            #[cfg(feature = "insecure-fast-test")]
            println!("STARK commands accept --fast for insecure testing only.");
        }
        ("keygen", 2) => {
            let seed = decode(flag("--seed")?)?;
            let pk = keygen_from_seed(seed).public_key;
            println!(
                r#"{{"pk":"{}","seed":"{}"}}"#,
                hex(&pk.to_bytes()),
                hex(&seed)
            );
        }
        ("sign", 4) => {
            let seed = decode(flag("--seed")?)?;
            let msg = decode(flag("--msg")?)?;
            let kp = keygen_from_seed(seed);
            let sig = kp.sign(&msg).to_bytes();
            println!(
                r#"{{"pk":"{}","msg":"{}","sig":"{}","sig_bytes":{}}}"#,
                hex(&kp.public_key.to_bytes()),
                hex(&msg),
                hex(&sig),
                sig.len()
            );
        }
        ("verify", 6) => {
            let parsed = (|| {
                let pk = PublicKey::from_bytes(&decode::<PUBLIC_KEY_BYTES>(flag("--pk")?)?)
                    .map_err(|_| "invalid public key")?;
                let msg = decode(flag("--msg")?)?;
                let sig = Signature::from_bytes(&decode::<SIGNATURE_BYTES>(flag("--sig")?)?)
                    .map_err(|_| "invalid signature encoding")?;
                Ok((pk, msg, sig))
            })();
            let (pk, msg, sig) =
                parsed.inspect_err(|_: &&str| println!(r#"{{"valid":false,"perm_count":0}}"#))?;
            let (result, count) = verify_counting(&pk, &msg, &sig);
            println!(r#"{{"valid":{},"perm_count":{count}}}"#, result.is_ok());
            result.map_err(|_| "signature verification failed")?;
        }
        ("bench", 2) => bench(flag("--count")?.parse().map_err(|_| "invalid count")?)?,
        _ => return Err(USAGE),
    }
    Ok(())
}
fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}
