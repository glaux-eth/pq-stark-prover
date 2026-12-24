//! Write the binary fixtures for quorum/examples/direct-mldsa65.
//!
//! kat.bin:         pk || sig("abc", "quorum") || sig("abc", "") || sig(4096 * 5a, 255 * a5)
//! quorum-2of3.bin: action hash || pk[3] || sig(k=1, member 0) || sig(k=2, member 0) || sig(k=2, member 2)
#![forbid(unsafe_code)]
use ml_dsa_65::{PublicKey, SecretKey, Signature, keygen, shake::shake256, sign, verify};
use std::{env, fs, path::PathBuf};

// NIST ACVP-Server v1.1.0.43, ML-DSA-keyGen-FIPS204, group 2 case 26, as in tests/vectors.rs.
const SEED: &str = "A991FD42B071D49C48AE3E75C647459E0DAAD1E1BA356A04801912D3294BCFF8";
const PK_SHAKE256: &str = "ec39b00c9031e14e972d23b06640342d1a78fa5df0ef12aa3236a50ac6e7bd8f";
// OpenSSL deterministic signature of "abc" under context "quorum".
const SIG_SHAKE256: &str = "d17bd740071fb80b0db284729c6c7a113b7687fff9578804bdb36a8efad26beb";
const KECCAK_EMPTY: &str = "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470";

fn hex(s: &str) -> [u8; 32] {
    assert_eq!(s.len(), 64);
    std::array::from_fn(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
}

// The crate exposes only SHAKE. The roster and action digest need the EVM's Keccak-256.
fn keccak256(data: &[u8]) -> [u8; 32] {
    let mut padded = data.to_vec();
    padded.push(1);
    padded.resize(padded.len().next_multiple_of(136), 0);
    *padded.last_mut().unwrap() |= 0x80;
    let mut state = [0; 25];
    for block in padded.as_chunks::<136>().0 {
        for (lane, bytes) in state.iter_mut().zip(block.as_chunks::<8>().0) {
            *lane ^= u64::from_le_bytes(*bytes);
        }
        permute(&mut state);
    }
    std::array::from_fn(|i| state[i / 8].to_le_bytes()[i % 8])
}

fn permute(a: &mut [u64; 25]) {
    let mut lfsr = 1u8;
    for _ in 0..24 {
        let parity: [u64; 5] =
            std::array::from_fn(|x| a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20]);
        for (i, lane) in a.iter_mut().enumerate() {
            *lane ^= parity[(i + 4) % 5] ^ parity[(i + 1) % 5].rotate_left(1);
        }
        let (mut x, mut y, mut moved) = (1, 0, a[1]);
        for t in 1..25u32 {
            (x, y) = (y, (2 * x + 3 * y) % 5);
            let rotated = moved.rotate_left((t * (t + 1) / 2) % 64);
            moved = std::mem::replace(&mut a[x + 5 * y], rotated);
        }
        for row in a.as_chunks_mut::<5>().0 {
            let b = *row;
            for (x, lane) in row.iter_mut().enumerate() {
                *lane = b[x] ^ (!b[(x + 1) % 5] & b[(x + 2) % 5]);
            }
        }
        for j in 0..7 {
            if lfsr & 1 == 1 {
                a[0] ^= 1 << ((1 << j) - 1);
            }
            let feedback = if lfsr & 0x80 == 0 { 0 } else { 0x71 };
            lfsr = (lfsr << 1) ^ feedback;
        }
    }
}

fn checked_sign(keys: &(PublicKey, SecretKey), message: &[u8], context: &[u8]) -> Signature {
    let signature = sign(&keys.1, message, context).unwrap();
    assert!(verify(&keys.0, message, context, &signature));
    signature
}

fn kat() -> Vec<u8> {
    let keys = keygen(&hex(SEED));
    let signature = checked_sign(&keys, b"abc", b"quorum");
    assert_eq!(shake256::<32>(&keys.0), hex(PK_SHAKE256));
    assert_eq!(shake256::<32>(&signature), hex(SIG_SHAKE256));
    let empty = checked_sign(&keys, b"abc", b"");
    let long = checked_sign(&keys, &[0x5a; 4096], &[0xa5; 255]);
    [&keys.0[..], &signature, &empty, &long].concat()
}

fn roster_root(keys: &[(PublicKey, SecretKey)]) -> [u8; 32] {
    let mut nodes = vec![[0; 32]; 128];
    for (node, (pk, _)) in nodes.iter_mut().zip(keys) {
        *node = keccak256(&[&[0][..], pk].concat());
    }
    while nodes.len() > 1 {
        nodes = nodes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| keccak256(pair.as_flattened()))
            .collect();
    }
    nodes[0]
}

fn quorum() -> Vec<u8> {
    // Public test seeds. Never use these keys outside tests.
    let keys = [1, 2, 3].map(|byte| keygen(&[byte; 32]));
    let root = roster_root(&keys);
    let tag = keccak256(b"glaux.quorum.direct.mldsa65.action.v1");
    let action = keccak256(b"example action hash");
    let digest = |threshold: u8| {
        // Version 1, count mode, capacity 16, epoch 1.
        let mut policy = [0; 32];
        policy[..4].copy_from_slice(&[1, 0, 7, 16]);
        policy[11] = threshold;
        policy[19] = 1;
        keccak256(&[tag, root, policy, action].concat())
    };
    let one = checked_sign(&keys[0], &digest(1), b"");
    let first = checked_sign(&keys[0], &digest(2), b"");
    let second = checked_sign(&keys[2], &digest(2), b"");
    [
        &action[..],
        &keys[0].0,
        &keys[1].0,
        &keys[2].0,
        &one,
        &first,
        &second,
    ]
    .concat()
}

fn main() {
    assert_eq!(keccak256(b""), hex(KECCAK_EMPTY));
    let directory = env::args_os().nth(1).map_or_else(
        || {
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../../quorum/examples/direct-mldsa65/fixtures")
        },
        PathBuf::from,
    );
    fs::create_dir_all(&directory).unwrap();
    for (name, bytes) in [("kat.bin", kat()), ("quorum-2of3.bin", quorum())] {
        let path = directory.join(name);
        fs::write(&path, &bytes).unwrap();
        println!("{} {} bytes", path.display(), bytes.len());
    }
}
