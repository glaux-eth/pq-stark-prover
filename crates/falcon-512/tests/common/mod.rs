//! Self-contained suite-1 Falcon-512 fixtures under
//! `crates/falcon-512/tests/vectors` (originally sourced from the retired
//! private `pq-compact-module` archive), generated with the official Falcon
//! Round-3 padded reference. See docs/falcon-512-benchmark.md for provenance
//! and the encoding of the intermediate-value fingerprints.

pub fn hex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2));
    (0..s.len())
        .step_by(2)
        .map(|p| u8::from_str_radix(&s[p..p + 2], 16).unwrap())
        .collect()
}

#[derive(Debug)]
pub struct Kat {
    pub pk: Vec<u8>,
    pub msg: Vec<u8>,
    pub sig: Vec<u8>,
    pub draws: usize,
    pub bits: usize,
    pub norm: u64,
    pub fingerprint: Vec<u8>,
}

pub fn kats() -> Vec<Kat> {
    let pks: Vec<_> = include_str!("../vectors/pk.txt").lines().map(hex).collect();
    include_str!("../vectors/round3.txt")
        .lines()
        .map(|line| {
            let mut fields = line.split_whitespace();
            let mut next = || fields.next().unwrap();
            let index: usize = next().parse().unwrap();
            let kat = Kat {
                pk: pks[index].clone(),
                msg: hex(next()),
                sig: hex(next()),
                draws: next().parse().unwrap(),
                bits: next().parse().unwrap(),
                norm: next().parse().unwrap(),
                fingerprint: hex(next()),
            };
            assert_eq!(kat.fingerprint.len(), 32);
            assert!(fields.next().is_none());
            kat
        })
        .collect()
}
