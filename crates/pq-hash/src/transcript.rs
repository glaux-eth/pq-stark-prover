use crate::{Digest, keccak256};
use alloc::vec::Vec;
use pq_field::{Fp, Fp2, P};

/// Tagged Fiat-Shamir state. Tags 2..=8 are for commitments, 9 for
/// queries, and 16..=20 for field challenges. Challenge indices are one byte.
#[derive(Clone)]
pub struct KeccakTranscript(Digest);

impl KeccakTranscript {
    pub fn new(domain: &[u8]) -> Self {
        Self(keccak256(domain))
    }
    pub fn state(&self) -> Digest {
        self.0
    }

    fn tagged(&self, tag: u8, payload: &[u8]) -> Digest {
        let mut input = Vec::with_capacity(33 + payload.len());
        input.push(tag);
        input.extend_from_slice(&self.0);
        input.extend_from_slice(payload);
        keccak256(&input)
    }
    pub fn absorb(&mut self, tag: u8, payload: &[u8]) -> Option<()> {
        if !(2..=8).contains(&tag) {
            return None;
        }
        self.0 = self.tagged(tag, payload);
        Some(())
    }
    fn limb(&self, tag: u8, index: u8, component: u8, nonzero: bool) -> Fp {
        assert!((16..=20).contains(&tag));
        let hash = self.tagged(tag, &[index, component]);
        let offset = u64::from(nonzero);
        let reduced = hash.as_chunks::<8>().0.iter().fold(0u128, |acc, chunk| {
            let x = u64::from_be_bytes(*chunk);
            ((acc << 64) | u128::from(x)) % u128::from(P - offset)
        });
        Fp::from_canonical_checked(offset + reduced as u64).unwrap()
    }
    pub fn challenge_fp(&self, tag: u8, index: u8) -> Fp {
        self.limb(tag, index, 0, false)
    }
    /// Odd tags force a nonzero imaginary component.
    pub fn challenge_fp2(&self, tag: u8, index: u8) -> Fp2 {
        Fp2([
            self.challenge_fp(tag, index),
            self.limb(tag, index, 1, tag & 1 != 0),
        ])
    }
    /// Draw without replacement. Keep PR 1 preimages for draws 0..255.
    pub fn query_indices(&self, count: u8, size: usize) -> Option<Vec<usize>> {
        if !size.is_power_of_two() || count == 0 || count as usize > size {
            return None;
        }
        let mut indices = Vec::with_capacity(count as usize);
        for i in 0..=u32::MAX {
            let hash = if i < 256 {
                self.tagged(9, &[i as u8])
            } else {
                self.tagged(9, &i.to_be_bytes())
            };
            let index = usize::from_be_bytes(hash[32 - size_of::<usize>()..].try_into().unwrap())
                & (size - 1);
            if let Err(pos) = indices.binary_search(&index) {
                indices.insert(pos, index);
                if indices.len() == count as usize {
                    return Some(indices);
                }
            }
        }
        None
    }
}

#[test]
fn replay() {
    let mut t = KeccakTranscript::new(b"test");
    for tag in [9, 16, 17, 18, 19, 20] {
        assert!(t.absorb(tag, b"abc").is_none());
    }
    t.absorb(2, b"abc").unwrap();
    assert_eq!(
        crate::hex(&t.state()),
        "5beb3e33578b7de6c7f577770b61c774ddc60777114aa2c131342fa3be45cc56"
    );
    assert_eq!(
        t.challenge_fp2(17, 3).0.map(Fp::as_u64),
        [11312508767181380376, 5159429638440244332]
    );
    assert_eq!(t.query_indices(4, 128).unwrap(), [43, 70, 78, 114]);
    assert!(t.query_indices(8, 1).is_none());
    assert_eq!(
        t.query_indices(128, 128).unwrap(),
        (0..128).collect::<Vec<_>>()
    );
    assert!(t.query_indices(8, 7).is_none());
    assert_ne!(t.challenge_fp(16, 3), t.challenge_fp(17, 3));
}
