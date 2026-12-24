//! Domain-separated Poseidon2-W12 and Keccak-256 sorted roster trees for
//! 1,952-byte FIPS 204 `ML-DSA-65` public keys (`SCHEME_ID = 0x04`).
//!
//! Every `key_id(&pk)` deterministically expands `(tr, A_coeff, -2^13 * t1)`
//! from `pk` and commits all 9,233 Goldilocks elements under `MLDSA_KEY_ID_TAG`
//! (`0x514d_0401`), matching the in-circuit Poseidon2-W12 sponge of `MlDsa65RecL0Air`.

use ml_dsa_65::{
    D, K, L, N, Q,
    shake::{shake128, shake256},
};
use pq_field::Fp;
use pq_hash::{keccak256, poseidon2_w12::Poseidon2W12Sponge};

use crate::encoding::{
    DigestBytes, Hash, KeyEncodingError, MLDSA_PK_LEN, Mode, Policy, PublicKey1952, ROSTER_SIZE,
    SCHEME_ID_LEAN_SPHINCS, SCHEME_ID_ML_DSA_65, TREE_DEPTH, Word32, decode_hash, encode_hash, w32,
};

/// Poseidon2-W12 domain tag for `SCHEME_ID = 0x04` 1,952-byte key IDs (`"QM" || 0x04 || 0x01`).
pub const MLDSA_KEY_ID_TAG: u32 = 0x514d_0401;
/// Poseidon2-W12 domain tag for `SCHEME_ID = 0x04` occupied roster leaves.
pub const MLDSA_OCCUPIED_LEAF_TAG: u32 = 0x514d_0402;
/// Poseidon2-W12 domain tag for `SCHEME_ID = 0x04` internal roster nodes.
pub const MLDSA_NODE_TAG: u32 = 0x514d_0403;
/// Poseidon2-W12 domain tag for `SCHEME_ID = 0x04` empty roster leaves.
pub const MLDSA_EMPTY_LEAF_TAG: u32 = 0x514d_0404;

/// Reference domain tags from `SLH-DSA` (`0x01`) and `leanSPHINCS-160` (`0x02`)
/// exposed strictly to verify cross-scheme non-collision.
pub const SLH_KEY_ID_TAG: u32 = 0x514b_0201;
pub const SLH_OCCUPIED_LEAF_TAG: u32 = 0x514b_0202;
pub const SLH_NODE_TAG: u32 = 0x514b_0203;
pub const SLH_EMPTY_LEAF_TAG: u32 = 0x514b_0204;

pub const LEAN_KEY_ID_TAG: u32 = 0x514c_0201;
pub const LEAN_OCCUPIED_LEAF_TAG: u32 = 0x514c_0202;
pub const LEAN_NODE_TAG: u32 = 0x514c_0203;
pub const LEAN_EMPTY_LEAF_TAG: u32 = 0x514c_0204;

/// Keccak-256 leaf prefix for on-chain `ERC-8569` `MlDsa65L2Verifier` roster trees.
pub const KECCAK_LEAF_DOMAIN: &[u8] = b"glaux.mldsa65.roster.leaf.v1";
/// Keccak-256 empty-leaf prefix for on-chain `ERC-8569` `MlDsa65L2Verifier` roster trees.
pub const KECCAK_EMPTY_DOMAIN: &[u8] = b"glaux.mldsa65.roster.empty.v1";
/// Keccak-256 internal-node prefix byte (`0x01`), distinct from all leaf prefixes.
pub const KECCAK_NODE_PREFIX: u8 = 0x01;

/// Reserved public dummy 1,952-byte key excluded from every valid roster.
pub const DUMMY_PK_1952: [u8; MLDSA_PK_LEN] = {
    let mut pk = [0x4du8; MLDSA_PK_LEN];
    let tag = *b"GLAUX_QUORUM_MLDSA65_DUMMY_PK_V1";
    let mut i = 0;
    while i < tag.len() {
        pk[i] = tag[i];
        i += 1;
    }
    pk
};

pub(crate) type Poly = [i32; N];

pub(crate) fn signed_fp(value: i64) -> Fp {
    let v = Fp::from_canonical_checked(value.unsigned_abs()).unwrap();
    if value < 0 { -v } else { v }
}

/// Extend a public SHAKE stream past a fixed-length prefix when rejection sampling needs more bytes.
pub(crate) fn xof_extend(seed: &[u8], rate: usize, bytes: usize) -> Vec<u8> {
    const RC: [u64; 24] = [
        0x1,
        0x8082,
        0x800000000000808a,
        0x8000000080008000,
        0x808b,
        0x80000001,
        0x8000000080008081,
        0x8000000000008009,
        0x8a,
        0x88,
        0x80008009,
        0x8000000a,
        0x8000808b,
        0x800000000000008b,
        0x8000000000008089,
        0x8000000000008003,
        0x8000000000008002,
        0x8000000000000080,
        0x800a,
        0x800000008000000a,
        0x8000000080008081,
        0x8000000000008080,
        0x80000001,
        0x8000000080008008,
    ];
    const ROT: [u32; 25] = [
        0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56,
        14,
    ];
    let round = |a: &mut [u64; 25], rc: u64| {
        let c: [u64; 5] =
            core::array::from_fn(|x| a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20]);
        let d: [u64; 5] = core::array::from_fn(|x| c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1));
        let mut b = [0u64; 25];
        for (i, &word) in a.iter().enumerate() {
            let (x, y) = (i % 5, i / 5);
            b[y + 5 * ((2 * x + 3 * y) % 5)] = (word ^ d[x]).rotate_left(ROT[i]);
        }
        for (i, v) in a.iter_mut().enumerate() {
            let (x, y) = (i % 5, i / 5);
            *v = b[i] ^ (!b[5 * y + (x + 1) % 5] & b[5 * y + (x + 2) % 5]);
        }
        a[0] ^= rc;
    };
    let permute = |a: &mut [u64; 25]| {
        for rc in RC {
            round(a, rc);
        }
    };
    let mut padded = seed.to_vec();
    padded.push(0x1f);
    padded.resize(padded.len().next_multiple_of(rate), 0);
    *padded.last_mut().unwrap() |= 0x80;

    let mut a = [0u64; 25];
    for block in padded.chunks_exact(rate) {
        for (v, &word) in a.iter_mut().zip(block.as_chunks::<8>().0) {
            *v ^= u64::from_le_bytes(word);
        }
        permute(&mut a);
    }
    let mut out = Vec::with_capacity(bytes);
    loop {
        out.extend(
            a[..rate / 8]
                .iter()
                .flat_map(|x| x.to_le_bytes())
                .take(bytes - out.len()),
        );
        if out.len() == bytes {
            return out;
        }
        permute(&mut a);
    }
}

/// Deterministically expand `A[row, col]` from `rho` (`pk[0..32]`) and convert
/// from FIPS 204 NTT domain to coefficient order.
pub(crate) fn expand_a_coeff(rho: &[u8], row: usize, col: usize) -> Poly {
    let seed = [rho, &[col as u8, row as u8]].concat();
    let mut bytes = shake128::<840>(&seed).to_vec();
    let mut a = loop {
        let mut it = bytes.iter().copied();
        let parsed = (|| {
            let mut p = [0i32; N];
            for v in &mut p {
                loop {
                    let x = i32::from_le_bytes([it.next()?, it.next()?, it.next()? & 127, 0]);
                    if x < Q {
                        *v = x;
                        break;
                    }
                }
            }
            Some(p)
        })();
        if let Some(p) = parsed {
            break p;
        }
        bytes = xof_extend(&seed, 168, bytes.len() * 2);
    };
    let mut index = N;
    for stage in 0..8 {
        let half = 1 << stage;
        for block in a.chunks_exact_mut(2 * half) {
            index -= 1;
            let exponent = (index as u8).reverse_bits();
            let mut zeta = 1i64;
            for _ in 0..exponent {
                zeta = zeta * 1753 % i64::from(Q);
            }
            let (left, right) = block.split_at_mut(half);
            for (x, y) in left.iter_mut().zip(right) {
                let diff = *y - *x;
                *x = (*x + *y) % Q;
                *y = (zeta * i64::from(diff)).rem_euclid(i64::from(Q)) as i32;
            }
        }
    }
    a.map(|v| (i64::from(v) * 8_347_681 % i64::from(Q)) as i32)
}

pub(crate) fn unpack_bits(input: &[u8], width: usize) -> Poly {
    core::array::from_fn(|i| {
        (0..width).fold(0, |v, j| {
            let bit = width * i + j;
            v | (i32::from((input[bit / 8] >> (bit % 8)) & 1) << j)
        })
    })
}

/// Deterministically pre-expanded public key components shared between roster
/// `key_id` derivation and `MlDsa65RecL0Air` witness generation.
#[derive(Clone, Debug)]
pub struct ExpandedPublicKey {
    pub tr: [u8; 64],
    pub tr_words: [Fp; 16],
    pub a_coeff: [[Poly; L]; K],
    pub t1_raw: [Poly; K],
    pub t1_scaled: [[Fp; N]; K],
}

impl ExpandedPublicKey {
    pub fn from_pk(public_key: &[u8; MLDSA_PK_LEN]) -> Self {
        let tr = shake256::<64>(public_key);
        let tr_words: [Fp; 16] = core::array::from_fn(|j| {
            Fp::from(u32::from_le_bytes(tr[4 * j..4 * j + 4].try_into().unwrap()))
        });
        let rho = &public_key[..32];
        let a_coeff: [[Poly; L]; K] =
            core::array::from_fn(|i| core::array::from_fn(|j| expand_a_coeff(rho, i, j)));
        let t1_raw: [Poly; K] = core::array::from_fn(|i| {
            let offset = 32 + i * 320;
            unpack_bits(&public_key[offset..offset + 320], 10)
        });
        let t1_scaled: [[Fp; N]; K] = core::array::from_fn(|i| {
            core::array::from_fn(|m| signed_fp(-i64::from(t1_raw[i][m] << D)))
        });
        Self {
            tr,
            tr_words,
            a_coeff,
            t1_raw,
            t1_scaled,
        }
    }

    /// Compute the six-limb Poseidon2-W12 `key_id` absorbing all 9,216 `(A, -2^13 t1)`
    /// elements followed by `[SCHEME_ID_ML_DSA_65, tr_words[0..16]]` under `MLDSA_KEY_ID_TAG`.
    pub fn key_id(&self) -> Hash {
        let mut sponge = Poseidon2W12Sponge::new(MLDSA_KEY_ID_TAG);
        for i in 0..K {
            for m in 0..N {
                let block = [
                    signed_fp(i64::from(self.a_coeff[i][0][m])),
                    signed_fp(i64::from(self.a_coeff[i][1][m])),
                    signed_fp(i64::from(self.a_coeff[i][2][m])),
                    signed_fp(i64::from(self.a_coeff[i][3][m])),
                    signed_fp(i64::from(self.a_coeff[i][4][m])),
                    self.t1_scaled[i][m],
                ];
                sponge.absorb(&block);
            }
        }
        sponge.absorb(&[Fp::from(u32::from(SCHEME_ID_ML_DSA_65))]);
        sponge.absorb(&self.tr_words);
        sponge.finish()
    }
}

fn hash_p2(tag: u32, words: &[Fp]) -> Hash {
    let mut sponge = Poseidon2W12Sponge::new(tag);
    sponge.absorb(words);
    sponge.finish()
}

/// Compute the canonical `SCHEME_ID = 0x04` six-limb Poseidon2-W12 `key_id` for a
/// 1,952-byte `ML-DSA-65` public key.
pub fn key_id(public_key: &[u8; MLDSA_PK_LEN]) -> Hash {
    ExpandedPublicKey::from_pk(public_key).key_id()
}

/// Checked entry point rejecting any scheme other than `0x04` and any key length
/// other than 1,952 bytes.
pub fn key_id_checked(scheme_id: u8, public_key: &[u8]) -> Result<Hash, KeyEncodingError> {
    let pk = PublicKey1952::from_scheme_and_slice(scheme_id, public_key)?;
    Ok(key_id(pk.as_bytes()))
}

/// Key ID of the reserved public dummy padding key.
pub fn dummy_key_id() -> Hash {
    key_id(&DUMMY_PK_1952)
}

/// Poseidon2-W12 occupied leaf digest for `SCHEME_ID = 0x04`.
pub fn occupied_leaf(id: Hash, weight: u32) -> Hash {
    hash_p2(
        MLDSA_OCCUPIED_LEAF_TAG,
        &[
            Fp::from(u32::from(SCHEME_ID_ML_DSA_65)),
            id[0],
            id[1],
            id[2],
            id[3],
            id[4],
            id[5],
            Fp::from(weight),
        ],
    )
}

/// Poseidon2-W12 internal Merkle node for `SCHEME_ID = 0x04`.
pub fn node(left: Hash, right: Hash) -> Hash {
    hash_p2(MLDSA_NODE_TAG, [left, right].as_flattened())
}

/// Poseidon2-W12 empty leaf digest for `SCHEME_ID = 0x04`.
pub fn empty_leaf() -> Hash {
    hash_p2(
        MLDSA_EMPTY_LEAF_TAG,
        &[Fp::from(u32::from(SCHEME_ID_ML_DSA_65))],
    )
}

/// Keccak-256 occupied leaf for on-chain `ERC-8569` `MlDsa65L2Verifier` verification.
pub fn keccak_occupied_leaf(id_bytes: &DigestBytes, weight: u32) -> Word32 {
    let mut buf = Vec::with_capacity(KECCAK_LEAF_DOMAIN.len() + 1 + 48 + 4);
    buf.extend_from_slice(KECCAK_LEAF_DOMAIN);
    buf.push(SCHEME_ID_ML_DSA_65);
    buf.extend_from_slice(id_bytes);
    buf.extend_from_slice(&weight.to_be_bytes());
    keccak256(&buf)
}

/// Keccak-256 empty leaf for on-chain `ERC-8569` `MlDsa65L2Verifier` verification.
pub fn keccak_empty_leaf() -> Word32 {
    let mut buf = Vec::with_capacity(KECCAK_EMPTY_DOMAIN.len() + 1);
    buf.extend_from_slice(KECCAK_EMPTY_DOMAIN);
    buf.push(SCHEME_ID_ML_DSA_65);
    keccak256(&buf)
}

/// Keccak-256 internal Merkle node (`keccak256(0x01 || left || right)`).
pub fn keccak_node(left: &Word32, right: &Word32) -> Word32 {
    let mut buf = [0u8; 65];
    buf[0] = KECCAK_NODE_PREFIX;
    buf[1..33].copy_from_slice(left);
    buf[33..65].copy_from_slice(right);
    keccak256(&buf)
}

/// Reference `SLH-DSA` (`0x01`) key ID for cross-scheme domain-separation checks.
pub fn slh_dsa_key_id_v1(public_key_32b: &[u8; 32]) -> Hash {
    hash_p2(SLH_KEY_ID_TAG, &w32(public_key_32b))
}

/// Reference `leanSPHINCS-160` (`0x02`) key ID for cross-scheme domain-separation checks.
pub fn lean_sphincs_key_id_v1(public_key_40b: &[u8; 40]) -> Hash {
    let mut words = [Fp::ZERO; 8];
    words[0] = Fp::from(u32::from(SCHEME_ID_LEAN_SPHINCS));
    for (word, part) in words[1..].iter_mut().zip(public_key_40b.chunks(6)) {
        let limb = part.iter().fold(0u64, |acc, &b| (acc << 8) | u64::from(b));
        *word = Fp::from_canonical_checked(limb).unwrap();
    }
    hash_p2(LEAN_KEY_ID_TAG, &words)
}

/// An enrolled `ML-DSA-65` quorum member.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MlDsaMember {
    pub public_key: Box<[u8; MLDSA_PK_LEN]>,
    pub weight: u32,
}

impl MlDsaMember {
    pub fn new(public_key: [u8; MLDSA_PK_LEN], weight: u32) -> Self {
        Self {
            public_key: Box::new(public_key),
            weight,
        }
    }
}

/// Depth-7 Poseidon2-W12 leaf-to-root membership path inside an `MlDsaRoster`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MembershipPath {
    pub index: u8,
    pub siblings: [Hash; TREE_DEPTH],
}

impl MembershipPath {
    pub fn verify(&self, root: Hash, id: Hash, weight: u32) -> bool {
        if usize::from(self.index) >= ROSTER_SIZE || id == [Fp::ZERO; 6] || weight == 0 {
            return false;
        }
        let digest =
            self.siblings
                .iter()
                .enumerate()
                .fold(occupied_leaf(id, weight), |d, (i, &s)| {
                    if (self.index >> i) & 1 == 0 {
                        node(d, s)
                    } else {
                        node(s, d)
                    }
                });
        digest == root
    }
}

/// Depth-7 Keccak-256 leaf-to-root membership path consumed on-chain by `MlDsa65L2Verifier`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KeccakMembershipPath {
    pub index: u8,
    pub siblings: [Word32; TREE_DEPTH],
}

impl KeccakMembershipPath {
    pub fn verify(&self, root: &Word32, id_bytes: &DigestBytes, weight: u32) -> bool {
        if usize::from(self.index) >= ROSTER_SIZE || decode_hash(id_bytes).is_err() || weight == 0 {
            return false;
        }
        if *id_bytes == [0u8; 48] || *id_bytes == encode_hash(dummy_key_id()) {
            return false;
        }
        let digest = self.siblings.iter().enumerate().fold(
            keccak_occupied_leaf(id_bytes, weight),
            |d, (i, s)| {
                if (self.index >> i) & 1 == 0 {
                    keccak_node(&d, s)
                } else {
                    keccak_node(s, &d)
                }
            },
        );
        &digest == root
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RosterError {
    TooManyMembers,
    ZeroWeight,
    ZeroId,
    DuplicateId,
    DummyKeyEnrolled,
}

/// Fixed-depth 128-leaf sorted roster maintaining synchronized Poseidon2-W12
/// and Keccak-256 Merkle trees over canonical `SCHEME_ID = 0x04` `key_id`s.
#[derive(Clone, Debug)]
pub struct MlDsaRoster {
    members: Vec<(DigestBytes, MlDsaMember)>,
    poseidon_tree: [Hash; 2 * ROSTER_SIZE],
    keccak_tree: [Word32; 2 * ROSTER_SIZE],
}

impl MlDsaRoster {
    pub fn new(members: &[MlDsaMember]) -> Result<Self, RosterError> {
        if members.len() > ROSTER_SIZE {
            return Err(RosterError::TooManyMembers);
        }
        Self::with_ids(
            members
                .iter()
                .cloned()
                .map(|member| (encode_hash(key_id(&member.public_key)), member)),
        )
    }

    fn with_ids(
        ids: impl Iterator<Item = (DigestBytes, MlDsaMember)>,
    ) -> Result<Self, RosterError> {
        let mut members: Vec<_> = ids.collect();
        members.sort_unstable_by_key(|(id, _)| *id);
        let dummy_id = encode_hash(dummy_key_id());

        let mut poseidon_tree = [[Fp::ZERO; 6]; 2 * ROSTER_SIZE];
        poseidon_tree[ROSTER_SIZE..].fill(empty_leaf());

        let mut keccak_tree = [[0u8; 32]; 2 * ROSTER_SIZE];
        keccak_tree[ROSTER_SIZE..].fill(keccak_empty_leaf());

        for (index, (id, member)) in members.iter().enumerate() {
            if *id == dummy_id {
                return Err(RosterError::DummyKeyEnrolled);
            }
            if *id == [0u8; 48] {
                return Err(RosterError::ZeroId);
            }
            if index != 0 && *id == members[index - 1].0 {
                return Err(RosterError::DuplicateId);
            }
            if member.weight == 0 {
                return Err(RosterError::ZeroWeight);
            }
            let decoded = decode_hash(id).expect("computed key ID is canonical");
            poseidon_tree[ROSTER_SIZE + index] = occupied_leaf(decoded, member.weight);
            keccak_tree[ROSTER_SIZE + index] = keccak_occupied_leaf(id, member.weight);
        }
        for i in (1..ROSTER_SIZE).rev() {
            poseidon_tree[i] = node(poseidon_tree[2 * i], poseidon_tree[2 * i + 1]);
            keccak_tree[i] = keccak_node(&keccak_tree[2 * i], &keccak_tree[2 * i + 1]);
        }
        Ok(Self {
            members,
            poseidon_tree,
            keccak_tree,
        })
    }

    /// Six-limb Poseidon2-W12 roster root.
    pub fn poseidon_root(&self) -> Hash {
        self.poseidon_tree[1]
    }

    /// 48-byte canonical big-endian Poseidon2-W12 roster root.
    pub fn poseidon_root_bytes(&self) -> DigestBytes {
        encode_hash(self.poseidon_root())
    }

    /// 32-byte on-chain ERC-8569 Keccak-256 Merkle roster root.
    pub fn erc8569_root(&self) -> Word32 {
        self.keccak_tree[1]
    }

    pub fn members(&self) -> &[(DigestBytes, MlDsaMember)] {
        &self.members
    }

    pub fn len(&self) -> usize {
        self.members.len()
    }

    pub fn is_empty(&self) -> bool {
        self.members.is_empty()
    }

    pub fn member_at(&self, index: u8) -> Option<&(DigestBytes, MlDsaMember)> {
        self.members.get(usize::from(index))
    }

    pub fn meets_policy(&self, policy: Policy) -> bool {
        if self.members.is_empty() {
            return false;
        }
        if policy.mode() == Mode::Unweighted {
            return self.members.len() >= policy.threshold() as usize
                && self.members.iter().all(|(_, member)| member.weight == 1);
        }
        let mut weights: Vec<_> = self.members.iter().map(|(_, m)| m.weight).collect();
        weights.sort_unstable_by(|a, b| b.cmp(a));
        weights
            .into_iter()
            .take(usize::from(policy.capacity()))
            .map(u64::from)
            .sum::<u64>()
            >= u64::from(policy.threshold())
    }

    pub fn poseidon_path(&self, id: &DigestBytes) -> Option<MembershipPath> {
        let index = self.members.binary_search_by_key(id, |(k, _)| *k).ok()?;
        let leaf = ROSTER_SIZE + index;
        Some(MembershipPath {
            index: index as u8,
            siblings: core::array::from_fn(|i| self.poseidon_tree[(leaf >> i) ^ 1]),
        })
    }

    pub fn keccak_path(&self, id: &DigestBytes) -> Option<KeccakMembershipPath> {
        let index = self.members.binary_search_by_key(id, |(k, _)| *k).ok()?;
        let leaf = ROSTER_SIZE + index;
        Some(KeccakMembershipPath {
            index: index as u8,
            siblings: core::array::from_fn(|i| self.keccak_tree[(leaf >> i) ^ 1]),
        })
    }

    pub fn paths_for_pk(
        &self,
        public_key: &[u8; MLDSA_PK_LEN],
    ) -> Option<(DigestBytes, MembershipPath, KeccakMembershipPath)> {
        let id = encode_hash(key_id(public_key));
        let p_path = self.poseidon_path(&id)?;
        let k_path = self.keccak_path(&id)?;
        Some((id, p_path, k_path))
    }
}
