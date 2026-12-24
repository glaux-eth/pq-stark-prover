//! Roster commitment, version-1 count-mode policy, canonical `action_digest` limb packing,
//! `K320` deduplicated multiproof wire codec, and high-level `C = 16` quorum prover/verifier.

use crate::{
    CAPACITY, PARAM_ID_H32, PUBLIC_KEY_BYTES, RECORD_BYTES, ROSTER_DEPTH, ROSTER_SIZE, TREE_HEIGHT,
    engine::{L2_FIXED_WIDTH, L2_PARAMS, L2_PERIOD, L2Proof, LeanXmssL2Air, ProverContext},
    l0::L0Proof,
    program_id,
};
use lean_xmss_air::{Instance, PUBLIC_LEN, PublicKey, Signature};
use lean_xmss_poseidon::{GoldilocksPoseidon2W12, message_words};
use pq_field::{Fp, Fp4};
use pq_hash::{GenericMerkleProof, K320, StarkHasher, Transcript, k384::Digest320, keccak256};
use stark_core::{
    Air, Error as StarkError, ExtField, Key, Opening, Proof, Query, Result as StarkResult,
    ood_len_ext,
};
use std::collections::BTreeMap;

/// Leaf domain prefix for an occupied 56-byte `leanXMSS` public key in the 128-leaf Keccak roster.
/// Preimage length is `1 + 56 = 57` bytes, disjoint from 64-byte internal nodes.
pub const ROSTER_LEAF_TAG: u8 = 0x00;

/// Policy encoding version (`1`).
pub const POLICY_VERSION: u8 = 1;

/// L2 header byte size before the 7 `K320` multiproof payloads:
/// `main (40) + aux (40) + quotient (40) + ood (289*32 = 9,248) + fri (3*40 = 120) + final_poly (32*32 = 1,024) + nonce (8) = 10,520` B.
pub const L2_OOD_LEN: usize = (185 + L2_FIXED_WIDTH + 7) + 7 + 32;
pub const L2_HEADER_BYTES: usize = 40 * 3 + L2_OOD_LEN * 32 + 40 * 3 + 32 * 32 + 8;

#[derive(Debug, PartialEq, Eq)]
pub enum WireError {
    ZeroRosterRoot,
    InvalidPolicy,
    RecordCountMismatch,
    TruncatedWire,
    TrailingBytes,
    RosterIndexOutOfRange,
    RosterOrderNotStrictlyAscending,
    NonCanonicalPublicKey,
    DuplicatePublicKey,
    RosterMerkleMismatch,
    StatementMismatch,
    Stark(StarkError),
}

impl From<StarkError> for WireError {
    fn from(e: StarkError) -> Self {
        Self::Stark(e)
    }
}

/// Version-1 count-mode quorum policy word (`PROFILE.md` layout specialised to `C = 16`, depth `7`):
/// `version=1 (u8) || mode=0 (u8) || depth=7 (u8) || capacity=16 (u8) || 0 (u32) || threshold (u32) || epoch (u64) || 0 (u96)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Policy {
    threshold: u32,
    policy_epoch: u64,
}

impl Policy {
    pub fn count_mode(threshold: u32, policy_epoch: u64) -> Result<Self, WireError> {
        if threshold == 0 || threshold as usize > CAPACITY || policy_epoch == 0 {
            return Err(WireError::InvalidPolicy);
        }
        Ok(Self {
            threshold,
            policy_epoch,
        })
    }

    pub const fn threshold(self) -> usize {
        self.threshold as usize
    }

    pub const fn policy_epoch(self) -> u64 {
        self.policy_epoch
    }

    pub fn to_be_bytes(self) -> [u8; 32] {
        let mut out = [0u8; 32];
        out[0] = POLICY_VERSION;
        out[1] = 0; // count mode
        out[2] = ROSTER_DEPTH as u8;
        out[3] = CAPACITY as u8;
        out[8..12].copy_from_slice(&self.threshold.to_be_bytes());
        out[12..20].copy_from_slice(&self.policy_epoch.to_be_bytes());
        out
    }

    pub fn from_be_bytes(bytes: [u8; 32]) -> Result<Self, WireError> {
        if bytes[0] != POLICY_VERSION
            || bytes[1] != 0
            || bytes[2] != ROSTER_DEPTH as u8
            || bytes[3] != CAPACITY as u8
            || bytes[4..8] != [0u8; 4]
            || bytes[20..32] != [0u8; 12]
        {
            return Err(WireError::InvalidPolicy);
        }
        let threshold = u32::from_be_bytes(bytes[8..12].try_into().unwrap());
        let policy_epoch = u64::from_be_bytes(bytes[12..20].try_into().unwrap());
        Self::count_mode(threshold, policy_epoch)
    }
}

pub fn hash_roster_leaf(pk_bytes: &[u8; PUBLIC_KEY_BYTES]) -> [u8; 32] {
    let mut preimage = [0u8; 1 + PUBLIC_KEY_BYTES];
    preimage[0] = ROSTER_LEAF_TAG;
    preimage[1..].copy_from_slice(pk_bytes);
    keccak256(&preimage)
}

pub fn hash_roster_pair(left: [u8; 32], right: [u8; 32]) -> [u8; 32] {
    let mut pair = [0u8; 64];
    pair[..32].copy_from_slice(&left);
    pair[32..].copy_from_slice(&right);
    keccak256(&pair)
}

pub fn compute_roster_root(
    mut index: usize,
    pk_bytes: &[u8; PUBLIC_KEY_BYTES],
    siblings: &[[u8; 32]; ROSTER_DEPTH],
) -> [u8; 32] {
    let mut node = hash_roster_leaf(pk_bytes);
    for &sib in siblings {
        node = if index & 1 == 0 {
            hash_roster_pair(node, sib)
        } else {
            hash_roster_pair(sib, node)
        };
        index >>= 1;
    }
    node
}

/// 128-leaf Keccak-256 roster commitment over canonical 56-byte `leanXMSS` public keys.
#[derive(Clone, Debug)]
pub struct LeanXmssRoster {
    levels: Vec<Vec<[u8; 32]>>,
    keys: BTreeMap<u8, [u8; PUBLIC_KEY_BYTES]>,
}

impl LeanXmssRoster {
    pub fn new(members: &[(u8, PublicKey)]) -> Result<Self, WireError> {
        if members.is_empty() {
            return Err(WireError::ZeroRosterRoot);
        }
        let mut leaves = vec![[0u8; 32]; ROSTER_SIZE];
        let mut keys = BTreeMap::new();
        let mut seen_key_hashes = Vec::with_capacity(members.len());
        for &(index, pk) in members {
            if usize::from(index) >= ROSTER_SIZE || pk.height != TREE_HEIGHT {
                return Err(WireError::RosterIndexOutOfRange);
            }
            if keys.contains_key(&index) {
                return Err(WireError::RosterOrderNotStrictlyAscending);
            }
            let pk_vec = pk.to_bytes();
            let pk_bytes: [u8; PUBLIC_KEY_BYTES] = pk_vec
                .try_into()
                .map_err(|_| WireError::NonCanonicalPublicKey)?;
            let kh = keccak256(&pk_bytes);
            if seen_key_hashes.contains(&kh) {
                return Err(WireError::DuplicatePublicKey);
            }
            seen_key_hashes.push(kh);
            leaves[usize::from(index)] = hash_roster_leaf(&pk_bytes);
            keys.insert(index, pk_bytes);
        }
        let mut levels = vec![leaves];
        while levels.last().unwrap().len() > 1 {
            let prev = levels.last().unwrap();
            let next: Vec<[u8; 32]> = prev
                .as_chunks::<2>()
                .0
                .iter()
                .map(|pair| hash_roster_pair(pair[0], pair[1]))
                .collect();
            levels.push(next);
        }
        if levels.last().unwrap()[0] == [0u8; 32] {
            return Err(WireError::ZeroRosterRoot);
        }
        Ok(Self { levels, keys })
    }

    pub fn root(&self) -> [u8; 32] {
        self.levels.last().unwrap()[0]
    }

    pub fn open(&self, index: u8) -> Option<[[u8; 32]; ROSTER_DEPTH]> {
        if !self.keys.contains_key(&index) {
            return None;
        }
        let mut idx = usize::from(index);
        let siblings = core::array::from_fn(|h| {
            let sib = self.levels[h][idx ^ 1];
            idx >>= 1;
            sib
        });
        Some(siblings)
    }
}

/// Fixed 285-byte signer record carried in the wire prefix before the `K320` L2 proof.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SignerRecord {
    pub index: u8,
    pub pk_bytes: [u8; PUBLIC_KEY_BYTES],
    pub siblings: [[u8; 32]; ROSTER_DEPTH],
    pub epoch: u32,
}

impl SignerRecord {
    pub fn to_bytes(&self, out: &mut Vec<u8>) {
        out.push(self.index);
        out.extend_from_slice(&self.pk_bytes);
        for sib in &self.siblings {
            out.extend_from_slice(sib);
        }
        out.extend_from_slice(&self.epoch.to_be_bytes());
    }

    pub fn from_bytes(bytes: &[u8; RECORD_BYTES]) -> Self {
        let index = bytes[0];
        let pk_bytes: [u8; PUBLIC_KEY_BYTES] = bytes[1..1 + PUBLIC_KEY_BYTES].try_into().unwrap();
        let sib_start = 1 + PUBLIC_KEY_BYTES;
        let siblings: [[u8; 32]; ROSTER_DEPTH] = core::array::from_fn(|i| {
            bytes[sib_start + 32 * i..sib_start + 32 * (i + 1)]
                .try_into()
                .unwrap()
        });
        let epoch_start = sib_start + 32 * ROSTER_DEPTH;
        let epoch = u32::from_be_bytes(bytes[epoch_start..RECORD_BYTES].try_into().unwrap());
        Self {
            index,
            pk_bytes,
            siblings,
            epoch,
        }
    }

    pub fn decode_public_key(&self) -> Result<PublicKey, WireError> {
        PublicKey::from_bytes(&self.pk_bytes, TREE_HEIGHT).ok_or(WireError::NonCanonicalPublicKey)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QuorumStatement {
    pub roster_root: [u8; 32],
    pub action_digest: [u8; 32],
    pub policy: [u8; 32],
}

/// `keccak256(PROGRAM_ID || roster_root || action_digest || policy || (index_i || pk_i || epoch_i)*)`.
pub fn statement_hash(stmt: &QuorumStatement, records: &[SignerRecord]) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(128 + records.len() * (1 + PUBLIC_KEY_BYTES + 4));
    preimage.extend_from_slice(&program_id());
    preimage.extend_from_slice(&stmt.roster_root);
    preimage.extend_from_slice(&stmt.action_digest);
    preimage.extend_from_slice(&stmt.policy);
    for rec in records {
        preimage.push(rec.index);
        preimage.extend_from_slice(&rec.pk_bytes);
        preimage.extend_from_slice(&rec.epoch.to_be_bytes());
    }
    keccak256(&preimage)
}

/// Validate `stmt` and `records`, returning `(statement_hash, [Fp; 240])` with `action_digest`
/// canonically packed into 5 little-endian limbs (`4 × 56-bit + 1 × 32-bit`) per slot.
pub fn reconstruct_public_words(
    stmt: &QuorumStatement,
    records: &[SignerRecord],
) -> Result<([u8; 32], [Fp; CAPACITY * PUBLIC_LEN]), WireError> {
    if stmt.roster_root == [0u8; 32] {
        return Err(WireError::ZeroRosterRoot);
    }
    let policy = Policy::from_be_bytes(stmt.policy)?;
    let k = policy.threshold();
    if records.len() != k {
        return Err(WireError::RecordCountMismatch);
    }

    let msg_limbs = message_words(&stmt.action_digest);
    let mut slots = [[Fp::ZERO; PUBLIC_LEN]; CAPACITY];
    let mut seen_key_hashes = Vec::with_capacity(k);
    let mut next_index = 0usize;

    for (slot_idx, rec) in records.iter().enumerate() {
        let idx = usize::from(rec.index);
        if idx >= ROSTER_SIZE {
            return Err(WireError::RosterIndexOutOfRange);
        }
        if idx < next_index {
            return Err(WireError::RosterOrderNotStrictlyAscending);
        }
        next_index = idx + 1;

        let pk = rec.decode_public_key()?;
        if compute_roster_root(idx, &rec.pk_bytes, &rec.siblings) != stmt.roster_root {
            return Err(WireError::RosterMerkleMismatch);
        }
        let kh = keccak256(&rec.pk_bytes);
        if seen_key_hashes.contains(&kh) {
            return Err(WireError::DuplicatePublicKey);
        }
        seen_key_hashes.push(kh);

        // Build canonical 15-word L0 public input strictly from authenticated (pk, action_digest, epoch).
        let instance = Instance::new(&pk, &stmt.action_digest, rec.epoch)
            .map_err(|_| WireError::NonCanonicalPublicKey)?;
        let words = *instance.public_words();
        debug_assert_eq!(&words[7..12], &msg_limbs);
        debug_assert_eq!(words[13], Fp::from(PARAM_ID_H32));
        debug_assert_eq!(words[14], Fp::ONE);
        slots[slot_idx] = words;
    }

    let last = slots[k - 1];
    for slot in &mut slots[k..CAPACITY] {
        *slot = last;
    }

    let mut flat = [Fp::ZERO; CAPACITY * PUBLIC_LEN];
    for (i, slot) in slots.iter().enumerate() {
        flat[i * PUBLIC_LEN..(i + 1) * PUBLIC_LEN].copy_from_slice(slot);
    }
    Ok((statement_hash(stmt, records), flat))
}

// --- K320 deduplicated multiproof wire codec ---

fn take<const N: usize>(bytes: &mut &[u8]) -> StarkResult<[u8; N]> {
    let (v, rest) = bytes.split_first_chunk().ok_or(StarkError::Shape)?;
    *bytes = rest;
    Ok(*v)
}

fn read_fp4_vec(bytes: &mut &[u8], len: usize) -> StarkResult<Vec<Fp4>> {
    (0..len).map(|_| Fp4::read(bytes)).collect()
}

struct K320TreeSpec {
    root: Digest320,
    width: usize,
    size: usize,
    ids: Vec<usize>,
}

impl K320TreeSpec {
    fn encode(&self, openings: &[&Opening<K320>], out: &mut Vec<u8>) -> StarkResult<()> {
        let mut layer: BTreeMap<usize, &Opening<K320>> = BTreeMap::new();
        for (&id, &o) in self.ids.iter().zip(openings) {
            if o.row.len() != self.width || !o.path.verify(self.root, self.size, id, &o.row) {
                return Err(StarkError::Merkle);
            }
            if let Some(prev) = layer.insert(id, o)
                && (prev.row != o.row || prev.path.siblings != o.path.siblings)
            {
                return Err(StarkError::Merkle);
            }
        }
        for o in layer.values() {
            out.extend(o.row.iter().flat_map(|x| x.to_be_bytes()));
        }
        let depth = self.size.ilog2() as usize;
        for h in 0..depth {
            let mut next = BTreeMap::new();
            for (&i, &o) in &layer {
                if !layer.contains_key(&(i ^ 1)) {
                    K320::encode(o.path.siblings[h], out);
                }
                next.insert(i / 2, o);
            }
            layer = next;
        }
        Ok(())
    }

    fn decode(&self, bytes: &mut &[u8]) -> StarkResult<Vec<Opening<K320>>> {
        let mut leaves = BTreeMap::new();
        for &i in &self.ids {
            leaves.entry(i).or_insert_with(|| Opening {
                row: Vec::with_capacity(self.width),
                path: GenericMerkleProof {
                    siblings: Vec::with_capacity(self.size.ilog2() as usize),
                },
            });
        }
        let mut layer = BTreeMap::new();
        for (&i, o) in &mut leaves {
            for _ in 0..self.width {
                o.row
                    .push(Fp::from_be_bytes_checked(take(bytes)?).ok_or(StarkError::Shape)?);
            }
            layer.insert(i, K320::hash_leaf(&o.row));
        }
        for h in 0..self.size.ilog2() {
            let mut next = BTreeMap::new();
            for i in layer.keys().copied().collect::<Vec<_>>() {
                if let std::collections::btree_map::Entry::Vacant(e) = layer.entry(i ^ 1) {
                    e.insert(take(bytes)?);
                }
                if i & 1 == 0 || !next.contains_key(&(i / 2)) {
                    next.insert(i / 2, K320::hash_pair(layer[&(i & !1)], layer[&(i | 1)]));
                }
            }
            for (&i, o) in &mut leaves {
                o.path.siblings.push(layer[&((i >> h) ^ 1)]);
            }
            layer = next;
        }
        if layer.get(&0) != Some(&self.root) {
            return Err(StarkError::Merkle);
        }
        Ok(self.ids.iter().map(|i| leaves[i].clone()).collect())
    }
}

fn position(i: usize, n: usize, b: usize) -> usize {
    (i % b) * n + i / b
}

fn k320_trees(
    proof: &L2Proof,
    air: &LeanXmssL2Air,
    key: &Key<K320>,
    public: &[Fp],
) -> StarkResult<Vec<K320TreeSpec>> {
    let p = key.params;
    if !p.dedup_queries
        || public.len() != LeanXmssL2Air::PUBLIC_INPUTS_LEN
        || proof.aux.is_none()
        || proof.ood.len() != ood_len_ext::<LeanXmssL2Air, Fp4>()
        || proof.fri.len() != 3
        || proof.final_poly.len() != p.final_len
    {
        return Err(StarkError::Shape);
    }

    let mut t = key.prefix_ext::<LeanXmssL2Air, Fp4>()?;
    if let Some(sh) = air.public_inputs_hash() {
        t.absorb_bytes(&sh);
    }
    t.absorb_fp_slice(public);
    t.absorb_digest(proof.main);
    let _gamma = t.squeeze_fp4();
    let _beta = t.squeeze_fp4();
    t.absorb_digest(proof.aux.unwrap());
    let _alpha = t.squeeze_fp4();
    t.absorb_digest(proof.quotient);
    loop {
        let z = t.squeeze_fp4();
        if z.valid_ood() {
            break;
        }
    }
    t.absorb_fp4_slice(&proof.ood);
    let _rho = t.squeeze_fp4();
    let _linear = t.squeeze_fp4();
    for &d in &proof.fri {
        t.absorb_digest(d);
        let _fold_beta = t.squeeze_fp4();
    }
    t.absorb_fp4_slice(&proof.final_poly);

    if !t.valid_nonce(proof.nonce, p.grinding) {
        return Err(StarkError::Grinding);
    }
    t.absorb_bytes(&proof.nonce.to_be_bytes());
    let bits = (key.n * p.blowup).ilog2() as u8;
    let mut ids = Vec::with_capacity(p.queries);
    while ids.len() < p.queries {
        let i = t.squeeze_bits(bits) as usize;
        if !ids.contains(&i) {
            ids.push(i);
        }
    }

    let trace = |root, width, n| K320TreeSpec {
        root,
        width,
        size: n * p.blowup,
        ids: ids
            .iter()
            .map(|&i| position(i % (n * p.blowup), n, p.blowup))
            .collect(),
    };
    let fixed_root = key.root.ok_or(StarkError::Shape)?;
    let mut trees = vec![
        trace(proof.main, LeanXmssL2Air::MAIN_COLS, key.n),
        trace(fixed_root, LeanXmssL2Air::PREP_COLS, key.period),
        trace(proof.aux.unwrap(), 4 * LeanXmssL2Air::AUX_COLS, key.n),
        trace(proof.quotient, 4 * (LeanXmssL2Air::MAX_DEGREE - 1), key.n),
    ];
    let mut degree = key.n;
    for &root in &proof.fri {
        let k = p.arity.min(degree / p.final_len);
        degree /= k;
        let size = degree * p.blowup;
        trees.push(K320TreeSpec {
            root,
            width: 4 * k,
            size,
            ids: ids.iter().map(|&i| i % size).collect(),
        });
    }
    Ok(trees)
}

pub fn encode_l2_multiproof(
    proof: &L2Proof,
    air: &LeanXmssL2Air,
    key: &Key<K320>,
    public: &[Fp],
) -> StarkResult<Vec<u8>> {
    let trees = k320_trees(proof, air, key, public)?;
    if proof.queries.len() != key.params.queries {
        return Err(StarkError::Shape);
    }
    let mut cols = vec![Vec::with_capacity(key.params.queries); trees.len()];
    for q in &proof.queries {
        if q.fixed.is_none() || q.aux.is_none() || q.fri.len() != proof.fri.len() {
            return Err(StarkError::Shape);
        }
        for (c, o) in cols.iter_mut().zip(
            core::iter::once(&q.main)
                .chain(&q.fixed)
                .chain(&q.aux)
                .chain([&q.quotient])
                .chain(&q.fri),
        ) {
            c.push(o);
        }
    }
    let mut out = Vec::with_capacity(200_000);
    K320::encode(proof.main, &mut out);
    K320::encode(proof.aux.unwrap(), &mut out);
    K320::encode(proof.quotient, &mut out);
    for x in &proof.ood {
        x.write(&mut out);
    }
    for &d in &proof.fri {
        K320::encode(d, &mut out);
    }
    for x in &proof.final_poly {
        x.write(&mut out);
    }
    out.extend_from_slice(&proof.nonce.to_be_bytes());
    debug_assert_eq!(out.len(), L2_HEADER_BYTES);
    for (tree, col) in trees.iter().zip(cols) {
        tree.encode(&col, &mut out)?;
    }
    Ok(out)
}

pub fn decode_l2_multiproof(
    air: &LeanXmssL2Air,
    key: &Key<K320>,
    public: &[Fp],
    mut bytes: &[u8],
) -> StarkResult<L2Proof> {
    if bytes.len() < L2_HEADER_BYTES {
        return Err(StarkError::Shape);
    }
    let mut proof = Proof {
        main: take(&mut bytes)?,
        aux: Some(take(&mut bytes)?),
        quotient: take(&mut bytes)?,
        ood: read_fp4_vec(&mut bytes, ood_len_ext::<LeanXmssL2Air, Fp4>())?,
        fri: vec![take(&mut bytes)?, take(&mut bytes)?, take(&mut bytes)?],
        final_poly: read_fp4_vec(&mut bytes, L2_PARAMS.final_len)?,
        nonce: u64::from_be_bytes(take(&mut bytes)?),
        queries: Vec::with_capacity(L2_PARAMS.queries),
    };
    let mut cols = k320_trees(&proof, air, key, public)?
        .iter()
        .map(|t| t.decode(&mut bytes).map(Vec::into_iter))
        .collect::<StarkResult<Vec<_>>>()?;
    if !bytes.is_empty() {
        return Err(StarkError::Shape);
    }
    for _ in 0..L2_PARAMS.queries {
        let mut row = cols.iter_mut().map(|c| c.next().unwrap());
        proof.queries.push(Query {
            main: row.next().unwrap(),
            fixed: Some(row.next().unwrap()),
            aux: Some(row.next().unwrap()),
            quotient: row.next().unwrap(),
            fri: row.collect(),
        });
    }
    debug_assert_eq!(key.n, L2_PERIOD);
    Ok(proof)
}

/// Encode `k` (`1..=16`) signer records followed by the compact `K320` L2 multiproof.
pub fn encode_quorum_wire(
    ctx: &ProverContext,
    stmt: &QuorumStatement,
    records: &[SignerRecord],
    l2_proof: &L2Proof,
) -> Result<Vec<u8>, WireError> {
    let (sh, public) = reconstruct_public_words(stmt, records)?;
    let air = ctx.l2_air(sh);
    let l2_bytes = encode_l2_multiproof(l2_proof, &air, &ctx.l2_key(), &public)?;
    let mut out = Vec::with_capacity(records.len() * RECORD_BYTES + l2_bytes.len());
    for rec in records {
        rec.to_bytes(&mut out);
    }
    out.extend_from_slice(&l2_bytes);
    Ok(out)
}

/// Decoded wire tuple: `(records, statement_hash, reconstructed_public_words, l2_proof)`.
pub type DecodedQuorumWire = (
    Vec<SignerRecord>,
    [u8; 32],
    [Fp; CAPACITY * PUBLIC_LEN],
    L2Proof,
);

/// Decode the wire prefix + `K320` multiproof against `stmt`, returning `(records, sh, public, L2Proof)`.
pub fn decode_quorum_wire(
    ctx: &ProverContext,
    stmt: &QuorumStatement,
    wire: &[u8],
) -> Result<DecodedQuorumWire, WireError> {
    if stmt.roster_root == [0u8; 32] {
        return Err(WireError::ZeroRosterRoot);
    }
    let policy = Policy::from_be_bytes(stmt.policy)?;
    let k = policy.threshold();
    let prefix_len = k * RECORD_BYTES;
    if wire.len() < prefix_len + L2_HEADER_BYTES {
        return Err(WireError::TruncatedWire);
    }
    let (prefix, suffix) = wire.split_at(prefix_len);
    let records: Vec<SignerRecord> = prefix
        .as_chunks::<RECORD_BYTES>()
        .0
        .iter()
        .map(SignerRecord::from_bytes)
        .collect();
    let (sh, public) = reconstruct_public_words(stmt, &records)?;
    let air = ctx.l2_air(sh);
    let proof =
        decode_l2_multiproof(&air, &ctx.l2_key(), &public, suffix).map_err(WireError::Stark)?;
    Ok((records, sh, public, proof))
}

/// Full native `ERC-8569` wire verifier mirroring `LeanXmssStarkErc8569Adapter` + `LeanXmssL2Verifier`.
pub fn verify_quorum_wire(
    ctx: &ProverContext,
    stmt: &QuorumStatement,
    wire: &[u8],
) -> Result<(), WireError> {
    let (_records, sh, public, proof) = decode_quorum_wire(ctx, stmt, wire)?;
    ctx.verify_l2(&public, sh, &proof)?;
    Ok(())
}

/// Prove `k` (`1 <= k <= 16`) distinct-key `leanXMSS` approvals (`L0 -> L1 -> L2 -> wire`).
pub fn prove_quorum(
    ctx: &ProverContext,
    stmt: &QuorumStatement,
    approvals: &[(SignerRecord, Signature)],
) -> Result<(Vec<L0Proof>, crate::engine::L1Proof, L2Proof, Vec<u8>), WireError> {
    let records: Vec<SignerRecord> = approvals.iter().map(|(r, _)| *r).collect();
    let (sh, public) = reconstruct_public_words(stmt, &records)?;
    let mut l0_proofs = Vec::with_capacity(CAPACITY);
    for (rec, sig) in approvals {
        let pk = rec.decode_public_key()?;
        lean_xmss_poseidon::verify::<GoldilocksPoseidon2W12>(&pk, &stmt.action_digest, sig)
            .map_err(|_| WireError::Stark(StarkError::Constraint))?;
        let instance = Instance::new(&pk, &stmt.action_digest, rec.epoch)?;
        let p0 = ctx.prove_l0(&instance, sig)?;
        ctx.l0.verify(&instance, &p0)?;
        l0_proofs.push(p0);
    }
    let last_l0 = l0_proofs
        .last()
        .ok_or(WireError::RecordCountMismatch)?
        .clone();
    while l0_proofs.len() < CAPACITY {
        l0_proofs.push(last_l0.clone());
    }
    let l0_array: [L0Proof; CAPACITY] = l0_proofs
        .clone()
        .try_into()
        .map_err(|_| WireError::RecordCountMismatch)?;
    let l1_proof = ctx.prove_l1(&l0_array, &public)?;
    ctx.verify_l1(&public, &l1_proof)?;
    let l2_proof = ctx.prove_l2(&l1_proof, &public, sh)?;
    ctx.verify_l2(&public, sh, &l2_proof)?;
    let wire = encode_quorum_wire(ctx, stmt, &records, &l2_proof)?;
    Ok((l0_proofs, l1_proof, l2_proof, wire))
}
