//! Canonical execute, cancel and rotate proofs for the quorum verifier.
pub mod compact128;
pub mod compact128_v2;
pub mod falcon512;
pub mod fp4;
pub mod single_l2;
use crate::{Capacity, ParentStatement, by_capacity};
use pq_field::{Fp, Fp3, W};
use pq_hash::{K384, Transcript, keccak256};
use quorum_air::{
    Word,
    encoding::{Policy, TREE_DEPTH, VERSION, decode_hash, encode_hash},
    roster::Roster,
    wrap::{CONTEXT, CONTEXT_BYTES, L1Transcript, QuorumWrapAir, l2_key},
};
use quorum_zk::stark::{Key, Proof};
use stark_core::{Air, Error, Fft, root};

/// Keccak-256 of `glaux.quorum.stark.zk.v1`.
pub const PROGRAM_ID: Word = [
    187, 189, 38, 101, 33, 144, 24, 242, 72, 251, 28, 159, 77, 173, 161, 76, 58, 240, 180, 77, 233,
    131, 54, 47, 213, 107, 235, 136, 55, 53, 237, 86,
];
/// Keccak-256 of `glaux.quorum.action.v1`.
pub const ACTION_TAG: Word = [
    0xd7, 0x54, 0x82, 0x58, 0x37, 0x94, 0x92, 0x96, 0xfc, 0x2a, 0x81, 0x09, 0x84, 0xff, 0x06, 0xf9,
    0x31, 0xe3, 0xb9, 0x17, 0x63, 0xe2, 0x29, 0xcf, 0x77, 0xc7, 0xb3, 0xbd, 0x8b, 0x44, 0xe0, 0xb3,
];
/// Keccak-256 of `glaux.quorum.cancel.v1`.
pub const CANCEL_TAG: Word = [
    0x9a, 0xaa, 0x94, 0x11, 0x08, 0x50, 0xc6, 0xae, 0x19, 0x4b, 0xb7, 0x1b, 0x6c, 0xd7, 0xe4, 0x05,
    0x26, 0xb4, 0xf0, 0x6d, 0x22, 0x50, 0xc7, 0x69, 0x7e, 0xa0, 0xa9, 0xec, 0x95, 0x08, 0x30, 0xd2,
];
/// Keccak-256 of `glaux.quorum.rotate.v1`.
pub const ROTATE_TAG: Word = [
    0xbd, 0x75, 0xaa, 0x47, 0xe1, 0x01, 0xfd, 0x4e, 0x9c, 0xdd, 0x95, 0x14, 0x43, 0x19, 0xe4, 0x0f,
    0x4e, 0x7a, 0x79, 0x48, 0x1a, 0x9b, 0xc3, 0xe1, 0x72, 0x7b, 0xcc, 0xbb, 0x89, 0xdb, 0xe5, 0x22,
];

const EXECUTE: u8 = 0;
const CANCEL: u8 = 1;
const ROTATE: u8 = 2;
const STATEMENT_BYTES: usize = 112;
const PREFIX_BYTES: usize = STATEMENT_BYTES + 1;
const EXECUTE_WORDS: usize = 14;
const CANCEL_WORDS: usize = 9;
const ROTATE_WORDS: usize = 13;
const L2_HEADER_BYTES: usize = 4760;
const L2_OOD: core::ops::Range<usize> = 96..3048;
const L2_FINAL: core::ops::Range<usize> = 3192..4752;

/// Rotation words validated by [`build_rotate_preimage`].
///
/// ```compile_fail
/// use quorum_prover::RotatePreimage;
/// let unchecked = RotatePreimage([[0; 32]; 13]);
/// ```
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RotatePreimage([Word; ROTATE_WORDS]);

impl RotatePreimage {
    pub fn words(&self) -> &[Word; ROTATE_WORDS] {
        &self.0
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ActionPreimage {
    Execute([Word; EXECUTE_WORDS]),
    Cancel([Word; CANCEL_WORDS]),
    Rotate(RotatePreimage),
}

impl ActionPreimage {
    pub fn as_bytes(&self) -> &[u8] {
        match self {
            Self::Execute(words) => words.as_flattened(),
            Self::Cancel(words) => words.as_flattened(),
            Self::Rotate(rotation) => rotation.words().as_flattened(),
        }
    }

    pub(crate) fn tag(&self) -> u8 {
        match self {
            Self::Execute(_) => EXECUTE,
            Self::Cancel(_) => CANCEL,
            Self::Rotate(_) => ROTATE,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WireError {
    Shape,
    Tag,
    Statement,
    Policy,
    Preimage,
    UnreachableThreshold,
    ModexpTarget,
    Canonical,
    UnusedRoot,
    Grinding,
    Transcript,
    Multiproof,
    Fri,
    OodL1b,
    OodL2,
    Capacity,
}

type Result<T> = core::result::Result<T, WireError>;

/// Controller state and validity window for an approval by the current roster.
#[derive(Clone, Copy, Debug)]
pub struct RotationContext {
    pub chain_id: Word,
    pub controller: [u8; 20],
    pub old_root: quorum_air::DigestBytes,
    pub old_policy: Policy,
    pub rotation_nonce: u64,
    pub valid_after: u64,
    pub valid_until: u64,
}

/// Build the signed ABI preimage from an enrolled successor, before gathering approvals.
pub fn build_rotate_preimage(
    context: RotationContext,
    successor: &Roster,
    new_policy: Policy,
) -> Result<ActionPreimage> {
    rotate_for(PROGRAM_ID, context, successor, new_policy)
}
fn rotate_for(
    program: Word,
    context: RotationContext,
    successor: &Roster,
    new_policy: Policy,
) -> Result<ActionPreimage> {
    if !successor.meets_policy(new_policy) {
        return Err(WireError::UnreachableThreshold);
    }
    let mut words = [[0; 32]; ROTATE_WORDS];
    words[0] = ROTATE_TAG;
    words[1] = context.chain_id;
    words[2][12..].copy_from_slice(&context.controller);
    words[3] = program;
    check_root(&context.old_root)?;
    words[4..6].as_flattened_mut()[..48].copy_from_slice(&context.old_root);
    words[6] = context.old_policy.to_bytes();
    words[7][24..].copy_from_slice(&context.rotation_nonce.to_be_bytes());
    words[8..10].as_flattened_mut()[..48].copy_from_slice(&encode_hash(successor.root()));
    words[10] = new_policy.to_bytes();
    words[11][24..].copy_from_slice(&context.valid_after.to_be_bytes());
    words[12][24..].copy_from_slice(&context.valid_until.to_be_bytes());
    check_rotation(&words, context.old_policy)?;
    Ok(ActionPreimage::Rotate(RotatePreimage(words)))
}

pub fn statement_hash(statement: &[u8; STATEMENT_BYTES]) -> Word {
    hash_for(PROGRAM_ID, statement)
}
fn hash_for(program: Word, statement: &[u8; STATEMENT_BYTES]) -> Word {
    let mut preimage = [0; 32 + STATEMENT_BYTES];
    preimage[..32].copy_from_slice(&program);
    preimage[32..].copy_from_slice(statement);
    keccak256(&preimage)
}

/// Encode a statement and ABI preimage with the context and proof returned by
/// [quorum_air::wrap::prove_wrap].
pub fn encode_quorum_proof(
    statement: &[u8; STATEMENT_BYTES],
    preimage: &ActionPreimage,
    wrapped_proof: &[u8],
) -> Vec<u8> {
    encode_for(0, statement, preimage, wrapped_proof)
}
fn encode_for(
    profile: u8,
    statement: &[u8; STATEMENT_BYTES],
    preimage: &ActionPreimage,
    wrapped_proof: &[u8],
) -> Vec<u8> {
    let mut wire =
        Vec::with_capacity(PREFIX_BYTES + preimage.as_bytes().len() + wrapped_proof.len());
    wire.extend_from_slice(statement);
    wire.push(profile | preimage.tag());
    wire.extend_from_slice(preimage.as_bytes());
    wire.extend_from_slice(wrapped_proof);
    wire
}

pub fn verify_quorum_proof(expected_hash: Word, policy_word: Word, proof: &[u8]) -> Result<()> {
    let body = Body::parse(expected_hash, policy_word, proof)?;
    by_capacity!(body.capacity, verify_body(expected_hash, &body))
}

struct Body<'a, const N: usize = CONTEXT_BYTES> {
    capacity: Capacity,
    statement: ParentStatement,
    context: &'a [u8; N],
    outer: &'a [u8],
}

impl<'a> Body<'a> {
    fn parse(expected_hash: Word, policy_word: Word, proof: &'a [u8]) -> Result<Self> {
        Self::parse_for(
            expected_hash,
            policy_word,
            proof,
            PROGRAM_ID,
            0,
            L2_HEADER_BYTES,
        )
    }
}
impl<'a, const N: usize> Body<'a, N> {
    fn parse_for(
        expected_hash: Word,
        policy_word: Word,
        proof: &'a [u8],
        program: Word,
        profile: u8,
        header: usize,
    ) -> Result<Self> {
        let tag = *proof.get(STATEMENT_BYTES).ok_or(WireError::Shape)? ^ profile;
        let words = match tag {
            EXECUTE => EXECUTE_WORDS,
            CANCEL => CANCEL_WORDS,
            ROTATE => ROTATE_WORDS,
            _ => return Err(WireError::Tag),
        };
        let preimage_end = PREFIX_BYTES + words * 32;
        if proof.len() < preimage_end + N + header {
            return Err(WireError::Shape);
        }
        let (statement, _) = proof.split_first_chunk().unwrap();
        if hash_for(program, statement) != expected_hash {
            return Err(WireError::Statement);
        }
        let statement = ParentStatement::from_bytes(*statement);
        if policy_word != statement.policy_word {
            return Err(WireError::Policy);
        }
        if policy_word[0] != VERSION || policy_word[1] > 1 || policy_word[2] != TREE_DEPTH as u8 {
            return Err(WireError::Policy);
        }
        let capacity = Capacity::ALL
            .into_iter()
            .find(|&capacity| capacity as u8 == policy_word[3])
            .ok_or(WireError::Capacity)?;
        let policy = Policy::from_bytes(&policy_word).map_err(|_| WireError::Policy)?;
        check_preimage(
            program,
            tag,
            &statement,
            policy,
            &proof[PREFIX_BYTES..preimage_end],
        )?;
        let (context, outer) = proof[preimage_end..].split_first_chunk().unwrap();
        Ok(Self {
            capacity,
            statement,
            context,
            outer,
        })
    }
}

fn check_root(root: &quorum_air::DigestBytes) -> Result<()> {
    if *root == [0; 48] || decode_hash(root).is_err() {
        return Err(WireError::Preimage);
    }
    Ok(())
}

fn check_rotation(words: &[Word], current: Policy) -> Result<()> {
    let next = Policy::from_bytes(&words[10]).map_err(|_| WireError::Preimage)?;
    check_root(words[8..10].as_flattened().first_chunk().unwrap())?;
    if words[9][16..] != [0; 16]
        || next.epoch() <= current.epoch()
        || words[11][..24] != [0; 24]
        || words[11] > words[12]
    {
        return Err(WireError::Preimage);
    }
    Ok(())
}

pub(crate) fn check_preimage(
    program: Word,
    tag: u8,
    statement: &ParentStatement,
    policy: Policy,
    preimage: &[u8],
) -> Result<()> {
    let words = preimage.as_chunks::<32>().0;
    let expected = match tag {
        EXECUTE => ACTION_TAG,
        CANCEL => CANCEL_TAG,
        ROTATE => ROTATE_TAG,
        _ => return Err(WireError::Tag),
    };
    check_root(&statement.roster_root)?;
    if words[0] != expected
        || words[2][..12] != [0; 12]
        || words[7][..24] != [0; 24]
        || words.last().unwrap()[..24] != [0; 24]
        || words[3] != program
        || words[4..6].as_flattened()[..48] != statement.roster_root
        || words[5][16..] != [0; 16]
        || words[6] != statement.policy_word
    {
        return Err(WireError::Preimage);
    }
    if tag == ROTATE {
        check_rotation(words, policy)?;
    } else if tag == EXECUTE {
        if words[8][..12] != [0; 12] || words[10][..24] != [0; 24] || words[12][..24] != [0; 24] {
            return Err(WireError::Preimage);
        }
        let mut modexp = [0; 32];
        modexp[31] = 5;
        if words[8] == modexp {
            return Err(WireError::ModexpTarget);
        }
    }
    if keccak256(preimage) != statement.action_digest {
        return Err(WireError::Preimage);
    }
    Ok(())
}

fn field(bytes: &[u8; 8]) -> Result<Fp> {
    Fp::from_be_bytes_checked(*bytes).ok_or(WireError::Canonical)
}

fn cubic(bytes: &[u8]) -> Result<Vec<Fp3>> {
    bytes
        .as_chunks::<24>()
        .0
        .iter()
        .map(|&word| Fp3::from_be_192(word).ok_or(WireError::Canonical))
        .collect()
}

fn transcript_error(error: Error) -> WireError {
    match error {
        Error::Grinding => WireError::Grinding,
        _ => WireError::Transcript,
    }
}

fn verify_body<const M: usize>(hash: Word, body: &Body<'_>) -> Result<()> {
    let (context_bytes, nonce) = body.context.split_at(CONTEXT * 8);
    let mut context = [Fp::ZERO; CONTEXT];
    for (out, word) in context.iter_mut().zip(context_bytes.as_chunks().0) {
        *out = field(word)?;
    }
    let outer = L2Header::parse(body.outer)?;
    if M == 4 && context[36..42] != [Fp::ZERO; 6] {
        return Err(WireError::UnusedRoot);
    }
    let nonce = u64::from_be_bytes(nonce.try_into().unwrap());
    let inner =
        L1Transcript::<M>::replay(&context, nonce, &body.statement).map_err(transcript_error)?;
    let key = l2_key();
    let replay = outer.replay::<M>(&key, hash, inner.public())?;
    let air = inner.outer_air(hash).map_err(transcript_error)?;
    let proof = decode_multiproof(&air, &key, inner.public(), body.outer)?;
    replay.check_fri::<M>(&key, &proof)?;
    check_l1b_identity(&inner)?;
    replay.check_identity(&air, &key, inner.public(), &proof.ood)
}

fn check_l1b_identity<const M: usize>(inner: &L1Transcript<'_, M>) -> Result<()> {
    inner.check_identity().map_err(|_| WireError::OodL1b)
}

fn decode_multiproof<const M: usize>(
    air: &QuorumWrapAir<M>,
    key: &Key<K384>,
    public: &[Fp; 12],
    bytes: &[u8],
) -> Result<Proof<K384>> {
    Proof::from_multiproof_bytes(air, key, public, bytes).map_err(|_| WireError::Multiproof)
}

struct L2Header<'a> {
    bytes: &'a [u8],
    ood: Vec<Fp3>,
    final_poly: Vec<Fp3>,
}

impl<'a> L2Header<'a> {
    fn parse(bytes: &'a [u8]) -> Result<Self> {
        Ok(Self {
            bytes,
            ood: cubic(&bytes[L2_OOD])?,
            final_poly: cubic(&bytes[L2_FINAL])?,
        })
    }

    fn replay<const M: usize>(
        &self,
        key: &Key<K384>,
        hash: Word,
        public: &[Fp; 12],
    ) -> Result<L2Transcript> {
        let mut t = key.prefix::<QuorumWrapAir<M>>().map_err(transcript_error)?;
        t.absorb_bytes(&hash);
        t.absorb_fp_slice(public);
        t.absorb_digest(self.bytes[..48].try_into().unwrap());
        let alpha = t.squeeze_fp3();
        t.absorb_digest(self.bytes[48..96].try_into().unwrap());
        let z = t.squeeze_fp3();
        if z.0[2] == Fp::ZERO {
            return Err(WireError::Transcript);
        }
        t.absorb_fp3_slice(&self.ood);
        let rho = t.squeeze_fp3();
        let linear = t.squeeze_fp3();
        let eta = quorum_zk::Eta::new(t.squeeze_fp3()).map_err(|_| WireError::Transcript)?;
        let beta = core::array::from_fn(|i| {
            let start = L2_OOD.end + 48 * i;
            t.absorb_digest(self.bytes[start..start + 48].try_into().unwrap());
            t.squeeze_fp3()
        });
        t.absorb_fp3_slice(&self.final_poly);
        let nonce = self.bytes[L2_FINAL.end..L2_HEADER_BYTES]
            .try_into()
            .unwrap();
        if !t.valid_nonce(u64::from_be_bytes(nonce), key.params.grinding) {
            return Err(WireError::Grinding);
        }
        t.absorb_bytes(&nonce);
        let bits = (key.n * key.params.blowup).ilog2() as u8;
        let mut draws = Vec::with_capacity(key.params.queries);
        while draws.len() < key.params.queries {
            let draw = t.squeeze_bits(bits) as usize;
            if !draws.contains(&draw) {
                draws.push(draw);
            }
        }
        Ok(L2Transcript {
            alpha,
            z,
            rho,
            linear,
            eta,
            beta,
            draws,
        })
    }
}

struct L2Transcript {
    alpha: Fp3,
    z: Fp3,
    rho: Fp3,
    linear: Fp3,
    eta: quorum_zk::Eta,
    beta: [Fp3; 3],
    draws: Vec<usize>,
}

impl L2Transcript {
    /// The multiproof decoder has authenticated every row in transcript order.
    fn check_fri<const M: usize>(&self, key: &Key<K384>, proof: &Proof<K384>) -> Result<()> {
        let arity = key.params.arity;
        let inverse = Fft::new(arity, true);
        let domain = key.n * key.params.blowup;
        let width = QuorumWrapAir::<M>::MAIN_COLS + quorum_zk::CHUNKS;
        let (current, shifted) = proof.ood.split_at(width);
        let at_z = horner(current, self.rho);
        let shift_scale = self.rho.pow(width as u64);
        let at_shifted = horner(shifted, self.rho);
        let hz = self.z.mul_base(root(key.n));
        for (&draw, query) in self.draws.iter().zip(&proof.queries) {
            let row: Vec<_> = query
                .main
                .row
                .iter()
                .copied()
                .map(Fp3::from_base)
                .chain(
                    query
                        .quotient
                        .row
                        .as_chunks::<3>()
                        .0
                        .iter()
                        .copied()
                        .map(Fp3),
                )
                .collect();
            let mut size = domain;
            let mut x = W * root(size).pow(draw as u64);
            let point = Fp3::from_base(x);
            let at_x = horner(&row[..width], self.rho);
            let at_shifted_x = QuorumWrapAir::<M>::NEXT_COLS
                .iter()
                .rev()
                .fold(Fp3::ZERO, |a, &col| a * self.rho + row[col]);
            let deep = (point + self.linear)
                * ((at_x - at_z) * (point - self.z).inv().unwrap()
                    + shift_scale * (at_shifted_x - at_shifted) * (point - hz).inv().unwrap());
            let mut value = self.eta.mix(row[width], deep);
            for (opening, &beta) in query.fri.iter().zip(&self.beta) {
                let stride = size / arity;
                let lane = (draw % size) / stride;
                let words: &[[Fp; 3]; 8] = opening.row.as_chunks::<3>().0.try_into().unwrap();
                let mut group = words.map(Fp3);
                if group[lane] != value {
                    return Err(WireError::Fri);
                }
                let base = x * root(arity).inv().unwrap().pow(lane as u64);
                inverse.apply(&mut group);
                value = horner(&group, beta.mul_base(base.inv().unwrap()));
                x = x.pow(arity as u64);
                size = stride;
            }
            if horner(&proof.final_poly, Fp3::from_base(x)) != value {
                return Err(WireError::Fri);
            }
        }
        Ok(())
    }

    fn check_identity<const M: usize>(
        &self,
        air: &QuorumWrapAir<M>,
        key: &Key<K384>,
        public: &[Fp; 12],
        ood: &[Fp3],
    ) -> Result<()> {
        quorum_zk::stark::check_identity(
            air,
            key.n,
            public,
            [Fp3::ZERO; 2],
            self.alpha,
            self.z,
            ood,
        )
        .map_err(|_| WireError::OodL2)
    }
}

fn horner(values: &[Fp3], x: Fp3) -> Fp3 {
    values.iter().rev().fold(Fp3::ZERO, |a, &v| a * x + v)
}

#[cfg(test)]
mod tests;
