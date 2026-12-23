//! L2 wrap of a merge-tree root proof for the EVM.
//!
//! One verifier slot replays the transparent Poseidon2 root proof. The outer
//! STARK is the transparent stark-core protocol over twin-Keccak K384, so an
//! EVM verifier needs only Keccak and Goldilocks arithmetic. The statement is
//! the root [`MergeNode`]. Its 102 public words are absorbed by both
//! transcripts and its byte encoding is bound by `publicInputsHash`.
//!
//! The wrap proves that the root level accepted a proof for the statement.
//! Like the tree below it, it does not prove signatures or roster membership.
use super::*;
use pq_field::Fp4;
use pq_hash::{K384, keccak256};
use quorum_air::encoding::{decode_hash, encode_hash};
use stark_core::Key;

pub const PROGRAM_LABEL: &[u8] = b"glaux.quorum.merge.l2.v1";
/// Roster root, action digest, policy word, scheme, count, weight, depth,
/// both key IDs and the chain value.
pub const STATEMENT_BYTES: usize = 48 + 32 + 32 + 4 + 4 + 8 + 1 + 48 + 48 + 48;
/// The statement is followed by the trusted outer fixed root. A verifier
/// compares it with its own key before using it as a Merkle root.
pub const HEADER_BYTES: usize = STATEMENT_BYTES + 48;
pub type OuterProof = stark_core::Proof<K384, Fp4>;

/// Booleanity of the 64 shared bit columns and one binding per public word.
pub(crate) const BINDINGS: usize = 64 + WORDS;

pub fn program_id() -> [u8; 32] {
    keccak256(PROGRAM_LABEL)
}

/// Canonical byte statement. All integers and field limbs are big-endian.
pub fn encode_node(node: &MergeNode) -> [u8; STATEMENT_BYTES] {
    let s = &node.summary;
    let mut out = Vec::with_capacity(STATEMENT_BYTES);
    out.extend(encode_hash(s.roster_root));
    out.extend(s.action_digest);
    out.extend(s.policy_word);
    out.extend(s.scheme_id.to_be_bytes());
    out.extend(s.signer_count.to_be_bytes());
    out.extend(s.total_weight.to_be_bytes());
    out.push(s.depth);
    out.extend(s.min_key_id);
    out.extend(s.max_key_id);
    out.extend(encode_hash(node.chain));
    out.try_into().unwrap()
}

fn field<const N: usize>(bytes: &[u8], at: usize) -> [u8; N] {
    bytes[at..at + N].try_into().unwrap()
}

/// Rejects a wrong length and non-canonical root or chain limbs.
pub fn decode_node(bytes: &[u8]) -> Result<MergeNode> {
    if bytes.len() != STATEMENT_BYTES {
        return Err(Error::Shape);
    }
    let digest = |at| decode_hash(&field(bytes, at)).map_err(|_| Error::Shape);
    Ok(MergeNode {
        summary: MergeSummary {
            roster_root: digest(0)?,
            action_digest: field(bytes, 48),
            policy_word: field(bytes, 80),
            scheme_id: u32::from_be_bytes(field(bytes, 112)),
            signer_count: u32::from_be_bytes(field(bytes, 116)),
            total_weight: u64::from_be_bytes(field(bytes, 120)),
            depth: bytes[128],
            min_key_id: field(bytes, 129),
            max_key_id: field(bytes, 177),
        },
        chain: digest(225)?,
    })
}

/// keccak256(PROGRAM_ID || statement), absorbed after the outer key prefix.
pub fn public_inputs_hash(node: &MergeNode) -> [u8; 32] {
    keccak256(&[&program_id()[..], &encode_node(node)[..]].concat())
}

impl Profile {
    /// Outer K384 parameters. Every profile has exactly three arity-eight
    /// FRI rounds, which the Solidity verifier relies on. Smoke exists only
    /// to exercise the wire and the on-chain replay. See scaling::l2_bits.
    pub(crate) fn outer(self) -> Params {
        let (blowup, queries, grinding, final_len) = match self {
            Self::Smoke => (16, 8, 8, 8),
            Self::Compact => (512, 24, 29, 64),
            Self::Research => (2048, 26, 32, 64),
        };
        Params {
            blowup,
            queries,
            dedup_queries: true,
            grinding,
            arity: 8,
            final_len,
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            Self::Smoke => "smoke",
            Self::Compact => "compact",
            Self::Research => "research",
        }
    }
}

/// The verifier slot of a merge level without its merge relation. Each of
/// the 17 public blocks hashed at the start of the slot is bound directly
/// to the outer public inputs. The LogUp bus already ties those blocks to
/// the words absorbed by the replayed transcript.
///
/// The chain register and comparison columns of a merge level remain in
/// the trace as unconstrained padding. The first permutation input is
/// therefore free as well. Nothing reads its output.
pub struct MergeWrapAir<'a> {
    inner: &'a Merge4Air<Fp4>,
    hash: [u8; 32],
}

type Slot = Merge4Air<Fp4>;

impl MergeWrapAir<'_> {
    /// The trusted child prefix, child fixed root and statement words are
    /// parameters so that the code generator can keep them symbolic.
    pub(crate) fn evaluate<F: Field>(
        inner: &Merge4Air<Fp4>,
        f: &Frame<'_, F>,
        public: &[F],
        vk: &[F; 6],
        child_root: &[F; 6],
        emit: &mut impl FnMut(F),
    ) {
        inner.evaluate_slot(f, vk, child_root, &mut *emit);
        let c = f.current;
        let one = F::lift(Fp::ONE);
        for &bit in &c[BITS..MAIN_WIDTH] {
            emit(bit * (bit - one));
        }
        let block = &c[MAIN_WIDTH + CONTROL + PUBLIC..MAIN_WIDTH + OPCODE];
        let v = &c[130..136];
        for (j, &flag) in block.iter().enumerate() {
            for i in 0..6 {
                emit(flag * (v[i] - public[6 * j + i]));
            }
        }
    }
}

impl Air<Fp4> for MergeWrapAir<'_> {
    const DOMAIN: &'static [u8] = PROGRAM_LABEL;
    const MAIN_COLS: usize = MAIN_WIDTH;
    const PREP_COLS: usize = FIXED_WIDTH;
    const AUX_COLS: usize = <Slot as Air<Fp4>>::AUX_COLS;
    const MAX_DEGREE: usize = <Slot as Air<Fp4>>::MAX_DEGREE;
    const PUBLIC_INPUTS_LEN: usize = WORDS;
    const NUM_CONSTRAINTS: usize = <Slot as Air<Fp4>>::NUM_CONSTRAINTS - relation::COUNT + BINDINGS;
    const NEXT_COLS: &'static [usize] = <Slot as Air<Fp4>>::NEXT_COLS;
    fn eval_constraints<F: Field>(&self, f: Frame<'_, F>, mut emit: impl FnMut(F)) {
        let public: [F; WORDS] = core::array::from_fn(|i| F::lift(f.public[i]));
        Self::evaluate(
            self.inner,
            &f,
            &public,
            &self.inner.vk.map(F::lift),
            &self.inner.child_root.map(F::lift),
            &mut emit,
        );
    }
    fn public_inputs_hash(&self) -> Option<[u8; 32]> {
        Some(self.hash)
    }
    fn auxiliary(
        &self,
        main: &Columns<Fp>,
        _: &[Fp],
        challenges: [Fp4; 2],
    ) -> Result<Columns<Fp4>> {
        logup::auxiliary(self.inner, main, challenges)
    }
}

/// Trusted L2 key for one root depth. It is derived from the root level,
/// never from a proof. A different depth has a different fixed root, outer
/// transcript prefix, child prefix and child fixed root.
pub struct MergeL2 {
    pub(crate) inner: Merge4Air<Fp4>,
    pub(crate) cache: PreprocessedCommit<K384>,
}

impl MergeL2 {
    /// Mirror [`Level::parent`] with a single slot and the outer hash.
    pub fn new(root: &Level<Fp4>) -> Result<Self> {
        let child = &root.air;
        let key = root.cache.key();
        let profile = child.profile;
        let vk = key.prefix_ext::<Slot, Fp4>()?.state();
        let child_root = key.root.ok_or(Error::Shape)?;
        let (steps, program) = schedule(profile.period(), key, child)?;
        let depth = child.depth + 1;
        let fixed = fixed_table(depth, vk, child_root, &steps, &program)?;
        let cache = PreprocessedCommit::<K384>::new_ext::<MergeWrapAir<'_>, Fp4>(
            steps.len(),
            profile.outer(),
            columns(&fixed),
        )?;
        let inner = Merge4Air {
            profile,
            depth,
            child_bits: (key.n * key.params.blowup).ilog2() as usize,
            vk,
            child_root,
            steps,
            fixed,
            program,
            slots: 1,
            marker: PhantomData,
        };
        Ok(Self { inner, cache })
    }

    fn air(&self, node: &MergeNode) -> MergeWrapAir<'_> {
        MergeWrapAir {
            inner: &self.inner,
            hash: public_inputs_hash(node),
        }
    }
    /// The merge levels reject a zero scheme identifier natively.
    fn check(&self, node: &MergeNode) -> Result<()> {
        if node.summary.depth != self.depth() || node.summary.scheme_id == 0 {
            return Err(Error::Shape);
        }
        Ok(())
    }

    /// Depth of the wrapped root level.
    pub fn depth(&self) -> u8 {
        self.inner.depth - 1
    }
    pub fn profile(&self) -> Profile {
        self.inner.profile
    }
    pub fn key(&self) -> Key<K384> {
        self.cache.key()
    }
    pub fn rows(&self) -> usize {
        self.cache.key().n
    }
    /// Outer transcript state immediately before `publicInputsHash`.
    pub fn prefix(&self) -> Result<[u8; 48]> {
        Ok(self.cache.key().prefix_ext::<MergeWrapAir<'_>, Fp4>()?.state())
    }
    pub fn fixed_root(&self) -> [u8; 48] {
        self.cache.key().root.unwrap()
    }
    /// Transcript prefix and fixed root of the wrapped root level.
    pub fn child_key(&self) -> [Digest; 2] {
        [self.inner.vk, self.inner.child_root]
    }

    /// Replay one root proof. An invalid proof or a different statement
    /// yields an unsatisfied trace and a constraint error.
    pub fn prove(&self, node: &MergeNode, proof: &MergeProof<Fp4>) -> Result<OuterProof> {
        self.check(node)?;
        let trace = self.inner.trace([*node; 4], Some([proof; 4]))?;
        stark_core::prove_ext::<_, K384, Fp4>(&self.air(node), &self.cache, &node.public()?, trace)
    }
    /// Supply the independently expected statement.
    pub fn verify(&self, node: &MergeNode, proof: &OuterProof) -> Result<()> {
        self.check(node)?;
        stark_core::verify_ext::<_, K384, Fp4>(
            &self.air(node),
            &self.cache.key(),
            &node.public()?,
            proof,
        )
    }

    /// Statement, fixed root, then the stark-core K384 multiproof.
    pub fn to_evm_wire(&self, node: &MergeNode, proof: &OuterProof) -> Result<Vec<u8>> {
        self.check(node)?;
        let key = self.cache.key();
        let mut out = encode_node(node).to_vec();
        out.extend(self.fixed_root());
        out.extend(proof.to_multiproof_bytes(&self.air(node), &key, &node.public()?)?);
        Ok(out)
    }
    /// Checks the layout, canonical limbs, nonce and commitments. Call
    /// [`Self::verify`] for the AIR and FRI checks.
    pub fn from_evm_wire(&self, bytes: &[u8]) -> Result<(MergeNode, OuterProof)> {
        let (statement, rest) = bytes.split_at_checked(STATEMENT_BYTES).ok_or(Error::Shape)?;
        let (root, body) = rest.split_at_checked(48).ok_or(Error::Shape)?;
        let node = decode_node(statement)?;
        self.check(&node)?;
        if root != self.fixed_root() {
            return Err(Error::Shape);
        }
        let proof = OuterProof::from_multiproof_bytes(
            &self.air(&node),
            &self.cache.key(),
            &node.public()?,
            body,
        )?;
        Ok((node, proof))
    }
    /// Complete native check of an EVM wire. Compare the returned
    /// statement with the expected roster, action and threshold inputs.
    pub fn verify_wire(&self, bytes: &[u8]) -> Result<MergeNode> {
        let (node, proof) = self.from_evm_wire(bytes)?;
        self.verify(&node, &proof)?;
        Ok(node)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use stark_core::ood_len_ext;

    fn leaf(i: u32) -> MergeNode {
        let mut id = [Fp::ZERO; 6];
        id[0] = Fp::from(i);
        MergeNode::signer(7, [Fp::from(9u32); 6], [2; 32], [3; 32], id, i).unwrap()
    }

    #[test]
    fn geometry() {
        let base = Level::<Fp4>::base(Profile::Smoke).unwrap();
        let l2 = MergeL2::new(&base).unwrap();
        assert_eq!((l2.depth(), l2.rows()), (1, 4096));
        let node = MergeNode::merge([1, 2, 3, 4].map(leaf)).unwrap();
        let mut count = 0;
        l2.air(&node).eval_constraints(
            Frame {
                x: Fp::ONE,
                current: &[Fp::ZERO; AUX_START + 5],
                next: &[Fp::ZERO; NEXT_AUX + 1],
                public: &[Fp::ZERO; WORDS],
                challenges: [Fp::ZERO; 2],
                public_eval: Fp::ZERO,
            },
            |_| count += 1,
        );
        assert_eq!(count, <MergeWrapAir<'_> as Air<Fp4>>::NUM_CONSTRAINTS);
        assert_eq!(count, 403);
        assert_eq!(ood_len_ext::<MergeWrapAir<'_>, Fp4>(), 412);
        assert_eq!(l2.air(&node).public_inputs_hash(), Some(public_inputs_hash(&node)));
        for profile in [Profile::Smoke, Profile::Compact, Profile::Research] {
            let p = profile.outer();
            // Three arity-eight rounds, deduplicated draws and a query
            // count within the Solidity position tables.
            assert_eq!(profile.period(), p.final_len << 9);
            assert!(p.dedup_queries && p.arity == 8 && p.queries <= 31);
        }
    }

    #[test]
    fn statement_codec() {
        let mut node = MergeNode::merge([1, 2, 3, 4].map(leaf)).unwrap();
        node.summary.total_weight = 0x0102_0304_0506_0708;
        let bytes = encode_node(&node);
        assert_eq!(bytes.len(), 273);
        assert_eq!(decode_node(&bytes).unwrap(), node);
        assert_eq!(bytes[128], 1);
        assert_eq!(bytes[112..116], [0, 0, 0, 7]);
        assert_eq!(bytes[116..120], [0, 0, 0, 4]);
        assert_eq!(bytes[120..128], [1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(bytes[129..177], node.summary.min_key_id);
        assert_eq!(bytes[177..225], node.summary.max_key_id);
        assert!(decode_node(&bytes[..272]).is_err());
        for at in [0, 40, 225, 265] {
            let mut bad = bytes;
            bad[at..at + 8].fill(0xff);
            assert_eq!(decode_node(&bad).unwrap_err(), Error::Shape);
        }
        let mut other = node;
        other.summary.signer_count += 1;
        assert_ne!(public_inputs_hash(&node), public_inputs_hash(&other));
        let preimage = [&program_id()[..], &bytes[..]].concat();
        assert_eq!(public_inputs_hash(&node), keccak256(&preimage));
    }

    /// A real C16 tree under the Smoke profile. This exercises the replay
    /// and the wire only. Smoke parameters are far below 128 bits.
    #[test]
    fn wraps_depth_two_root() {
        let plan = TreePlan::new(16).unwrap();
        let leaves: Vec<_> = (1..=16).map(leaf).collect();
        let (node, proof) = plan.prove::<Fp4>(Profile::Smoke, &leaves).unwrap();
        let level = plan.verifier::<Fp4>(Profile::Smoke).unwrap();
        level.verify(&node, &proof).unwrap();
        let l2 = MergeL2::new(&level).unwrap();
        assert_eq!((l2.depth(), node.summary.signer_count), (2, 16));

        let outer = l2.prove(&node, &proof).unwrap();
        l2.verify(&node, &outer).unwrap();
        let wire = l2.to_evm_wire(&node, &outer).unwrap();
        assert_eq!(wire[..STATEMENT_BYTES], encode_node(&node));
        assert_eq!(wire[STATEMENT_BYTES..HEADER_BYTES], l2.fixed_root());
        assert!(wire.len() as u64 <= scaling::l2_wire_bound(Profile::Smoke));
        assert_eq!(l2.verify_wire(&wire).unwrap(), node);
        let (_, decoded) = l2.from_evm_wire(&wire).unwrap();
        assert_eq!(l2.to_evm_wire(&node, &decoded).unwrap(), wire);

        for change in 0..10 {
            let mut altered = node;
            let s = &mut altered.summary;
            match change {
                0 => s.scheme_id += 1,
                1 => s.roster_root[0] += Fp::ONE,
                2 => s.action_digest[31] ^= 1,
                3 => s.policy_word[0] ^= 1,
                4 => s.min_key_id[47] ^= 1,
                5 => s.max_key_id[0] ^= 1,
                6 => s.signer_count += 1,
                7 => s.total_weight += 1,
                8 => s.depth += 1,
                _ => altered.chain[0] += Fp::ONE,
            }
            assert!(l2.verify(&altered, &outer).is_err());
            let mut bad = wire.clone();
            bad[..STATEMENT_BYTES].copy_from_slice(&encode_node(&altered));
            assert!(l2.verify_wire(&bad).is_err());
        }
        let mut zero = node;
        zero.summary.scheme_id = 0;
        assert_eq!(l2.verify(&zero, &outer).unwrap_err(), Error::Shape);

        // Every section of the wire is bound.
        let ood = HEADER_BYTES + 3 * 48;
        let trees = ood + 32 * 412 + 3 * 48 + 32 * 8 + 8;
        for at in [
            STATEMENT_BYTES,
            HEADER_BYTES,
            HEADER_BYTES + 48,
            HEADER_BYTES + 96,
            ood + 31,
            ood + 32 * 412,
            trees - 9,
            trees - 1,
            trees + 7,
            wire.len() - 1,
        ] {
            let mut bad = wire.clone();
            bad[at] ^= 1;
            assert!(l2.verify_wire(&bad).is_err(), "offset {at}");
        }
        assert!(l2.verify_wire(&wire[..wire.len() - 1]).is_err());
        assert!(l2.verify_wire(&[&wire[..], &[0]].concat()).is_err());
        let mut bad = wire.clone();
        bad[ood..ood + 8].fill(0xff);
        assert_eq!(l2.verify_wire(&bad).unwrap_err(), Error::Shape);

        // A key for another depth rejects the same wire.
        let base = Level::<Fp4>::base(Profile::Smoke).unwrap();
        assert!(MergeL2::new(&base).unwrap().verify_wire(&wire).is_err());

        // The replay rejects an altered root proof and a substituted statement.
        let mut bad = proof.clone();
        bad.ood[0].0[0] += Fp::ONE;
        assert!(l2.prove(&node, &bad).is_err());
        let mut heavier = node;
        heavier.summary.total_weight += 1;
        assert_eq!(l2.prove(&heavier, &proof).unwrap_err(), Error::Constraint);
    }
}
