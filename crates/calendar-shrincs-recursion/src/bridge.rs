//! Build trusted programs from the bottom up. No key material comes from a proof.
use super::*;

pub struct Approval<'a> {
    pub public_key: PublicKey,
    pub envelope: &'a [u8],
}

type Cache = PreprocessedCommit<Poseidon2W12>;

fn leaf_cache() -> Result<Cache> {
    Cache::new::<RecursiveLeaf>(recursive::ROWS, RECURSIVE_L0_PARAMS, recursive::fixed())
}

/// Reuse only identical, already verified children in repeat-last padding.
fn group_proofs(
    air: &L1a,
    cache: &Cache,
    batch: &Batch,
    leaves: &[InnerProof],
) -> Result<[InnerProof; 4]> {
    let mut proofs = Vec::new();
    let mut previous = None;
    for (i, public) in batch
        .public
        .as_chunks::<{ L1a::PUBLIC_INPUTS_LEN }>()
        .0
        .iter()
        .enumerate()
    {
        let ids: [usize; 4] = core::array::from_fn(|j| (4 * i + j).min(leaves.len() - 1));
        if previous == Some(ids) {
            proofs.push(InnerProof::clone(proofs.last().unwrap()));
            continue;
        }
        let children = ids.map(|id| leaves[id].clone());
        let main = air.witness_words(&children, public)?;
        let proof = stark_core::prove(air, cache, public, main)?;
        stark_core::verify(air, &cache.key(), public, &proof)?;
        proofs.push(proof);
        previous = Some(ids);
    }
    proofs.try_into().map_err(|_| Error::Shape)
}

/// Trusted deployment data and native verifier. The outer AIR binds a fresh
/// statement hash on each verification.
pub struct Verifier {
    air: Outer,
    key: Key<K384>,
}

impl Verifier {
    /// Preprocess without signatures. This computes all four fixed commitments.
    pub fn preprocess() -> Result<Self> {
        let a = L1a::compile(&RecursiveLeaf, leaf_cache()?.key())?;
        let a_key = a.commit::<Poseidon2W12>(L1A_PARAMS)?.key();
        let b = L1b::compile(&a, a_key)?;
        drop(a);
        let b_key = b.commit::<Poseidon2W12>(L1B_PARAMS)?.key();
        let air = Outer::compile(&b, b_key)?;
        let key = air.commit::<K384>(L2_PARAMS)?.key();
        Ok(Self { air, key })
    }

    /// K384 prefix and fixed root, then the Poseidon2 L1b root and prefix.
    pub fn deployment_key(&self) -> Result<[u8; 192]> {
        let mut bytes = [0; 192];
        bytes[..48].copy_from_slice(&self.key.prefix::<Outer>()?.state());
        bytes[48..96].copy_from_slice(&self.key.root.ok_or(Error::Parameters)?);
        for (dst, x) in bytes[96..]
            .as_chunks_mut::<8>()
            .0
            .iter_mut()
            .zip(self.air.root.into_iter().chain(self.air.vk))
        {
            dst.copy_from_slice(&x.to_be_bytes());
        }
        Ok(bytes)
    }

    pub fn verify(&mut self, expected: &Statement, wire: &[u8]) -> Result<()> {
        let mut batch = expected.parse(wire)?;
        batch.header.extend(self.key.root.ok_or(Error::Parameters)?);
        let bytes = wire
            .strip_prefix(batch.header.as_slice())
            .ok_or(Error::Shape)?;
        self.air.hash = Some(batch.hash);
        let proof = Proof::from_multiproof_bytes(&self.air, &self.key, &batch.public, bytes)?;
        stark_core::verify(&self.air, &self.key, &batch.public, &proof)
    }
}

/// Prove and recheck all layers, including a round trip through the EVM codec.
pub fn prove(stmt: &Statement, approvals: &[Approval<'_>]) -> Result<(Verifier, Vec<u8>)> {
    let keys: Vec<_> = approvals.iter().map(|a| a.public_key).collect();
    let modes: Vec<_> = approvals
        .iter()
        .map(|a| a.envelope.first().copied().unwrap_or_default())
        .collect();
    let batch = stmt.batch(&keys, &modes)?;
    let cache = leaf_cache()?;
    let mut leaves = Vec::new();
    for (instance, approval) in batch.instances.iter().zip(approvals) {
        let public = recursive::public_words(instance);
        let trace = recursive::trace(instance, approval.envelope)?;
        let proof = stark_core::prove(&RecursiveLeaf, &cache, &public, trace)?;
        stark_core::verify(&RecursiveLeaf, &cache.key(), &public, &proof)?;
        leaves.push(proof);
    }
    let a = L1a::compile(&RecursiveLeaf, cache.key())?;
    drop(cache);
    let cache = a.commit::<Poseidon2W12>(L1A_PARAMS)?;
    let groups = group_proofs(&a, &cache, &batch, &leaves)?;
    drop(leaves);
    let b = L1b::compile(&a, cache.key())?;
    drop((a, cache));
    let cache = b.commit::<Poseidon2W12>(L1B_PARAMS)?;
    let public = &batch.public;
    let main = b.witness_words(&groups, public)?;
    let parent = stark_core::prove(&b, &cache, public, main)?;
    stark_core::verify(&b, &cache.key(), public, &parent)?;
    let mut air = Outer::compile(&b, cache.key())?;
    drop((b, cache));
    air.hash = Some(batch.hash);
    let cache = air.commit::<K384>(L2_PARAMS)?;
    let key = cache.key();
    let main = air.witness_words(&[parent], public)?;
    let proof = stark_core::prove(&air, &cache, public, main)?;
    stark_core::verify(&air, &key, public, &proof)?;
    let mut wire = batch.header;
    wire.extend(key.root.ok_or(Error::Parameters)?);
    wire.extend(proof.to_multiproof_bytes(&air, &key, public)?);
    let mut verifier = Verifier { air, key };
    verifier.verify(stmt, &wire)?;
    Ok((verifier, wire))
}
