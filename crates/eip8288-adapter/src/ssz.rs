//! EIP-8141 transaction roots with the PR #13057 proof projection.
use alloc::vec::Vec;
use pq_hash::keccak::keccak_f1600;

use crate::Error;
use crate::proof_frame::{Context, FRAME_TX_TYPE, Frame, PROOF, ProofDependency};

pub const DOMAIN_FRAME_TX: [u8; 4] = [6, 0, 0, 8];
pub const MAX_FRAMES: usize = 64;

pub type Root = [u8; 40];
const ZERO: Root = [0; 40];

// All Merkle parents and the signing preimage fit within one SHAKE256 rate block.
fn shake256_320(input: &[u8]) -> Root {
    let mut block = [0; 136];
    block[..input.len()].copy_from_slice(input);
    block[input.len()] = 0x1f;
    block[135] = 0x80;
    let mut state = [0; 25];
    for (lane, bytes) in state.iter_mut().zip(block.as_chunks::<8>().0) {
        *lane = u64::from_le_bytes(*bytes);
    }
    keccak_f1600(&mut state);
    let mut out = ZERO;
    for (bytes, lane) in out.as_chunks_mut::<8>().0.iter_mut().zip(state) {
        *bytes = lane.to_le_bytes();
    }
    out
}

fn chunk(data: &[u8]) -> Root {
    let mut result = ZERO;
    result[..data.len()].copy_from_slice(data);
    result
}

fn parent(left: Root, right: Root) -> Root {
    shake256_320([left, right].as_flattened())
}

fn tree(chunks: &[Root], leaves: usize, zero_roots: &[Root]) -> Root {
    if chunks.is_empty() {
        return zero_roots[leaves.trailing_zeros() as usize];
    }
    if leaves == 1 {
        return chunks[0];
    }
    let half = leaves / 2;
    let (left, right) = chunks.split_at(chunks.len().min(half));
    parent(tree(left, half, zero_roots), tree(right, half, zero_roots))
}

fn progressive_tree(chunks: &[Root]) -> Root {
    fn subtree(chunks: &[Root], leaves: usize, zero_roots: &mut Vec<Root>) -> Root {
        if chunks.is_empty() {
            return ZERO;
        }
        let depth = leaves.trailing_zeros() as usize;
        while zero_roots.len() <= depth {
            let child = *zero_roots.last().unwrap();
            zero_roots.push(parent(child, child));
        }
        let (left, rest) = chunks.split_at(chunks.len().min(leaves));
        let left = tree(left, leaves, zero_roots);
        // A slice of 40-byte chunks fits within the address space, so the
        // next subtree's leaf count fits in usize whenever rest is nonempty.
        let right = if rest.is_empty() {
            ZERO
        } else {
            subtree(rest, leaves * 4, zero_roots)
        };
        parent(left, right)
    }
    subtree(chunks, 1, &mut alloc::vec![ZERO])
}

fn list(chunks: &[Root], length: usize) -> Root {
    parent(
        progressive_tree(chunks),
        chunk(&(length as u64).to_le_bytes()),
    )
}

fn byte_list(data: &[u8]) -> Root {
    let chunks: Vec<_> = data.chunks(40).map(chunk).collect();
    list(&chunks, data.len())
}

fn container(fields: &[Root], active: u8) -> Root {
    parent(progressive_tree(fields), chunk(&[active]))
}

fn variant(root: Root) -> Root {
    parent(root, chunk(&[1]))
}

fn frame_root(frame: Frame<'_>, flags: u8, data_root: Root) -> Root {
    let limits = container(
        &[
            chunk(&frame.execution_gas.to_le_bytes()),
            chunk(&frame.state_gas.to_le_bytes()),
        ],
        0b11,
    );
    variant(container(
        &[
            chunk(&[frame.mode]),
            chunk(&[flags]),
            chunk(&frame.target),
            limits,
            chunk(&frame.value_le),
            data_root,
        ],
        0b11_1111,
    ))
}

/// Typed EIP-8141 transaction payload. EIP-8141 requires empty nonce keys.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FrameTransaction<'a> {
    pub chain_id_le: [u8; 32],
    pub nonce: u64,
    pub sender: [u8; 20],
    pub frames: &'a [Frame<'a>],
    pub max_fee: u128,
    pub max_priority_fee_per_gas: u128,
    pub blob_versioned_hashes: &'a [[u8; 32]],
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TransactionCommitments {
    pub payload_root: Root,
    pub signature_hash_40: Root,
    pub transaction_trie_value: [u8; 41],
    /// Canonical coverage of the transaction's stripped frames.
    pub stripped_dependencies: Vec<ProofDependency>,
    /// Canonical coverage of all structurally aggregatable frames.
    pub aggregatable_dependencies: Vec<ProofDependency>,
}

impl TransactionCommitments {
    pub fn transaction_hash(&self) -> [u8; 32] {
        self.signature_hash_40[..32].try_into().unwrap()
    }
}

impl FrameTransaction<'_> {
    /// Compute the SSZ payload, signing hash and trie commitments. This checks
    /// proof frame syntax and ordering. The caller validates fees, execution,
    /// gas budgets and all other transaction rules.
    pub fn commitments(&self, context: Context) -> Result<TransactionCommitments, Error> {
        if !(1..=MAX_FRAMES).contains(&self.frames.len()) || self.nonce == u64::MAX {
            return Err(Error::Transaction);
        }
        let mut frames = Vec::with_capacity(self.frames.len());
        let mut proof_roots = Vec::new();
        let mut proofs = Vec::new();
        let mut past_proof_prefix = false;
        for &frame in self.frames {
            if frame.mode > PROOF || (past_proof_prefix && frame.mode == PROOF) {
                return Err(Error::Mode);
            }
            if let Some(proof) = frame.proof(context)? {
                // A generic claim has at most 2 + 64 + 64 bytes.
                let mut data = [0; 134];
                let claim = proof.claim().encoded();
                data[..claim.len()].copy_from_slice(claim);
                let end = claim.len() + 4;
                data[claim.len()..end].copy_from_slice(&proof.proof_length().to_be_bytes());
                frames.push(frame_root(frame, 0, byte_list(&data[..end])));
                proof_roots.push(byte_list(proof.trie_proof()));
                proofs.push(proof);
            } else {
                past_proof_prefix = true;
                frames.push(frame_root(frame, frame.flags, byte_list(frame.data)));
            }
        }
        let blob_hashes: Vec<_> = self
            .blob_versioned_hashes
            .iter()
            .map(|hash| chunk(hash))
            .collect();
        let fees = container(
            &[
                chunk(&self.max_fee.to_le_bytes()),
                chunk(&self.max_priority_fee_per_gas.to_le_bytes()),
            ],
            0b11,
        );
        let payload_root = variant(container(
            &[
                chunk(&self.chain_id_le),
                list(&[], 0),
                chunk(&self.nonce.to_le_bytes()),
                chunk(&self.sender),
                list(&frames, frames.len()),
                fees,
                list(&blob_hashes, blob_hashes.len()),
            ],
            0b111_1111,
        ));
        let mut signing_data = [0; 81];
        signing_data[0] = 0x81;
        signing_data[1..41].copy_from_slice(&payload_root);
        signing_data[41..45].copy_from_slice(&DOMAIN_FRAME_TX);
        let signature_hash_40 = shake256_320(&signing_data);
        let trie_root = parent(payload_root, list(&proof_roots, proof_roots.len()));
        let mut transaction_trie_value = [0; 41];
        transaction_trie_value[0] = FRAME_TX_TYPE;
        transaction_trie_value[1..].copy_from_slice(&trie_root);
        let mut stripped_dependencies = Vec::new();
        let mut aggregatable_dependencies = Vec::new();
        for proof in proofs {
            if let Some(dependency) = proof.dependency(&signature_hash_40) {
                aggregatable_dependencies.push(dependency);
                if proof.is_stripped() {
                    stripped_dependencies.push(dependency);
                }
            }
        }
        stripped_dependencies.sort_unstable();
        stripped_dependencies.dedup();
        aggregatable_dependencies.sort_unstable();
        aggregatable_dependencies.dedup();
        Ok(TransactionCommitments {
            payload_root,
            signature_hash_40,
            transaction_trie_value,
            stripped_dependencies,
            aggregatable_dependencies,
        })
    }
}

/// Union of stripped-frame coverage across frame transactions in a block.
pub fn block_dependencies(transactions: &[TransactionCommitments]) -> Vec<ProofDependency> {
    let mut dependencies: Vec<_> = transactions
        .iter()
        .flat_map(|transaction| transaction.stripped_dependencies.iter().copied())
        .collect();
    dependencies.sort_unstable();
    dependencies.dedup();
    dependencies
}
