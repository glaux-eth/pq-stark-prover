//! Single-writer benchmark checkpoints. Only missing files are cache misses.
use crate::{Capacity, ParentStatement, ProveError, keys};
use quorum_air::{
    QuorumFoldAir, Word,
    fold::GroupSummary,
    l0::{self, SlhProof},
    l1a::{L1aProof, decode_l1a},
};
use slh_dsa::sha256::{IV, compress};
use std::{
    fs::{self, File},
    io::{self, Read, Write},
    path::{Path, PathBuf},
};

type Result<T> = std::result::Result<T, ProveError>;

const MANIFEST_FILE: &str = "manifest.bin";
/// The L1b proof in its fixed `to_bytes` layout. Rewritten by every run.
pub const L1B_FILE: &str = "l1b-proof.bin";
/// The complete wire accepted by [`crate::verify_quorum_proof`].
pub const L2_FILE: &str = "l2-proof.bin";

fn l0_file(slot: usize) -> String {
    format!("l0-{slot}.bin")
}

fn l1a_file(group: usize) -> String {
    format!("l1a-{group}.bin")
}

/// One checkpoint file, measured from its bytes on disk.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Artifact {
    /// Path relative to the checkpoint directory.
    pub file: String,
    pub sha256: Word,
    pub bytes: usize,
}

/// Every file belonging to one finished run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Artifacts {
    pub manifest: Artifact,
    /// One proof per physical slot, active signers first and then padding.
    pub l0: Vec<Artifact>,
    pub l1a: Vec<Artifact>,
    pub l1b: Artifact,
    /// `None` when the run skipped L2 and no L2 file is present.
    pub l2: Option<Artifact>,
}

/// Plain FIPS 180-4 SHA-256.
pub fn sha256(bytes: &[u8]) -> Word {
    let (blocks, tail) = bytes.as_chunks::<64>();
    let mut state = IV;
    for block in blocks {
        compress(&mut state, block);
    }
    // The 0x80 marker and 8-byte bit length need a second block from 56 bytes up.
    let count = if tail.len() < 56 { 1 } else { 2 };
    let mut padded = [[0u8; 64]; 2];
    let last = padded[..count].as_flattened_mut();
    last[..tail.len()].copy_from_slice(tail);
    last[tail.len()] = 0x80;
    last[64 * count - 8..].copy_from_slice(&(8 * bytes.len() as u64).to_be_bytes());
    for block in &padded[..count] {
        compress(&mut state, block);
    }
    state
        .map(u32::to_be_bytes)
        .as_flattened()
        .try_into()
        .unwrap()
}

pub struct Checkpoints {
    dir: PathBuf,
    statement: ParentStatement,
    approvals: u8,
    roster_size: u8,
}

fn io_error(error: io::Error) -> ProveError {
    ProveError::Checkpoint(error.to_string())
}

fn read(path: &Path) -> io::Result<Option<Vec<u8>>> {
    let file = match File::open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    // Both fixed proof layouts are under 1 MiB. Bound reads even on corrupt input.
    let mut bytes = Vec::new();
    file.take(1 << 20).read_to_end(&mut bytes)?;
    Ok(Some(bytes))
}

fn publish(path: &Path, bytes: &[u8]) -> io::Result<()> {
    // A previous process may have crashed after writing a partial temporary file.
    let mut attempt = 0u64;
    let (tmp, mut file) = loop {
        let tmp = path.with_extension(format!("{}-{attempt}.tmp", std::process::id()));
        match File::create_new(&tmp) {
            Ok(file) => break (tmp, file),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => attempt += 1,
            Err(e) => return Err(e),
        }
    };
    let result = (|| {
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp, path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(tmp);
    }
    result
}

impl Checkpoints {
    pub fn open(
        dir: &Path,
        statement: ParentStatement,
        capacity: Capacity,
        approvals: u8,
        roster_size: u8,
    ) -> Result<Self> {
        if quorum_air::encoding::Policy::from_bytes(&statement.policy_word)
            .map(Capacity::from_policy)
            != Ok(capacity)
        {
            return Err(ProveError::Capacity);
        }
        let mut manifest = b"quorum.bench.v1\0".to_vec();
        manifest.extend(statement.to_bytes());
        manifest.extend([capacity as u8, approvals, roster_size]);
        manifest.extend(keys::checkpoint_pins(capacity));
        fs::create_dir_all(dir).map_err(io_error)?;
        let path = dir.join(MANIFEST_FILE);
        match read(&path).map_err(io_error)? {
            Some(found) if found == manifest => {}
            Some(_) => return Err(ProveError::Checkpoint("manifest mismatch".into())),
            None => {
                for entry in fs::read_dir(dir).map_err(io_error)? {
                    if entry
                        .map_err(io_error)?
                        .path()
                        .extension()
                        .is_none_or(|ext| ext != "tmp")
                    {
                        return Err(ProveError::Checkpoint(
                            "missing manifest in populated directory".into(),
                        ));
                    }
                }
                publish(&path, &manifest).map_err(io_error)?;
            }
        }
        Ok(Self {
            dir: dir.into(),
            statement,
            approvals,
            roster_size,
        })
    }

    pub(crate) fn check(&self, request: &crate::ProveRequest) -> Result<()> {
        if self.statement != request.stmt
            || self.approvals as usize != request.approvals.len()
            || self.roster_size as usize != request.roster.members().len()
        {
            return Err(ProveError::Checkpoint("request mismatch".into()));
        }
        Ok(())
    }

    // Both layers use Poseidon2W12 proofs. Keep disk access and the
    // missing/invalid distinction common to active slots, padding and groups.
    fn resume(
        files: Option<&Self>,
        name: String,
        verify: impl FnOnce(&Self, &[u8]) -> stark_core::Result<SlhProof>,
        prove: impl FnOnce() -> Result<SlhProof>,
    ) -> Result<SlhProof> {
        let Some(files) = files else { return prove() };
        let path = files.dir.join(&name);
        if let Some(bytes) = read(&path).map_err(io_error)? {
            return verify(files, &bytes)
                .map_err(|e| ProveError::Checkpoint(format!("{name}: {e:?}")));
        }
        let proof = prove()?;
        publish(&path, &proof.to_bytes()).map_err(io_error)?;
        Ok(proof)
    }

    pub fn l0_or_prove(
        files: Option<&Self>,
        slot: usize,
        pk: &Word,
        digest: &Word,
        prove: impl FnOnce() -> Result<SlhProof>,
    ) -> Result<SlhProof> {
        Self::resume(
            files,
            l0_file(slot),
            |_, bytes| {
                let proof = l0::decode_l0(bytes)?;
                l0::verify_slh_l0(&l0::slh_l0_key(), pk, digest, &proof)?;
                Ok(proof)
            },
            prove,
        )
    }

    pub(crate) fn l1a_or_prove(
        files: Option<&Self>,
        group: usize,
        air: &QuorumFoldAir,
        summary: GroupSummary,
        prove: impl FnOnce() -> Result<L1aProof>,
    ) -> Result<L1aProof> {
        Self::resume(
            files,
            l1a_file(group),
            |files, bytes| {
                let proof = decode_l1a(bytes)?;
                quorum_zk::verify_blinded(
                    air,
                    &keys::l1a_key(),
                    &summary.public_words(&files.statement)?,
                    &proof,
                )?;
                Ok(proof)
            },
            prove,
        )
    }

    /// Write the final proofs of a finished run and measure every file the run
    /// used. Remove any older L2 proof when skipped. Call only after verification.
    /// `l1b` is the `L1Proof::to_bytes` layout and `l2` is the complete wire.
    pub fn publish_proofs(&self, l1b: &[u8], l2: Option<&[u8]>) -> Result<Artifacts> {
        let capacity = Capacity::from_policy(crate::prove::policy(&self.statement)?);
        let l2_path = self.dir.join(L2_FILE);
        if l2.is_none() {
            match fs::remove_file(&l2_path) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(ProveError::Checkpoint(format!("{L2_FILE}: {e}"))),
            }
        }
        publish(&self.dir.join(L1B_FILE), l1b).map_err(io_error)?;
        if let Some(bytes) = l2 {
            publish(&l2_path, bytes).map_err(io_error)?;
        }
        let measure = |file: String| -> Result<Artifact> {
            let bytes = fs::read(self.dir.join(&file))
                .map_err(|e| ProveError::Checkpoint(format!("{file}: {e}")))?;
            Ok(Artifact {
                file,
                sha256: sha256(&bytes),
                bytes: bytes.len(),
            })
        };
        Ok(Artifacts {
            manifest: measure(MANIFEST_FILE.into())?,
            l0: (0..capacity as usize)
                .map(|slot| measure(l0_file(slot)))
                .collect::<Result<_>>()?,
            l1a: (0..capacity.m())
                .map(|group| measure(l1a_file(group)))
                .collect::<Result<_>>()?,
            l1b: measure(L1B_FILE.into())?,
            l2: l2.map(|_| measure(L2_FILE.into())).transpose()?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use quorum_air::{
        encoding::{Mode, Policy},
        l1a::PARAMS,
        l1b::OPENINGS_QUORUM_L1A,
    };

    #[test]
    fn sha256_matches_published_vectors_at_padding_boundaries() {
        let hex = |bytes: &[u8]| {
            sha256(bytes)
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<Vec<_>>()
                .concat()
        };
        let vectors: &[(&[u8], &str)] = &[
            (
                b"",
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            ),
            (
                b"abc",
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            ),
            // 55 bytes is the longest tail that can be padded in one block.
            (
                &[b'a'; 55],
                "9f4390f8d30c2dd92ec9f095b65e2b9ae9b0a925a5258e241c9f1e910f734318",
            ),
            // 56 bytes, the shortest tail whose padding needs a second block.
            (
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
                "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
            ),
            // Exactly one input block, followed by an entire padding block.
            (
                &[b'a'; 64],
                "ffe054fe7ae0cb6dc65c3af9b61d5209f439851db43d0ba5997337df154668eb",
            ),
            // The 896-bit example has one full input block and a 48-byte tail.
            (
                b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmno\
                  ijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu",
                "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1",
            ),
            // 15,625 whole blocks and an empty tail.
            (
                &[b'a'; 1_000_000],
                "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0",
            ),
        ];
        for &(input, expected) in vectors {
            assert_eq!(hex(input), expected, "{}-byte input", input.len());
        }
    }

    fn artifact_checkpoints(dir: &Path) -> Checkpoints {
        fs::create_dir(dir).unwrap();
        let stmt = ParentStatement {
            roster_root: [7; 48],
            action_digest: [8; 32],
            policy_word: Policy::new(Mode::Unweighted, 16, 1, 1).unwrap().to_bytes(),
        };
        let files = Checkpoints::open(dir, stmt, Capacity::C16, 1, 16).unwrap();
        // Placeholder bytes: this method measures files, it does not verify them.
        for slot in 0..16u8 {
            fs::write(dir.join(format!("l0-{slot}.bin")), [slot; 3]).unwrap();
        }
        for group in 0..4u8 {
            fs::write(dir.join(format!("l1a-{group}.bin")), [group; 5]).unwrap();
        }
        files
    }

    #[test]
    fn final_proofs_are_published_and_every_file_is_measured() {
        let dir = std::env::temp_dir().join(format!("quorum-artifacts-{}", std::process::id()));
        let files = artifact_checkpoints(&dir);
        fs::remove_file(dir.join("l1a-3.bin")).unwrap();
        match files.publish_proofs(b"l1b", None) {
            Err(ProveError::Checkpoint(e)) => assert!(e.starts_with("l1a-3.bin: "), "{e}"),
            other => panic!("missing group accepted: {other:?}"),
        }
        fs::write(dir.join("l1a-3.bin"), [3; 5]).unwrap();

        let run = files.publish_proofs(b"l1b", Some(b"wire")).unwrap();
        let expected = |file: &str, bytes: &[u8]| Artifact {
            file: file.into(),
            sha256: sha256(bytes),
            bytes: bytes.len(),
        };
        let manifest = fs::read(dir.join("manifest.bin")).unwrap();
        assert_eq!(run.manifest, expected("manifest.bin", &manifest));
        assert_eq!((run.l0.len(), run.l1a.len()), (16, 4));
        for (slot, artifact) in (0..16u8).zip(&run.l0) {
            assert_eq!(*artifact, expected(&format!("l0-{slot}.bin"), &[slot; 3]));
        }
        for (group, artifact) in (0..4u8).zip(&run.l1a) {
            assert_eq!(
                *artifact,
                expected(&format!("l1a-{group}.bin"), &[group; 5])
            );
        }
        assert_eq!(run.l1b, expected("l1b-proof.bin", b"l1b"));
        assert_eq!(run.l2, Some(expected("l2-proof.bin", b"wire")));

        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn skipped_l2_removes_a_stale_wire_proof() {
        let dir = std::env::temp_dir().join(format!("quorum-skip-l2-{}", std::process::id()));
        let files = artifact_checkpoints(&dir);
        let run = files.publish_proofs(b"l1b", Some(b"wire")).unwrap();
        let path = dir.join(L2_FILE);
        assert_eq!(fs::read(&path).unwrap(), b"wire");

        let files = Checkpoints::open(&dir, files.statement, Capacity::C16, 1, 16).unwrap();
        let resumed = files.publish_proofs(b"new l1b", None).unwrap();
        assert_eq!(resumed.l2, None);
        assert_eq!(
            fs::symlink_metadata(&path).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
        assert_eq!(fs::read(dir.join(L1B_FILE)).unwrap(), b"new l1b");
        assert_eq!((resumed.l0, resumed.l1a), (run.l0, run.l1a));
        assert!(files.publish_proofs(b"new l1b", None).unwrap().l2.is_none());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn l1a_requires_exact_canonical_encoding_and_a_valid_proof() {
        let header =
            7 * 48 + 24 * (quorum_zk::stark::ood_len::<QuorumFoldAir>() + PARAMS.final_len) + 8;
        let query = 7 * 32
            + OPENINGS_QUORUM_L1A
                .iter()
                .map(|(width, depth)| width * 8 + depth * 48)
                .sum::<usize>();
        let mut bytes = vec![0; header + PARAMS.queries * query];
        let proof = decode_l1a(&bytes).unwrap();
        assert_eq!(proof.to_bytes(), bytes);
        assert!(decode_l1a(&bytes[1..]).is_err());
        bytes.push(0);
        assert!(decode_l1a(&bytes).is_err());
        bytes.pop();
        bytes[..8].copy_from_slice(&pq_field::P.to_be_bytes());
        assert!(decode_l1a(&bytes).is_err());

        let dir = std::env::temp_dir().join(format!("quorum-l1a-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let stmt = ParentStatement {
            roster_root: [7; 48],
            action_digest: [8; 32],
            policy_word: Policy::new(Mode::Unweighted, 128, 1, 1).unwrap().to_bytes(),
        };
        let files = Checkpoints::open(&dir, stmt, Capacity::C128, 1, 128).unwrap();
        publish(&dir.join("l1a-31.bin"), &proof.to_bytes()).unwrap();
        let air = QuorumFoldAir::new().unwrap();
        assert!(
            Checkpoints::l1a_or_prove(Some(&files), 31, &air, GroupSummary::default(), || panic!(
                "invalid proof treated as a miss"
            ))
            .is_err()
        );
        fs::remove_dir_all(dir).unwrap();
    }
}
