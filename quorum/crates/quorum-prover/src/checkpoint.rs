//! Single-writer benchmark checkpoints. Only missing files are cache misses.
use crate::{Capacity, ParentStatement, ProveError, keys};
use quorum_air::{
    QuorumFoldAir, Word,
    fold::GroupSummary,
    l0::{self, SlhProof},
    l1a::{L1aProof, decode_l1a},
};
use std::{
    fs::{self, File},
    io::{self, Read, Write},
    path::{Path, PathBuf},
};

type Result<T> = std::result::Result<T, ProveError>;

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
        let path = dir.join("manifest.bin");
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
            format!("l0-{slot}.bin"),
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
            format!("l1a-{group}.bin"),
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
