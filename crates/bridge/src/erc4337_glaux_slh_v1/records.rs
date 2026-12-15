use super::*;
use crate::StatementBridge;
use alloc::collections::BTreeSet;
use slh_dsa::PublicKey;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Statement {
    pub header: BatchHeader,
    pub inputs: Vec<(PublicKey, Digest)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    pub user_op_hash: Digest,
    pub keys: Vec<PublicKey>,
}
impl Record {
    pub fn key_ids(&self) -> Vec<Digest> {
        self.keys.iter().map(|pk| key_id(&pk.to_bytes())).collect()
    }
    pub fn leaf(&self) -> Result<Digest, Error> {
        op_leaf(self.user_op_hash, &self.key_ids())
    }
}

pub struct Erc4337GlauxSlhV1;
impl StatementBridge for Erc4337GlauxSlhV1 {
    type Statement = Statement;
    type Error = Error;
    fn reconstruct_statement(
        public_inputs_hash: Digest,
        program_id: Digest,
        scheme_id: u8,
        bridge_bytes: &[u8],
    ) -> Result<Statement, Error> {
        reconstruct_statement(public_inputs_hash, program_id, scheme_id, bridge_bytes)
    }
}

fn check_header(header: &BatchHeader) -> Result<(), Error> {
    if header.version != HEADER_VERSION
        || header.batch_seq == 0
        || !(1..=MAX_BATCH_SIZE).contains(&(header.op_count as usize))
        || header.valid_until == 0
        || header.merkle_batch_root == [0; 32]
        || header.program_id != program_id()
    {
        return Err(Error::Header);
    }
    Ok(())
}

pub fn encode_bridge(header: &BatchHeader, records: &[Record]) -> Result<Vec<u8>, Error> {
    check_header(header)?;
    if records.len() != header.op_count as usize
        || records.iter().map(|r| r.keys.len()).sum::<usize>() > MAX_BATCH_SIZE
    {
        return Err(Error::Length);
    }
    let mut bytes = header.encode()?.to_vec();
    for record in records {
        key_set_hash(&record.key_ids())?;
        bytes.extend_from_slice(&record.user_op_hash);
        bytes.push(record.keys.len() as u8);
        for key in &record.keys {
            bytes.extend_from_slice(&key.to_bytes());
        }
    }
    Ok(bytes)
}
fn take<const N: usize>(bytes: &mut &[u8]) -> Result<[u8; N], Error> {
    let (v, rest) = bytes.split_first_chunk().ok_or(Error::Length)?;
    *bytes = rest;
    Ok(*v)
}
/// Locate the STARK suffix without treating it as part of the final key.
pub fn split_bridge(bytes: &[u8]) -> Result<(&[u8], &[u8]), Error> {
    let header = BatchHeader::decode(bytes.get(..HEADER_BYTES).ok_or(Error::Length)?)?;
    check_header(&header)?;
    let mut end = HEADER_BYTES;
    let mut slots = 0;
    for _ in 0..header.op_count {
        let n = *bytes.get(end + 32).ok_or(Error::Length)? as usize;
        slots += n;
        if !(1..=2).contains(&n) || slots > MAX_BATCH_SIZE {
            return Err(Error::Keys);
        }
        end += 33 + PUBLIC_KEY_BYTES * n;
    }
    bytes.split_at_checked(end).ok_or(Error::Length)
}
fn read_records(mut bytes: &[u8], count: usize) -> Result<Vec<Record>, Error> {
    if bytes.len() < count * (33 + PUBLIC_KEY_BYTES)
        || bytes.len() > count * (33 + 2 * PUBLIC_KEY_BYTES)
    {
        return Err(Error::Length);
    }
    let mut records = Vec::with_capacity(count);
    for _ in 0..count {
        let user_op_hash = take(&mut bytes)?;
        let [n] = take(&mut bytes)?;
        if !(1..=2).contains(&n) {
            return Err(Error::Keys);
        }
        let mut keys = Vec::with_capacity(n as usize);
        for _ in 0..n {
            keys.push(PublicKey::from_bytes(&take::<PUBLIC_KEY_BYTES>(
                &mut bytes,
            )?));
        }
        let record = Record { user_op_hash, keys };
        key_set_hash(&record.key_ids())?;
        records.push(record);
    }
    if records.iter().map(|r| r.keys.len()).sum::<usize>() > MAX_BATCH_SIZE || !bytes.is_empty() {
        return Err(Error::Length);
    }
    Ok(records)
}
pub fn decode_bridge(bytes: &[u8]) -> Result<(BatchHeader, Vec<Record>), Error> {
    let (head, body) = bytes.split_at_checked(HEADER_BYTES).ok_or(Error::Length)?;
    let header = BatchHeader::decode(head)?;
    check_header(&header)?;
    let records = read_records(body, header.op_count as usize)?;
    Ok((header, records))
}

/// Bind the external program and public input before parsing the packed records.
/// A repeated user operation hash returns [Error::Encoding].
/// The aggregator checks the deployment context and expiry at submission.
pub fn reconstruct_statement(
    public_inputs_hash: Digest,
    program_id: Digest,
    scheme_id: u8,
    bridge_bytes: &[u8],
) -> Result<Statement, Error> {
    if scheme_id != SCHEME_ID {
        return Err(Error::Scheme);
    }
    let (head, body) = bridge_bytes
        .split_at_checked(HEADER_BYTES)
        .ok_or(Error::Length)?;
    let header = BatchHeader::decode(head)?;
    check_header(&header)?;
    if header.program_id != program_id || header.public_inputs_hash()? != public_inputs_hash {
        return Err(Error::PublicInputs);
    }
    let records = read_records(body, header.op_count as usize)?;
    let mut inputs = Vec::new();
    let mut leaves = Vec::with_capacity(records.len());
    let mut op_hashes = BTreeSet::new();
    for record in records {
        if !op_hashes.insert(record.user_op_hash) {
            return Err(Error::Encoding);
        }
        let ids = record.key_ids();
        let digest = op_digest(record.user_op_hash, key_set_hash(&ids)?);
        leaves.push(op_leaf(record.user_op_hash, &ids)?);
        inputs.extend(record.keys.into_iter().map(|pk| (pk, digest)));
    }
    if BatchTree::new(&leaves)?.root() != header.merkle_batch_root {
        return Err(Error::Root);
    }
    Ok(Statement { header, inputs })
}

impl Statement {
    /// Select the smallest production fan-in and repeat the final signature slot.
    pub fn padded_inputs(&self) -> Result<Vec<([u8; PUBLIC_KEY_BYTES], Digest)>, Error> {
        let n = match self.inputs.len() {
            1..=16 => 16,
            17..=64 => 64,
            65..=128 => 128,
            _ => return Err(Error::Length),
        };
        let mut pairs: Vec<_> = self
            .inputs
            .iter()
            .map(|(pk, d)| (pk.to_bytes(), *d))
            .collect();
        pairs.resize(n, *pairs.last().unwrap());
        Ok(pairs)
    }
}
