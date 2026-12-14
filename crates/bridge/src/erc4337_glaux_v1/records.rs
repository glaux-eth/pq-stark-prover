use super::*;
use crate::StatementBridge;
use pq_sig::{PUBLIC_KEY_BYTES, PublicKey};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    pub op: Operation,
    pub keys: Vec<PublicKey>,
}
impl Record {
    pub fn key_ids(&self) -> Vec<Digest> {
        self.keys.iter().map(|pk| key_id(&pk.to_bytes())).collect()
    }
    pub fn leaf(&self) -> Result<Digest, Error> {
        op_leaf(&self.op, SCHEME_ID_P2SPX_C_GL8_128S, &self.key_ids())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Statement {
    pub header: BatchHeader,
    /// Operation order, then ascending key ID within each operation.
    pub inputs: Vec<(PublicKey, Digest)>,
}

pub struct Erc4337GlauxV1;
impl StatementBridge for Erc4337GlauxV1 {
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
    if header.version != 1
        || header.batch_seq == 0
        || !(1..=MAX_BATCH_SIZE).contains(&(header.op_count as usize))
        || header.valid_until == 0
        || header.merkle_batch_root == [0; 32]
        || header.program_id == [0; 32]
    {
        return Err(Error::Header);
    }
    Ok(())
}

pub fn encode_bridge(header: &BatchHeader, records: &[Record]) -> Result<Vec<u8>, Error> {
    check_header(header)?;
    if records.len() != header.op_count as usize {
        return Err(Error::Length);
    }
    let mut bytes = header.encode()?.to_vec();
    for record in records {
        key_set_hash(&record.key_ids())?;
        bytes.extend_from_slice(&record.op.user_op_hash);
        bytes.extend_from_slice(&record.op.sender);
        bytes.extend_from_slice(&record.op.nonce);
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
fn read_records(mut bytes: &[u8], count: usize) -> Result<Vec<Record>, Error> {
    if bytes.len() < count * (85 + PUBLIC_KEY_BYTES)
        || bytes.len() > count * (85 + 2 * PUBLIC_KEY_BYTES)
    {
        return Err(Error::Length);
    }
    let mut records = Vec::with_capacity(count);
    for _ in 0..count {
        let op = Operation {
            user_op_hash: take(&mut bytes)?,
            sender: take(&mut bytes)?,
            nonce: take(&mut bytes)?,
        };
        let [n] = take(&mut bytes)?;
        if !(1..=2).contains(&n) {
            return Err(Error::Keys);
        }
        let mut keys = Vec::with_capacity(n as usize);
        for _ in 0..n {
            keys.push(
                PublicKey::from_bytes(&take::<PUBLIC_KEY_BYTES>(&mut bytes)?)
                    .map_err(|_| Error::Keys)?,
            );
        }
        let record = Record { op, keys };
        key_set_hash(&record.key_ids())?;
        records.push(record);
    }
    if !bytes.is_empty() {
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
/// The aggregator checks the deployment context and expiry at submission.
pub fn reconstruct_statement(
    public_inputs_hash: Digest,
    program_id: Digest,
    scheme_id: u8,
    bridge_bytes: &[u8],
) -> Result<Statement, Error> {
    if scheme_id != SCHEME_ID_P2SPX_C_GL8_128S {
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
    for record in records {
        let ids = record.key_ids();
        let digest = op_digest(record.op.user_op_hash, key_set_hash(&ids)?);
        leaves.push(op_leaf(&record.op, scheme_id, &ids)?);
        inputs.extend(record.keys.into_iter().map(|pk| (pk, digest)));
    }
    if BatchTree::new(&leaves)?.root() != header.merkle_batch_root {
        return Err(Error::Root);
    }
    Ok(Statement { header, inputs })
}
