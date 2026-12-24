// SPDX-License-Identifier: MIT
//! Deterministic public test vectors for the direct Solidity verifier and quorum adapter.
//!
//! EXPERIMENTAL / PROTOTYPE / NON-NIST.

use std::io::{self, Write};

use calendar_shrincs_bench::keccak::keccak256;
use calendar_shrincs_bench::tree::WOTS_DIGIT_SUM;
use calendar_shrincs_bench::{SparseCalendar, VerifyError, verify_envelope};

type Word = [u8; 32];

const ROSTER_SIZE: usize = 128;
const SIGNATURE_OFFSET: usize = 265;
const ACTION_TAG: &[u8] = b"Calendar-SHRINCS:QUORUM:ACTION:v1";
const MEMBER_TAG: &[u8] = b"Calendar-SHRINCS:QUORUM:MEMBER:v1";

fn hash_words(words: &[Word]) -> Word {
    keccak256(words.as_flattened())
}

fn policy(threshold: u8) -> Word {
    let mut word = [0; 32];
    word[..4].copy_from_slice(&[1, 0, 7, 16]);
    word[11] = threshold;
    word[19] = 1;
    word
}

fn member_digest(action_digest: Word, index: u8, key: &[u8; 40]) -> Word {
    let mut index_word = [0; 32];
    index_word[31] = index;
    hash_words(&[
        keccak256(MEMBER_TAG),
        action_digest,
        index_word,
        keccak256(key),
    ])
}

struct Roster {
    nodes: [Word; 2 * ROSTER_SIZE],
    domain: Word,
    action: Word,
}

impl Roster {
    fn new(members: &[(u8, &SparseCalendar)]) -> Self {
        let mut nodes = [[0; 32]; 2 * ROSTER_SIZE];
        for &(index, calendar) in members {
            let mut preimage = [0; 41];
            preimage[1..].copy_from_slice(&calendar.public_key());
            nodes[ROSTER_SIZE + usize::from(index)] = keccak256(&preimage);
        }
        for i in (1..ROSTER_SIZE).rev() {
            nodes[i] = hash_words(&[nodes[2 * i], nodes[2 * i + 1]]);
        }
        Self {
            nodes,
            domain: keccak256(b"Calendar-SHRINCS Solidity test domain"),
            action: keccak256(b"Calendar-SHRINCS Solidity test action"),
        }
    }

    fn digest(&self, threshold: u8) -> Word {
        hash_words(&[
            keccak256(ACTION_TAG),
            self.domain,
            self.nodes[1],
            policy(threshold),
            self.action,
        ])
    }

    fn record(
        &self,
        index: u8,
        calendar: &SparseCalendar,
        digest: Word,
        fast: Option<(u16, u8, u16)>,
    ) -> Vec<u8> {
        let key = calendar.public_key();
        let digest = member_digest(digest, index, &key);
        let envelope = match fast {
            Some((epoch, replica, leaf)) => calendar
                .sign_fast_envelope(epoch, replica, leaf, &digest)
                .unwrap()
                .to_vec(),
            None => calendar.sign_fallback_envelope(&digest).unwrap(),
        };
        assert!(verify_envelope(&key, &digest, &envelope).is_ok());

        let mut record = Vec::with_capacity(SIGNATURE_OFFSET + envelope.len());
        record.push(index);
        record.extend_from_slice(&key);
        let mut at = ROSTER_SIZE + usize::from(index);
        while at > 1 {
            record.extend_from_slice(&self.nodes[at ^ 1]);
            at >>= 1;
        }
        assert_eq!(record.len(), SIGNATURE_OFFSET);
        record.extend_from_slice(&envelope);
        record
    }

    fn write_case(&self, out: &mut impl Write, name: &str, records: &[&[u8]]) -> io::Result<()> {
        let digest = self.digest(u8::try_from(records.len()).unwrap());
        let mut proof = Vec::new();
        proof.extend_from_slice(&self.domain);
        proof.extend_from_slice(&self.action);
        for record in records {
            proof.extend_from_slice(record);
        }
        writeln!(
            out,
            r#"  "{name}": {{"root": "{}", "digest": "{}", "proof": "{}"}},"#,
            hex(&self.nodes[1]),
            hex(&digest),
            hex(&proof),
        )
    }
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut text = String::with_capacity(2 + 2 * bytes.len());
    text.push_str("0x");
    for byte in bytes {
        write!(text, "{byte:02x}").unwrap();
    }
    text
}

fn write_direct(
    out: &mut impl Write,
    name: &str,
    key: &[u8; 40],
    digest: &Word,
    envelope: &[u8],
    suffix: &str,
) -> io::Result<()> {
    writeln!(
        out,
        r#"  "{name}": {{"key": "{}", "digest": "{}", "envelope": "{}"}}{suffix}"#,
        hex(key),
        hex(digest),
        hex(envelope),
    )
}

fn main() -> io::Result<()> {
    let first = SparseCalendar::sparse([0x11; 32], &[(8191, 7)]);
    let second = SparseCalendar::sparse([0x22; 32], &[(42, 3)]);
    let third = SparseCalendar::fallback_only([0x33; 32]);
    let fourth = SparseCalendar::fallback_only([0x44; 32]);

    let single = Roster::new(&[(0, &first)]);
    let digest = single.digest(1);
    let single_fast = single.record(0, &first, digest, Some((8191, 7, 32767)));
    let single_fallback = single.record(0, &first, digest, None);

    let trio = Roster::new(&[(1, &first), (5, &third), (127, &second)]);
    let two = trio.digest(2);
    let first_fast = trio.record(1, &first, two, Some((8191, 7, 32766)));
    let second_fast = trio.record(127, &second, two, Some((42, 3, 2345)));
    let first_fallback = trio.record(1, &first, two, None);
    let second_fallback = trio.record(127, &second, two, None);
    let disabled_fallback = trio.record(5, &third, two, None);

    let quartet = Roster::new(&[(1, &first), (5, &third), (64, &fourth), (127, &second)]);
    let four = quartet.digest(4);
    let four_first = quartet.record(1, &first, four, Some((8191, 7, 32765)));
    let four_third = quartet.record(5, &third, four, None);
    let four_fourth = quartet.record(64, &fourth, four, None);
    let four_second = quartet.record(127, &second, four, Some((42, 3, 2346)));

    let key = first.public_key();
    let direct = member_digest(digest, 0, &key);
    let wrong = keccak256(b"Calendar-SHRINCS wrong digit sum");
    let (counter, _) = first
        .find_bottom_counter(8191, 7, 32764, &wrong, 0, |sum| sum != WOTS_DIGIT_SUM)
        .unwrap();
    let (wrong_sum, sum) = first
        .sign_fast_envelope_with_bottom_counter(8191, 7, 32764, &wrong, counter)
        .unwrap();
    assert_ne!(sum, WOTS_DIGIT_SUM);
    assert_eq!(
        verify_envelope(&key, &wrong, &wrong_sum),
        Err(VerifyError::BottomWotsFailed),
    );

    let mut out = io::BufWriter::new(io::stdout().lock());
    writeln!(out, "{{")?;
    single.write_case(&mut out, "singleFast", &[&single_fast])?;
    single.write_case(&mut out, "singleFallback", &[&single_fallback])?;
    trio.write_case(&mut out, "twoFast", &[&first_fast, &second_fast])?;
    trio.write_case(
        &mut out,
        "twoFallback",
        &[&first_fallback, &second_fallback],
    )?;
    trio.write_case(&mut out, "mixed", &[&first_fast, &disabled_fallback])?;
    quartet.write_case(
        &mut out,
        "fourMixed",
        &[&four_first, &four_third, &four_fourth, &four_second],
    )?;
    write_direct(
        &mut out,
        "rawFast",
        &key,
        &direct,
        &single_fast[SIGNATURE_OFFSET..],
        ",",
    )?;
    write_direct(
        &mut out,
        "rawFallback",
        &key,
        &direct,
        &single_fallback[SIGNATURE_OFFSET..],
        ",",
    )?;
    write_direct(&mut out, "wrongSum", &key, &wrong, &wrong_sum, "")?;
    writeln!(out, "}}")?;
    out.flush()
}
