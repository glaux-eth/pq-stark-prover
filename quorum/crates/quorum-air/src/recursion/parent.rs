//! L1b fold compiled into the slot-scoped arithmetic lanes.
use super::program::{Program, Reg, Relation, big_endian, constant, little_endian};
use super::{ABS, CONTROL, END, Inputs, Step, boundaries, fp, port};
use crate::{
    encoding::{Hash, Word, encode_hash},
    fold::{GroupSummary, Port, Statement},
    l1b::{L1B_AUX_START, L1B_MAIN, L1B_PERIOD, L1B_QUORUM_ROWS, L1bSpec},
};
use air::Field;
use core::cell::RefCell;
use pq_field::Fp;
use stark_core::{Error, Frame, Result};

pub(crate) fn evaluate_parent<const M: usize, F: Field>(f: &Frame<'_, F>, mut emit: impl FnMut(F)) {
    let c = f.current;
    let fixed = &c[L1B_MAIN..L1B_AUX_START];
    let end = fixed[CONTROL + END];
    let [first, last] = boundaries::<M, L1bSpec, _>(f);
    let v = &c[130..136];
    emit(end * (c[L1B_AUX_START + 6] - f.public_eval));
    for (i, &word) in v.iter().enumerate() {
        let carry = c[177 + i];
        emit(first * carry);
        emit(f.next[27 + i] - carry - end * (word - carry) + last * word);
    }
    for (i, &word) in v.iter().enumerate() {
        emit(fixed[56] * (word - c[177 + i]));
    }
    for (i, &word) in v.iter().enumerate() {
        let index = if i == 0 { c[174] } else { F::default() };
        emit(fixed[57] * (word - index));
    }
    let range = fixed[58];
    let mut byte = F::default();
    for (i, &bit) in c[..8].iter().enumerate() {
        emit(range * bit * (bit - F::lift(Fp::ONE)));
        byte = byte + F::lift(fp(1 << i)) * bit;
    }
    emit(range * (v[0] - byte));
    for &word in &v[1..] {
        emit(range * word);
    }
}

#[derive(Clone, Copy)]
pub(crate) enum Bytes {
    Policy,
    Previous,
    Minimum,
    Difference,
    Slack,
}

#[derive(Clone, Copy)]
pub(crate) enum ParentPort {
    Outer(usize),
    Carry,
    Index,
    Flags,
    Inverses,
    Byte(Bytes, usize),
    Count,
    CapacitySlack,
    CanonicalInverses(Bytes),
    Borrows(bool),
    End,
}

impl ParentPort {
    pub fn selector(self) -> Option<usize> {
        match self {
            Self::Outer(_) => Some(0),
            Self::Carry => Some(1),
            Self::Index => Some(2),
            Self::Byte(..) | Self::Count | Self::CapacitySlack => Some(3),
            _ => None,
        }
    }

    pub fn is_range8(self) -> bool {
        self.selector() == Some(3)
    }
}

pub(super) fn compile<const M: usize>(
    program: &mut Program,
    steps: &mut [Step],
    input: &Inputs,
) -> Result<usize> {
    let arena = RefCell::new(program);
    let mut relation = Relation {
        arena: &arena,
        ports: Vec::new(),
        period: L1B_PERIOD,
        start: L1B_QUORUM_ROWS.start,
    };
    compile_fold::<M>(&mut relation, &input.public);
    let end_row = L1B_PERIOD - 1;
    let end = relation.start + relation.ports.len();
    if end > end_row {
        return Err(Error::Parameters);
    }
    for (step, source) in steps[relation.start..end].iter_mut().zip(relation.ports) {
        step.quorum = Some(source);
        step.set(ABS);
    }
    steps[end_row].quorum = Some(Port::Parent(ParentPort::End));
    steps[end_row].set(ABS);
    Ok(end)
}

fn compile_fold<'a, const M: usize>(r: &mut Relation<'a>, child: &[usize]) {
    use ParentPort::*;
    let blocks: [[Reg<'a>; 6]; 3] = core::array::from_fn(|i| r.read(Port::Parent(Outer(i))));
    for (i, outer) in blocks.into_iter().enumerate() {
        r.same(outer, core::array::from_fn(|j| r.word(child, 6 * i + j)));
    }
    // The pinned L1a verifier checks the other policy fields and both endpoints.
    let policy = bytes::<32>(r, Bytes::Policy);
    r.bind_w32(blocks[2], &policy);
    r.eq(policy[3], constant((4 * M) as u64));
    compile_carry::<M>(r, child, policy[1], big_endian(&policy[8..12]));
    r.eq(r.word(child, 28), constant(0));
    r.eq(r.word(child, 29), constant(0));
}

fn compile_carry<'a, const M: usize>(
    r: &mut Relation<'a>,
    child: &[usize],
    mode: Reg<'a>,
    threshold: Reg<'a>,
) {
    use ParentPort::*;
    let zero = constant(0);
    let one = constant(1);
    let [packed, weight, a, b, c, d] = r.read(Port::Parent(Carry));
    let previous = [a, b, c, d];
    let [index] = r.read(Port::Parent(Index));
    let [count] = r.read(Port::Parent(Count));
    let [closed, nonempty, full, has_previous, final_slot] = r.read(Port::Parent(Flags));
    let [group_inv, full_inv, count_inv, index_inv, final_count_inv] =
        r.read(Port::Parent(Inverses));
    let group_count = r.word(child, 18);
    let group_weight = r.word(child, 19);
    let minimum: [Reg<'a>; 4] = core::array::from_fn(|i| r.word(child, 20 + i));
    let maximum: [Reg<'a>; 4] = core::array::from_fn(|i| r.word(child, 24 + i));
    let group_slack = group_count - constant(4);
    r.eq(
        group_count
            * (group_count - one)
            * (group_count - constant(2))
            * (group_count - constant(3))
            * group_slack,
        zero,
    );
    r.boolean(closed);
    r.eq(packed, count + constant(256) * closed);
    r.eq(closed * nonempty, zero);
    // Each flag is uniquely determined by the value's zero test.
    for (value, inverse, is_zero) in [
        (group_count, group_inv, one - nonempty),
        (group_slack, full_inv, full),
        (count, count_inv, one - has_previous),
        (index - constant((M - 1) as u64), index_inv, final_slot),
    ] {
        r.eq(value * is_zero, zero);
        r.eq(value * inverse, one - is_zero);
    }

    let a = checked_id(r, Bytes::Previous, previous);
    let b = checked_id(r, Bytes::Minimum, minimum);
    let difference = bytes::<32>(r, Bytes::Difference);
    let low: [Reg<'a>; 6] = r.read(Port::Parent(Borrows(false)));
    let high: [Reg<'a>; 2] = r.read(Port::Parent(Borrows(true)));
    r.compare_limbs(
        has_previous * nonempty,
        a,
        b,
        &difference,
        low.into_iter().chain(high),
    );

    let next_count = count + group_count;
    let next_weight = weight + group_weight;
    let next_closed = one - full + closed * full;
    let end = r.words::<6>(&[
        port(L1B_PERIOD, L1B_PERIOD - 1, 0),
        port(L1B_PERIOD, L1B_PERIOD - 1, 1),
    ]);
    r.eq(end[0], next_count + constant(256) * next_closed);
    r.eq(end[1], next_weight);
    for i in 0..4 {
        r.eq(
            end[2 + i],
            previous[i] + nonempty * (maximum[i] - previous[i]),
        );
    }
    let [capacity_slack] = r.read(Port::Parent(CapacitySlack));
    r.eq(next_count + capacity_slack, constant((4 * M) as u64));
    r.eq(final_slot * (next_count * final_count_inv - one), zero);
    let slack = bytes::<5>(r, Bytes::Slack);
    let checked = little_endian(&slack[..4]) + constant(1 << 31) * slack[4];
    let achieved = next_count + mode * (next_weight - next_count);
    r.eq(final_slot * (achieved - threshold - checked), zero);
}

fn bytes<'a, const N: usize>(r: &mut Relation<'a>, source: Bytes) -> [Reg<'a>; N] {
    core::array::from_fn(|i| r.read::<1>(Port::Parent(ParentPort::Byte(source, i)))[0])
}

fn checked_id<'a>(r: &mut Relation<'a>, source: Bytes, expected: [Reg<'a>; 4]) -> [Reg<'a>; 8] {
    let bytes = bytes::<32>(r, source);
    let limbs = core::array::from_fn(|i| big_endian(&bytes[(7 - i) * 4..(8 - i) * 4]));
    let inverses = r.read(Port::Parent(ParentPort::CanonicalInverses(source)));
    let (id, limbs) = r.canonical_limbs(limbs, inverses);
    r.same(id, expected);
    limbs
}

#[derive(Clone, Copy, Default)]
pub(crate) struct Carry {
    count: u16,
    closed: bool,
    weight: Fp,
    last: Hash,
}

impl Carry {
    pub fn words(self) -> [Fp; 6] {
        let [a, b, c, d] = self.last;
        [
            fp(u64::from(self.count) + 256 * u64::from(self.closed)),
            self.weight,
            a,
            b,
            c,
            d,
        ]
    }
}

pub(crate) struct ParentValues {
    public: [Fp; 18],
    policy: Word,
    index: usize,
    summary: GroupSummary,
    carry: Carry,
    next: Carry,
    capacity_slack: u16,
    final_slot: bool,
    difference: [u8; 32],
    borrows: [Fp; 8],
    slack: u64,
}

impl ParentValues {
    pub fn new<const M: usize>(
        statement: &Statement,
        index: usize,
        summary: GroupSummary,
        carry: Carry,
    ) -> Result<Self> {
        let mut difference = [0; 32];
        let mut borrow = 1;
        let previous = encode_hash(carry.last);
        let minimum = encode_hash(summary.min);
        let borrows = core::array::from_fn(|i| {
            let j = (7 - i) * 4;
            let a = u32::from_be_bytes(previous[j..j + 4].try_into().unwrap());
            let b = u32::from_be_bytes(minimum[j..j + 4].try_into().unwrap());
            let d = i64::from(b) - i64::from(a) - borrow;
            difference[4 * i..4 * i + 4].copy_from_slice(&(d as u32).to_le_bytes());
            borrow = i64::from(d < 0);
            fp(borrow as u64)
        });
        let weight = Fp::from_canonical_checked(summary.weight).ok_or(Error::Shape)?;
        let next = Carry {
            count: carry.count + u16::from(summary.count),
            closed: carry.closed || summary.count != 4,
            weight: carry.weight + weight,
            last: if summary.count == 0 {
                carry.last
            } else {
                summary.max
            },
        };
        let final_slot = index + 1 == M;
        let policy = statement.policy_word;
        let achieved = if policy[1] == 1 {
            next.weight.as_u64()
        } else {
            u64::from(next.count)
        };
        let threshold = u32::from_be_bytes(policy[8..12].try_into().unwrap());
        Ok(Self {
            public: statement.words(),
            policy,
            index,
            summary,
            carry,
            next,
            capacity_slack: ((4 * M) as u16).wrapping_sub(next.count),
            final_slot,
            difference,
            borrows,
            slack: if final_slot {
                achieved.wrapping_sub(u64::from(threshold))
            } else {
                0
            },
        })
    }

    pub fn end(&self) -> Carry {
        self.next
    }

    pub fn port(&self, port: ParentPort) -> [Fp; 6] {
        use ParentPort::*;
        let inv = |x: Fp| x.inv().unwrap_or_default();
        let count = fp(u64::from(self.carry.count));
        let group = fp(u64::from(self.summary.count));
        let index = fp(self.index as u64);
        match port {
            Outer(i) => self.public[i * 6..i * 6 + 6].try_into().unwrap(),
            Carry => self.carry.words(),
            Index => pad([index]),
            Count => pad([count]),
            CapacitySlack => pad([fp(u64::from(self.capacity_slack as u8))]),
            Flags => pad([
                fp(self.carry.closed as u64),
                fp((group != Fp::ZERO) as u64),
                fp((self.summary.count == 4) as u64),
                fp((count != Fp::ZERO) as u64),
                fp(self.final_slot as u64),
            ]),
            Inverses => pad([
                inv(group),
                inv(group - fp(4)),
                inv(count),
                inv(index - fp(u64::from(self.policy[3]) / 4) + Fp::ONE),
                inv(fp(u64::from(self.next.count))),
            ]),
            Byte(source, i) => {
                let byte = match source {
                    Bytes::Policy => u64::from(self.policy[i]),
                    Bytes::Previous | Bytes::Minimum => u64::from(self.id_bytes(source)[i]),
                    Bytes::Difference => u64::from(self.difference[i]),
                    Bytes::Slack if i == 4 => (self.slack >> 32) * 2,
                    Bytes::Slack => u64::from(self.slack.to_le_bytes()[i]),
                };
                pad([fp(byte)])
            }
            CanonicalInverses(source) => {
                let bytes = self.id_bytes(source);
                pad(core::array::from_fn::<_, 4, _>(|i| {
                    let hi = u32::from_be_bytes(bytes[8 * i..8 * i + 4].try_into().unwrap());
                    inv(Fp::from(u32::MAX - hi))
                }))
            }
            Borrows(false) => self.borrows[..6].try_into().unwrap(),
            Borrows(true) => pad([self.borrows[6], self.borrows[7]]),
            End => self.next.words(),
        }
    }

    fn id_bytes(&self, source: Bytes) -> Word {
        encode_hash(match source {
            Bytes::Previous => self.carry.last,
            Bytes::Minimum => self.summary.min,
            _ => unreachable!(),
        })
    }
}

fn pad<const N: usize>(value: [Fp; N]) -> [Fp; 6] {
    let mut row = [Fp::ZERO; 6];
    row[..N].copy_from_slice(&value);
    row
}
