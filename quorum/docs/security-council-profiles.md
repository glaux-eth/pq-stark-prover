# L2 Security Council and Safe/Zodiac shadow profiles

**Unaudited research prototype. Do not use it to authorize real funds.**

Council names illustrate threshold scenarios. They imply no deployment,
endorsement or verification of current rosters.

## Policy words

Each [version-one policy](../PROFILE.md#statement-and-policy) counts unit-weight
approvals (mode 0) at epoch 1. Capacity limits counted approvals. The roster
can hold up to 128 members.

| Profile | Threshold | Capacity | Policy word (32 bytes, big-endian) |
| --- | --- | ---: | --- |
| Arbitrum Security Council | 9-of-12 | 16 | `0x0100071000000000000000090000000000000001000000000000000000000000` |
| Optimism Superchain Security Council | 10-of-13 | 16 | `0x01000710000000000000000a0000000000000001000000000000000000000000` |
| Base Security Council | 8-of-11 | 16 | `0x0100071000000000000000080000000000000001000000000000000000000000` |
| Safe / Zodiac Large Council | 16-of-21 | 64 | `0x0100074000000000000000100000000000000001000000000000000000000000` |
| Large Committee Stress | 20-of-32 | 64 | `0x0100074000000000000000140000000000000001000000000000000000000000` |
| Large Committee Stress | 100-of-100 | 128 | `0x0100078000000000000000640000000000000001000000000000000000000000` |

## Modeled transactions

**All transaction figures are modeled from the measured C=16 fixture with two active approvals and the raw signature inputs.**

The v0.5.0 blinded [controller measurement](../README.md#measured-evm-gas-and-transaction-size)
supplies 103,993 B on the wire, 104,388 B of ABI calldata and 3,799,068 execution gas,
including verification and the target call. The estimates hold these values fixed.
Proof length, capacity and target execution can change actual costs.

Raw calls carry exactly the threshold number of signatures. They exclude keys,
ABI overhead and application logic. The [benchmark](../scripts/bench_quorum_comparison.py)
supplies the SHA2 and leanSPHINCS inputs. The [leanSPHINCS draft, EIPs#12932](https://github.com/ethereum/EIPs/pull/12932)
uses `SCHEME_ID = 0x02`, a 40 B public key, a 40 B signing hash and a 6,772 B
signature. Only the signature contributes to raw calldata. The [EIP-8562 draft](https://github.com/ethereum/EIPs/pull/12945/files)
supplies the SHAKE signature size and proposed verifier price. The comparison
omits proof framing and uses the same Type 2 envelope for every row.

| Raw scheme | Bytes per signature | Execution gas per signature |
| --- | ---: | ---: |
| SLH-DSA-SHA2-128s | 7,856 | 856,821 |
| leanSPHINCS 0x02 | 6,772 | 91,330 |
| EIP-8562 SLH-DSA-SHAKE-256s | 29,792 | 215,700 |

With all calldata bytes priced as nonzero and no refund, total gas is
`21,000 + max(16 × bytes + execution gas, 40 × bytes)`.
The second term enforces the EIP-7623 floor. EIP-7825 passes at or below
16,777,216 gas. The 128 KiB gossip check allows up to
131,072 B including the signed RLP envelope.
Passing both checks alone does not establish transaction validity or relay.

Signed Type 2 transaction with chain ID 1, nonce 0, priority fee 1 gwei, fee cap 2 gwei, gas limit 16,777,216, a 20-byte recipient, zero value, an empty access list and two 32-byte signature scalars.

| Threshold | Model | Calldata (B) | Signed tx (B) | Fits 128 KiB | EIP-7623 floor | Total gas | Fits EIP-7825 |
| --- | --- | ---: | ---: | --- | ---: | ---: | --- |
| 9-of-12 | Quorum execute | 104,388 | 104,504 | yes | 4,196,520 | 5,490,276 | yes |
| 9-of-12 | SLH-DSA-SHA2-128s | 70,704 | 70,820 | yes | 2,849,160 | 8,863,653 | yes |
| 9-of-12 | leanSPHINCS 0x02 | 60,948 | 61,062 | yes | 2,458,920 | 2,458,920 | yes |
| 9-of-12 | EIP-8562 SLH-DSA-SHAKE-256s | 268,128 | 268,244 | no | 10,746,120 | 10,746,120 | yes |
| 10-of-13 | Quorum execute | 104,388 | 104,504 | yes | 4,196,520 | 5,490,276 | yes |
| 10-of-13 | SLH-DSA-SHA2-128s | 78,560 | 78,676 | yes | 3,163,400 | 9,846,170 | yes |
| 10-of-13 | leanSPHINCS 0x02 | 67,720 | 67,836 | yes | 2,729,800 | 2,729,800 | yes |
| 10-of-13 | EIP-8562 SLH-DSA-SHAKE-256s | 297,920 | 298,036 | no | 11,937,800 | 11,937,800 | yes |
| 8-of-11 | Quorum execute | 104,388 | 104,504 | yes | 4,196,520 | 5,490,276 | yes |
| 8-of-11 | SLH-DSA-SHA2-128s | 62,848 | 62,962 | yes | 2,534,920 | 7,881,136 | yes |
| 8-of-11 | leanSPHINCS 0x02 | 54,176 | 54,290 | yes | 2,188,040 | 2,188,040 | yes |
| 8-of-11 | EIP-8562 SLH-DSA-SHAKE-256s | 238,336 | 238,452 | no | 9,554,440 | 9,554,440 | yes |
| 16-of-21 | Quorum execute | 104,388 | 104,504 | yes | 4,196,520 | 5,490,276 | yes |
| 16-of-21 | SLH-DSA-SHA2-128s | 125,696 | 125,812 | yes | 5,048,840 | 15,741,272 | yes |
| 16-of-21 | leanSPHINCS 0x02 | 108,352 | 108,468 | yes | 4,355,080 | 4,355,080 | yes |
| 16-of-21 | EIP-8562 SLH-DSA-SHAKE-256s | 476,672 | 476,788 | no | 19,087,880 | 19,087,880 | no |
| 20-of-32 | Quorum execute | 104,388 | 104,504 | yes | 4,196,520 | 5,490,276 | yes |
| 20-of-32 | SLH-DSA-SHA2-128s | 157,120 | 157,236 | no | 6,305,800 | 19,671,340 | no |
| 20-of-32 | leanSPHINCS 0x02 | 135,440 | 135,556 | no | 5,438,600 | 5,438,600 | yes |
| 20-of-32 | EIP-8562 SLH-DSA-SHAKE-256s | 595,840 | 595,956 | no | 23,854,600 | 23,854,600 | no |
| 100-of-100 | Quorum execute | 104,388 | 104,504 | yes | 4,196,520 | 5,490,276 | yes |
| 100-of-100 | SLH-DSA-SHA2-128s | 785,600 | 785,716 | no | 31,445,000 | 98,272,700 | no |
| 100-of-100 | leanSPHINCS 0x02 | 677,200 | 677,316 | no | 27,109,000 | 27,109,000 | no |
| 100-of-100 | EIP-8562 SLH-DSA-SHAKE-256s | 2,979,200 | 2,979,316 | no | 119,189,000 | 119,189,000 | no |

## Reproduce

Run from the repository root with Python 3.10 or later using only the standard library.

```sh
python3 -B quorum/scripts/gen_council_fixtures.py --check
python3 -B quorum/scripts/gen_council_fixtures.py --output-json security-council-profiles.json
python3 -B quorum/scripts/gen_council_fixtures.py --output-md quorum/docs/security-council-profiles.md
```
