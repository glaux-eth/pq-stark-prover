# Cryptographic Security Analysis (Proof Sketches)

This document states the exact cryptographic constructions, proof sketches, recursive soundness composition bounds, quantum random oracle model (QROM) limitations, and post-quantum migration parameters for `pq-stark-prover` v2 (`P2SPX-C-GL8-128s` aggregated through the three-layer `L0 -> L1 -> L2` STARK pipeline).

> **Scope and Historical Note.** This document was written for the `v2` (`P2SPX-C-GL8-128s`, `SCHEME_ID = 3`) three-layer recursive STARK (`SigAir -> RecAir -> WrapAir`). Standard NIST `SLH-DSA-SHA2-128s` (`SCHEME_ID = 1`) four-layer aggregation shipped later in `v0.3.0`/`v0.3.1` (see [`docs/evidence-v3.md`](evidence-v3.md)), and the experimental `leanSPHINCS` workspace now implements 40 B keys and 6,772 B signatures (see [`lean-sphincs/README.md`](../lean-sphincs/README.md)). All constructions remain experimental and unaudited; the proof sketches and bounds below hold conditional on the stated ideal-permutation, random-oracle, and algebraic assumptions, and assume bug-free implementation of the Rust prover and Solidity verifiers. Use test keys only; do not protect real funds prior to external cryptanalytic review.

---

## 1. Formal Security Analysis of `P2SPX-C-GL8-128s` and the Poseidon2 Hash Primitives

### 1.1 Exact Field and Permutation Specifications

All arithmetic operates over the Goldilocks prime field $\mathbb{F}_p$ ([`crates/pq-field/src/lib.rs`](../crates/pq-field/src/lib.rs)) and its degree-3 extension $\mathbb{F}_{p^3}$ ([`crates/pq-field/src/fp3.rs`](../crates/pq-field/src/fp3.rs)):

$$P = 2^{64} - 2^{32} + 1 = \texttt{0xffffffff00000001}, \qquad \mathbb{F}_{p^3} = \mathbb{F}_p[u]/(u^3 - 2).$$

Because $P - 1 = 2^{32}(2^{32} - 1) = 2^{32} \cdot 3 \cdot 5 \cdot 17 \cdot 257 \cdot 65537$, $\gcd(7, P - 1) = 1$ and $2^{(P-1)/3} = \texttt{0xffffffff} \neq 1 \pmod P$. Consequently, $S(x) = x^7$ is a bijection on $\mathbb{F}_p$ with inverse exponent $d^{-1} = 7^{-1} \bmod (P - 1) = 10{,}540{,}996{,}611{,}094{,}048{,}183$ ($\approx \frac{4}{7} P$), and $u^3 - 2$ is irreducible over $\mathbb{F}_p$ ($|\mathbb{F}_{p^3}| = P^3 \approx 2^{192}(1 - 3 \cdot 2^{-32})$).

The workspace instantiates **two distinct Goldilocks Poseidon2 permutations** with unmodified round constants and diagonal vectors from `Plonky3@4faefa94` (`goldilocks/src/poseidon2.rs`), separating the inner signature hash from the outer STARK commitment hash:

| Primitive | Source | Width $t$ | Rounds $(R_F, R_P)$ | Output Digest | Mode & Padding | Role in Protocol |
| --- | --- | ---: | ---: | --- | --- | --- |
| `Poseidon2-GL8` ($P_8$) | [`poseidon2.rs`](../crates/pq-hash/src/poseidon2.rs) | $8$ | $(8, 22)$ ($4 + 22 + 4$) | $\mathbb{F}_p^2$ ($16\text{ B} \approx 128\text{ b}$) | Fixed $4\text{-Fp}$ prefix $(S \| A)$; fixed-length additive sponge ($r = 4, c = 4$) | Tweakable hashes $\mathbf{F}, \mathbf{H}, \mathbf{T}_{13}, \mathbf{T}_{32}, \mathbf{H}_{\text{msg}}$ inside `P2SPX-C-GL8-128s` |
| `Poseidon2-W12` ($P_{12}$) | [`poseidon2_w12.rs`](../crates/pq-hash/src/poseidon2_w12.rs) | $12$ | $(8, 22)$ ($4 + 22 + 4$) | $\mathbb{F}_p^6$ ($48\text{ B} \approx 384\text{ b}$) | Davies-Meyer feed-forward ($2\text{-to-}1$); `10*` sponge ($r = 6, c = 6$) | `L0` & `L1` STARK Merkle commitments; `L0` Fiat-Shamir chained sponge transcript |
| `K384` | [`k384.rs`](../crates/pq-hash/src/k384.rs) | — | Two Keccak-256 calls (`0x80 \|\| tag`, `0x81 \|\| tag`) | $\{0,1\}^{384}$ ($48\text{ B} = 384\text{ b}$, `32 B \|\| 16 B`) | Domain-separated Twin Keccak-256 (`0x80 \|\| tag`, `0x81 \|\| tag`) | `L1` Fiat-Shamir transcript; `L1 -> L2` state binding; `L2` Merkle commitments & Fiat-Shamir |

Both $P_8$ and $P_{12}$ apply an initial external linear layer $M_{\mathcal{E}}$, $R_f = 4$ initial external rounds (constant addition, $x \mapsto x^7$ on all $t$ lanes, $M_{\mathcal{E}}$), $R_P = 22$ internal partial rounds (constant addition and $x \mapsto x^7$ on lane $0$ only, followed by $M_{\mathcal{I}} = \mathbf{1}\mathbf{1}^\top + \operatorname{diag}(D_t)$), and $R_f = 4$ final external rounds ($R_F + R_P = 30$ rounds). Here $M_{\mathcal{E}, 8} = \operatorname{circ}(2 M_4, M_4)$ and $M_{\mathcal{E}, 12} = \operatorname{circ}(2 M_4, M_4, M_4)$ with $M_4 = \operatorname{circ}(2, 3, 1, 1)$.

#### Why `Poseidon2-W12` Uses Davies-Meyer Feed-Forward and `10*` Padding While `P8` Uses Prefix Capacity

1. **`Poseidon2-W12` (`384`-bit STARK commitment and inner transcript hash)**:
   - **Merkle compression (`compress_p2w12`)**: Given left and right children $L, R \in \mathbb{F}_p^6$, all $12$ input lanes of $P_{12}$ are occupied by $(L \| R)$ with zero fixed capacity lanes. Bare truncation $\operatorname{first}_6(P_{12}(L \| R))$ would admit trivial $O(1)$ preimages by choosing arbitrary completion lanes $Y \in \mathbb{F}_p^6$ and evaluating $P_{12}^{-1}(D \| Y)$. `compress_p2w12` therefore enforces **Davies-Meyer feed-forward** over $\mathbb{F}_p^6$:
     $$\operatorname{DM}_{12}(L, R) = \operatorname{first}_6\!\big(P_{12}(L \| R)\big) + L \pmod P.$$
   - **Sponge (`Poseidon2W12Sponge`)**: Rate $r = 6$, capacity $c = 6$ ($P^6 \approx 2^{384}$), initialized to $\text{state} = (0^6, \tau, 0^5)$ with explicit domain tag $\tau \in \{1, \dots, 9, 11, 12\}$ ($\tau = 1$ for Merkle leaves; $\tau \in \{2, \dots, 9, 11, 12\}$ for typed chained-sponge transcript steps, while `valid_nonce` uses a raw single permutation with lane `6` set to `10`). Absorption adds $6$-element blocks into lanes $0..6$ and permutes whenever the rate fills (`pos == 6`); finalization adds $1 \in \mathbb{F}_p$ at the current cursor `state[pos] += 1` (**`10*` padding**, forcing an extra permutation block whenever the input length is a multiple of $6$) and outputs `state[0..6]`. Because every STARK Merkle tree has statically fixed depth and leaf width enforced by `Key` and the AIR column constants ([`crates/stark-core/src/lib.rs`](../crates/stark-core/src/lib.rs)), leaf hashes (sponge $\tau = 1$, no feed-forward) and internal nodes ($\operatorname{DM}_{12}$, with $+L$ feed-forward) cannot suffer height-confusion or length-extension collisions.

2. **`Poseidon2-GL8` inside `P2SPX-C-GL8-128s` ([`crates/pq-sig/`](../crates/pq-sig/src/lib.rs), [`docs/scheme.md`](scheme.md))**:
   - **Parameters**: Node space $\mathcal{N} = \mathbb{F}_p^2$ ($16\text{ B}$, $|\mathcal{N}| = P^2 \approx 2^{128} - 2^{97}$); hypertree height $H = 63$, layers $D = 7$, subtree height $H' = 9$; checksum-free **WOTS+C** with base $W = 16$, $\ell = 32$ chains, target digit sum $S_{\text{target}} = 240$, counter $c \in \mathbb{F}_p$; **FORS+C** with $K = 14$ indices of $A = 12$ bits, last-tree constraint $\text{idx}_{13} = 0$ ($13$ transmitted trees); public key $33\text{ B}$ (`0xa2 || S || R`); signature $7{,}368\text{ B}$; deterministic constant verification budget of **$2{,}042$** $P_8$ calls.
   - **Injective Tweakable Addressing (`ADRS`)**: Every tweak $A = (A_0, A_1) \in \mathbb{F}_p^2$ packs non-overlapping bitfields into canonical field elements:
     $$A_0 = (\text{tag} \ll 56) \;\|\; (\text{layer} \ll 48) \;\|\; (\text{keypair} \ll 32) \;\|\; (\text{chain} \ll 16) \;\|\; \text{step} < 2^{60} < P, \qquad A_1 = \text{tree} < 2^{54} < P.$$
     Tags partition tweaked calls into pairwise-disjoint tweak values: $\text{tag} = 0$ with $\text{chain} \in [0, 31], \text{step} \in [0, 14]$ (WOTS chain steps) and reserved $\text{chain} = 65535, \text{step} = 0$ (WOTS+C digit hash); $\text{tag} = 1$ ($\mathbf{T}_{32}$ WOTS public-key compression); $\text{tag} = 2$ (hypertree internal nodes, $\text{height} \in [1, 9]$); $\text{tag} = 3$ (FORS leaves at $\text{height} = 0$ and internal nodes at $\text{height} \in [1, 12]$ via $(\text{height} \ll 12) \mid \text{index}$); $\text{tag} = 4$ ($\mathbf{T}_{13}$ FORS root compression); $\text{tag} = 5$ (WOTS secret PRF); $\text{tag} = 6$ (FORS secret PRF); and capacity $[7, 0, 0, 0]$ for $\mathbf{H}_{\text{msg}}$. Note that single-call $\mathbf{F}/\mathbf{H}$ place $(S \| A)$ in lanes `0..4`, whereas sponge modes $\mathbf{T}_\ell$ and $\mathbf{H}_{\text{msg}}$ place their capacity in lanes `4..8`; cross-mode separation relies on treating $P_8$ as an ideal permutation (so colliding a rate-lane input with a capacity-lane prefix requires hitting $4$ fixed lanes, probability $\le P^{-4}$ per query).
   - **Tweakable Hash Family**: With public seed $S \in \mathbb{F}_p^2$:
     $$\mathbf{F}(S, A, X) = \operatorname{first}_2\!\big(P_8(S \| A \| X \| 0^2)\big), \qquad \mathbf{H}(S, A, X, Y) = \operatorname{first}_2\!\big(P_8(S \| A \| X \| Y)\big).$$
     Here $(S \| A) \in \mathbb{F}_p^4$ fixes four input lanes ($\approx 256$ bits). An adversary attempting to invert $\mathbf{F}(S, A, \cdot)$ or $\mathbf{H}(S, A, \cdot)$ via $P_8^{-1}(D \| Y)$ for $Y \in \mathbb{F}_p^6$ hits the required prefix $(S \| A)$ with probability $P^{-4} \approx 2^{-256}$ per backward permutation query (and $P^{-6} \approx 2^{-384}$ for $\mathbf{F}$ due to the trailing $0^2$). Thus the $4$-element prefix $(S \| A)$ provides $256$-bit capacity against $P_8^{-1}$ without feed-forward.
   - **Multi-Block Sponges ($\mathbf{T}_\ell$ and $\mathbf{H}_{\text{msg}}$)**: Both use $P_8$ in additive sponge mode with rate $r = 4$ and capacity $c = 4$ ($P^4 \approx 2^{256}$). $\mathbf{T}_{32}$ ($\text{tag} = 1$, $64$ elements $= 16$ blocks) and $\mathbf{T}_{13}$ ($\text{tag} = 4$, $26$ elements zero-padded to $28$ elements $= 7$ blocks) initialize capacity to $(S \| A)$ and output $\operatorname{first}_2$; because $\text{tag} \in \{1, 4\}$ uniquely fixes the exact input element count ($64$ vs $26$), omitting a `10*` block is injective within each domain. $\mathbf{H}_{\text{msg}}$ initializes capacity to $(7, 0, 0, 0)$ (disjoint from $\mathbf{T}_\ell$, where $A_0 \ge 2^{56} \neq 0$), absorbs $(r \| S \| R \| m_0 \dots m_7 \| 0^2)$ ($16$ elements $= 4$ blocks), reduces four output lanes modulo $2^{60}$ ($240$ bits total), and consumes $231$ bits (`168` FORS + `54` tree + `9` leaf; `crates/pq-sig/src/tree.rs:10-17`). Because $P = 16 \cdot 2^{60} - 2^{32} + 1$, reducing a uniform $\mathbb{F}_p$ element modulo $2^{60}$ induces statistical distance $< 2^{-32}$ per lane ($< 2^{-29.47}$ bits of min-entropy loss across all four lanes).

---

### 1.2 Game-Hopping EUF-CMA Proof Sketch

We follow the SPHINCS+ / NIST FIPS 205 reduction framework (Bernstein et al., CCS 2019; Hülsing, Rijneveld, Song, PKC 2016; with the WOTS+ chain refinement of Hülsing and Kudinov, ASIACRYPT 2022) extended to checksum-free WOTS+C and FORS+C (Hülsing, Kudinov, Ronen, Yogev, *SPHINCS+C*, IEEE S&P 2023, ePrint 2022/778). Let $\mathcal{A}$ be a classical (or QROM) EUF-CMA adversary against `P2SPX-C-GL8-128s` making at most $q_s \le 2^{64}$ classical signing queries $M_1, \dots, M_{q_s} \in \{0,1\}^{256}$ and at most $q_h$ total hash/permutation oracle queries ($q_{\text{kec}}$ to Keccak-256 and $q_p$ to $P_8^{\pm 1}$). Let $W_i$ denote the event that $\mathcal{A}$ outputs a valid forgery $(M^*, \sigma^*)$ with $M^* \notin \{M_1, \dots, M_{q_s}\}$ in Game $G_i$.

#### Game $G_0$ (Real EUF-CMA Experiment)
The challenger samples master seed $B \leftarrow \{0,1\}^{256}$, expands $X = \text{SK.seed} \in \mathbb{F}_p^2$ (`domain = 0`) and $S = \text{PK.seed} \in \mathbb{F}_p^2$ (`domain = 1`) via canonical rejection sampling over $\operatorname{Keccak-256}(\text{domain} \| B \| \text{retry})$, computes top root $R$, gives $\text{pk} = (S, R)$ to $\mathcal{A}$, and answers signing queries deterministically using $r_j$ derived from $\operatorname{Keccak-256}(2 \| B \| M_j \| \text{attempt})$ conditioned on $\text{idx}_{13} = 0$. By definition, $\operatorname{Adv}^{\text{EUF-CMA}}_{\text{P2SPX-C-GL8-128s}}(\mathcal{A}) = \Pr[W_0]$.

#### Game $G_1$ (Master-Seed Expansion and Secret-Key Tweakable PRF Replacement)
1. **Sub-hop $G_{0.5}$**: Replace the master-seed Keccak-256 derivations keyed by $B \in \{0,1\}^{256}$ with uniform independent $(X, S) \leftarrow (\mathbb{F}_p^2)^2$ and an independent random function $\mathcal{R}(M, \text{attempt}) \in \mathbb{F}_p^2$ for signing randomizer candidates. Because $B$ is never exposed and has $256$ bits of uniform entropy:
   $$|\Pr[W_{0.5}] - \Pr[W_0]| \le \operatorname{Adv}^{\text{PRF}}_{\text{Keccak-256}}(\mathcal{B}_0).$$
2. **Sub-hop $G_1$**: Replace every secret-leaf derivation $\mathbf{F}(S, A, X)$ under $\text{tag} \in \{5, 6\}$ (`wots_prf`, `fors_prf`) with a truly uniform random node $\mathsf{sk}(A) \leftarrow \mathbb{F}_p^2$ sampled lazily per distinct address $A$. Since $X \in \mathbb{F}_p^2$ is never input to any primitive outside $\text{tag} \in \{5, 6\}$:
   $$|\Pr[W_1] - \Pr[W_{0.5}]| \le \operatorname{Adv}^{\text{PRF}}_{\mathbf{F}}(\mathcal{B}_1).$$
   In the Ideal Permutation Model (IPM) for $P_8$, forward queries hit $X \in \mathbb{F}_p^2$ with probability $1/P^2$ per query, while backward queries $P_8^{-1}(y)$ land on $(S \| A_{\text{tag}\in\{5,6\}} \| X \| 0^2)$ with probability $\le P^{-6} \approx 2^{-384}$. Hence $\operatorname{Adv}^{\text{PRF}}_{\mathbf{F}, \text{classic}}(q_p) \le q_p / P^2 \approx q_p / 2^{128}$, and the corresponding quantum Grover target is $\sim 8(q_p + 1)^2 / P^2 \approx 8 q_p^2 / 2^{128}$ *(heuristic; no proven QIPM bound with inverse access exists for this construction)*.

#### Game $G_2$ (FORS+C Interleaved Target Subset Resilience — `ITSR`)
Let $(r^*, \text{fors\_sk}^*, \text{fors\_auth}^*, \text{layers}^*)$ be $\mathcal{A}$'s forgery on $M^* \notin \{M_1, \dots, M_{q_s}\}$, and let
$$(\text{idx}^*_0, \dots, \text{idx}^*_{12}, \text{idx}^*_{13}, \text{tree}^*, \text{leaf}^*) = \mathbf{H}_{\text{msg}}(r^*, S, R, M^*).$$
Verification rejects unless $\text{idx}^*_{13} = 0$. Let $I^* = (\text{tree}^*, \text{leaf}^*) \in \{0, \dots, 2^{63} - 1\}$ ($54 + 9 = 63 = H$ bits) denote the selected bottom-layer instance, and let $\mathcal{S}(I^*, i) = \{\text{idx}_{j, i} : j \in [1, q_s],\, I_j = I^*\}$ be the set of FORS leaf indices revealed in tree $i \in [0, 12]$ at bottom instance $I^*$ across all $q_s$ signing queries. Define the **FORS+C subset-cover (`ITSR`) failure event**:
$$\mathsf{E}_{\text{ITSR}} \;:\; \text{idx}^*_{13} = 0 \;\land\; \forall i \in \{0, \dots, 12\},\; \text{idx}^*_i \in \mathcal{S}(I^*, i).$$
Abort in $G_2$ if $\mathsf{E}_{\text{ITSR}}$ holds, so $|\Pr[W_2] - \Pr[W_1]| \le \Pr[\mathsf{E}_{\text{ITSR}}] = \operatorname{Adv}^{\text{ITSR}}_{\mathbf{H}_{\text{msg}}}(\mathcal{B}_2)$.

Because $M^* \notin \{M_1, \dots, M_{q_s}\}$, the 4-block $\mathbf{H}_{\text{msg}}$ input $(r^* \| S \| R \| M^*)$ is distinct from every signing query input $(r_j \| S \| R \| M_j)$ regardless of whether $r^*$ repeats a prior $r_j$. Modeling $\mathbf{H}_{\text{msg}}$ via sponge indifferentiability on capacity $c = 4\,\text{Fp} \approx 256$ bits, conditioned on $\Gamma_{I^*} = \gamma$ signing queries landing on $I^*$ ($\Gamma_{I^*} \sim \operatorname{Bin}(q_s, 2^{-63})$, up to the $< 2^{-29.47}$-bit modular bias of $y_k \bmod 2^{60}$), a single fresh $\mathbf{H}_{\text{msg}}$ query triggers $\mathsf{E}_{\text{ITSR}}$ with probability:
$$p_{\text{ITSR}}(q_s) = \sum_{\gamma = 1}^{q_s} \binom{q_s}{\gamma} 2^{-63\gamma} (1 - 2^{-63})^{q_s - \gamma} \cdot 2^{-12} \Big(1 - (1 - 2^{-12})^\gamma\Big)^{13} \le 2^{-168} \, \mathbb{E}[\Gamma_{I^*}^{13}].$$
Notice how FORS+C enforces $\Pr[\text{idx}^*_{13} = 0] = 2^{-12}$ unconditionally (independent of $\gamma$), saving a factor of $\sim \mathbb{E}[\Gamma^{14}]/\mathbb{E}[\Gamma^{13}]$ over 14-tree unforced FORS while omitting the 14th authentication path:
- At the **NIST maximum $q_s = 2^{64}$** ($\mu = q_s / 2^{63} = 2$), the Touchard moment is $\mathbb{E}[\Gamma^{13}] \approx T_{13}(2) \approx 2.327 \times 10^9 \approx 2^{31.12}$, giving $p_{\text{ITSR}}(2^{64}) \le \mathbf{2^{-136.88}}$ per $\mathbf{H}_{\text{msg}}$ evaluation ($\sqrt{1/p_{\text{ITSR}}} \approx 2^{68.44}$ quantum Grover queries).
- At a **smart-account operational lifetime budget $q_s \le 2^{20}$** ($\mu = 2^{-43}$), the $\gamma = 1$ term dominates and $p_{\text{ITSR}}(2^{20}) \approx 2^{-43} \cdot 2^{-168} = \mathbf{2^{-211}}$.

Including sponge indifferentiability of $\mathbf{H}_{\text{msg}}$ ($4$ permutations per query over capacity $P^4 \approx 2^{256}$):
$$\operatorname{Adv}^{\text{ITSR}}_{\text{classic}}(q_p, q_s) \le q_p \cdot p_{\text{ITSR}}(q_s) + \frac{(q_p + 1)^2}{2 P^4}, \qquad \operatorname{Adv}^{\text{ITSR}}_{\text{quantum}}(q_p, q_s) \lesssim 8(q_p + 1)^2 \cdot p_{\text{ITSR}}(q_s) + \epsilon_{\text{q-sponge}}(q_p, P^4),$$
where the quantum term is heuristic (no proven QIPM sponge bound with inverse permutation access exists for this construction; see §2.4).

#### Game $G_3$ (FORS Unrevealed Leaf Preimage and Multi-Target Second Preimage)
In $G_2$, $\neg \mathsf{E}_{\text{ITSR}}$ guarantees at least one tree $i^* \in \{0, \dots, 12\}$ for which the leaf secret $\mathsf{sk}(A_{\text{fors\_prf}}(I^*, i^*, \text{idx}^*_{i^*}))$ was **never revealed** during signing. Let $R_{\text{FORS}}(I^*) = \mathbf{T}_{13}(S, A_{\text{fors\_roots}}(I^*), \text{root}_0, \dots, \text{root}_{12})$ be the unique honest FORS public key of bottom instance $I^*$, and let $R^*_{\text{FORS}}$ be the FORS root reconstructed from $\sigma^*$.

If $R^*_{\text{FORS}} = R_{\text{FORS}}(I^*)$, then tracing from $R_{\text{FORS}}(I^*)$ down tree $i^*$ to leaf $\text{idx}^*_{i^*}$ yields at least one of three events:
1. $(\text{root}^*_0, \dots, \text{root}^*_{12}) \neq (\text{root}_0, \dots, \text{root}_{12})$ with equal $\mathbf{T}_{13}$ output: a **distinct-tweak multi-target second preimage (`DM-SPR`)** on $\mathbf{T}_{13}$ under tweak $A_{\text{fors\_roots}}(I^*)$;
2. $\text{root}^*_{i^*} = \text{root}_{i^*}$, and at some height $h \in [1, 12]$ along the path to $\text{idx}^*_{i^*}$ the forgery's child pair differs from the honest tree's child pair: a **`DM-SPR` hit on $\mathbf{H}$** under tweak $A_{\text{fors}}(I^*, i^*, h, j)$;
3. $\text{leaf}^*_{i^*} = \text{leaf}_{i^*}$, i.e., $\mathbf{F}(S, A_{\text{fors}}(I^*, i^*, 0, \text{idx}^*_{i^*}), \text{sk}^*_{i^*}) = \mathbf{F}(S, A_{\text{fors}}(I^*, i^*, 0, \text{idx}^*_{i^*}), \text{sk}_{i^*})$: either a **`DM-SPR` hit on $\mathbf{F}$** (if $\text{sk}^*_{i^*} \neq \text{sk}_{i^*}$) or a **distinct-tweak multi-target one-wayness (`DM-OW`) inversion** of the uniform unrevealed secret $\text{sk}_{i^*} \in \mathbb{F}_p^2$ (if $\text{sk}^*_{i^*} = \text{sk}_{i^*}$).

Aborting whenever $R^*_{\text{FORS}} = R_{\text{FORS}}(I^*)$ therefore loses at most $\operatorname{Adv}^{\text{DM-SPR}}_{\mathbf{F}, \mathbf{H}, \mathbf{T}_{13}} + \operatorname{Adv}^{\text{DM-OW}}_{\mathbf{F}}$.

#### Game $G_4$ (XMSS Hypertree and Checksum-Free WOTS+C Reduction Across $D = 7$ Layers)
In $G_3$, every non-aborted forgery satisfies $M^*_0 = R^*_{\text{FORS}} \neq R_{\text{FORS}}(I^*) = M_0$ at the input to layer $0$, yet authenticates to the honest top root $R = M_7$ at the output of layer $6$. Hence there exists a minimal layer $\ell^* \in \{0, \dots, 6\}$ at which the forgery's WOTS+C input message differs from the honest child root ($M^*_{\ell^*} \neq M_{\ell^*}$), while the reconstructed layer-$\ell^*$ XMSS subtree root matches the honest layer-$\ell^*$ subtree root.

**Crucial One-Time WOTS+C Invariant**: In [`crates/pq-sig/src/lib.rs`](../crates/pq-sig/src/lib.rs), `Tree::fors` depends solely on $(\text{secret}, \text{layer} = 0, \text{tree}, \text{keypair})$ and never on the signed message $M_j$ or randomizer $r_j$. Even if multiple signing queries land on the same 63-bit bottom leaf $I$, the layer-$0$ WOTS+C keypair at $I$ always signs the **exact same node** $R_{\text{FORS}}(I)$ with the **exact same deterministic counter** $c_0$. Every WOTS+C keypair across all $7$ layers therefore signs **at most one message** over the entire key lifetime.

At the minimal diverging WOTS+C instance $A_{\ell^*}$, either a `DM-SPR` collision occurs in the $H' = 9$-level XMSS Merkle path ($\mathbf{H}$, $\text{tag} = 2$) or in WOTS+C public-key compression ($\mathbf{T}_{32}$, $\text{tag} = 1$), or all $32$ chain tips match the honest tips $(\text{tip}^*_0, \dots, \text{tip}^*_{31}) = (\text{tip}_0, \dots, \text{tip}_{31})$:

- **Case 4a ($A_{\ell^*}$ was never used in any signing query)**: Verification enforces $\sum_{i=0}^{31} d^*_i = 240$. Since $\min_i d^*_i \le \lfloor 240 / 32 \rfloor = 7 < 15$, at least one chain $i^*$ executes $15 - d^*_{i^*} \ge 8 \ge 1$ step(s) ending at step $14$ against an unrevealed chain. Because intermediate chain nodes are iterated outputs of $\mathbf{F}$ rather than freshly uniform elements, reducing chain inversion follows Hülsing–Kudinov (ASIACRYPT 2022): hybrid-replacing intermediate chain outputs up to the target step using **multi-target undetectability (`DM-UD`)** and **decisional second-preimage resistance (`DM-DSPR`)** of $\mathbf{F}$ ($\text{tag} = 0$), followed by `DM-SPR` or `DM-OW` on $\mathbf{F}$.
- **Case 4b ($A_{\ell^*}$ was used in signing on the unique honest pair $(M_{\ell^*}, c_{\ell^*})$ with digits $d = (d_0, \dots, d_{31})$, $\sum d_i = 240$)**:
  - *Subcase 4b-i ($d^* = d$)*: Nibble extraction maps canonical elements $D = (D_0, D_1) \in \mathbb{F}_p^2$ ($D_k < P < 2^{64}$) **injectively** into $\{0, \dots, 15\}^{32}$. Hence $d^* = d$ implies $D^* = D$, i.e.,
    $$\mathbf{H}\!\big(S, A_{\text{wots\_msg}}, M^*_{\ell^*}, (c^*, 0)\big) = \mathbf{H}\!\big(S, A_{\text{wots\_msg}}, M_{\ell^*}, (c_{\ell^*}, 0)\big)$$
    with $(M^*_{\ell^*}, c^*) \neq (M_{\ell^*}, c_{\ell^*})$ because $M^*_{\ell^*} \neq M_{\ell^*}$. Crucially, $(M_{\ell^*}, c_{\ell^*})$ is the **unique** fixed honest target ever evaluated at tweak $A_{\text{wots\_msg}}$: allowing $\mathcal{A}$ to vary $c^* \in \mathbb{F}_p$ simply consumes queries from $\mathcal{A}$'s oracle budget $q_p$ against a single fixed 128-bit target (`DM-SPR` / single-target extended target collision resistance `eTCR`, with **no birthday collision reduction**).
  - *Subcase 4b-ii ($d^* \neq d$)*: Because $\sum_{i=0}^{31} d^*_i = 240 = \sum_{i=0}^{31} d_i$ and $d^* \neq d$, there necessarily exists at least one chain $i^* \in \{0, \dots, 31\}$ with **$d^*_{i^*} < d_{i^*}$**. Honest signing revealed only the chain node at step $d_{i^*}$; the predecessor node at step $d_{i^*} - 1$ (reached by hashing forward from $\mathcal{A}$'s signature value at step $d^*_{i^*} \le d_{i^*} - 1$) is an unrevealed iterated output of $\mathbf{F}$ (not literally uniform when $d_{i^*} > 1$). Following Hülsing–Kudinov (ASIACRYPT 2022), replacing the unrevealed chain prefix with an independent uniform input via `DM-UD` and `DM-DSPR` reduces any valid forgery to either a `DM-SPR` second preimage on $\mathbf{F}$ at some step $j \in [d_{i^*}, 14]$ or a `DM-SPR` / `DM-OW` break on $\mathbf{F}$ at step $d_{i^*} - 1$.

*(Completeness note for WOTS+C)*: Over uniform $\mathbb{F}_p^2$ digests, the probability that $32$ nibbles sum to $240$ is $p_{\text{WOTS+C}} = 16^{-32} [x^{240}]\big(\frac{1 - x^{16}}{1 - x}\big)^{32} \approx 0.01523 \approx 2^{-6.04}$, requiring $\approx 65.7$ expected `H` trials per layer during signing ($7 \times 65.7 \approx 460$ trials total, plus $2^{12} = 4{,}096$ expected `H_msg` trials for FORS+C), while verification always executes exactly $32 \times 15 - 240 = 240$ chain steps per layer.

Combining Games $G_0$ through $G_4$ (including the WOTS+ chain `DM-UD` and `DM-DSPR` terms from Hülsing–Kudinov 2022):
$$\operatorname{Adv}^{\text{EUF-CMA}}_{\text{P2SPX-C-GL8-128s}}(\mathcal{A}) \le \operatorname{Adv}^{\text{PRF}}_{\text{Keccak-256}} + \operatorname{Adv}^{\text{PRF}}_{\mathbf{F}} + \operatorname{Adv}^{\text{ITSR}}_{\mathbf{H}_{\text{msg}}} + \operatorname{Adv}^{\text{DM-SPR}}_{\mathbf{F}, \mathbf{H}, \mathbf{T}_{13}, \mathbf{T}_{32}} + \operatorname{Adv}^{\text{DM-DSPR}}_{\mathbf{F}} + \operatorname{Adv}^{\text{DM-UD}}_{\mathbf{F}} + \operatorname{Adv}^{\text{DM-OW}}_{\mathbf{F}}.$$

---

### 1.3 Concrete Classical and Quantum Advantage Bounds: `128`-bit (`2 Fp` / `16 B`) vs `384`-bit (`6 Fp` / `48 B`) Digests

A structural distinction governs the two digest widths in `pq-stark-prover`:
1. **Signature trees (`P2SPX-C-GL8-128s` and FIPS 205 `SLH-DSA-SHA2-128s`)** use **$128$-bit ($16\text{ B}$ / $2\,\text{Fp}$) nodes**, where the challenger constructs the tree honestly and binds `PK.seed || ADRS` into every call. Each tweak has at most **one** target, so EUF-CMA security reduces to **distinct-tweak multi-target preimage / second-preimage resistance (`DM-SPR` / `DM-OW`)** and **never** to collision resistance. Because one oracle query specifies a single `(PK.seed, ADRS)` pair, it tests at most one target even when $T \gg 1$ targets are revealed across $q_s$ signatures, eliminating multi-target amortization ($O(q / 2^n)$ classically, $O(q^2 / 2^n)$ quantumly via Grover).
2. **STARK Merkle commitments (`Poseidon2-W12` at `L0`/`L1` and `K384` at `L2`)** and **Fiat-Shamir state binding (`K384` `stateToFp12`)** face an **adversarial prover** who chooses the committed trees without per-node public seeds. STARK binding therefore requires **full collision resistance**, which degrades to $O(q^2 / 2^n)$ classically (birthday) and $O(q^3 / 2^n)$ in the BHT quantum collision model (Brassard–Høyer–Tapp 1998; $O(2^{2n/5})$ time with $O(2^{n/5})$ classical memory under Chailloux–Naya-Plasencia–Schrottenloher 2017). Setting $n = 384$ bits ($6\,\text{Fp} = 48\text{ B}$) ensures $\ge 192$-bit classical and $\ge 128$-bit BHT quantum collision security (generic ideal-permutation bound; for `Poseidon2-W12` this is further capped by the $128$-bit design target of its $(8, 22)$ round schedule, §1.4).

| Security Property | `128`-bit (`16 B` FIPS 205 `128s` / `2 Fp` `P2SPX-C-GL8-128s` node, $2^n \approx 2^{128}$) | `384`-bit (`6 Fp` `Poseidon2-W12` / `48 B` `K384` STARK digest, $2^n \approx 2^{384}$) | Role Where Property Is Load-Bearing |
| --- | --- | --- | --- |
| **Classical `DM-SPR` / `DM-OW` / `PRF`** | $q / P^2 \approx q / 2^{128}$ (**$128$ bits**) | $q / P^6 \approx q / 2^{384}$ for `DM12` (*n/a for signatures — STARK digests only; $c/2 = 192$ b generic sponge bound for `P12` leaves, capped at $128$ b by `(8,22)` design; $c/2 = 256$ b for `K384` Keccak-256*) | Signature node / chain / secret forgery (`G_1, G_3, G_4`, 128-bit col. only) |
| **Quantum `DM-SPR` / `DM-OW` / `PRF` (Grover QROM)** | $8 q^2 / P^2 \approx 8 q^2 / 2^{128}$ (**$64$ query bits**, NIST Cat. 1) | $8 q^2 / P^6 \approx 8 q^2 / 2^{384}$ for `DM12` (*n/a for signatures — STARK digests only*; **$192$ query bits** generic; $c/4 = 96$ b `P12` estimate / $128$ b `K384` capacity floor) | Quantum preimage / secret seed search (`G_1, G_3, G_4`, 128-bit col. only) |
| **Classical Untweaked Multi-Target Preimage ($T$ targets)** | $q \cdot T / 2^{128}$ ($128 - \log_2 T$ bits — *mitigated by `PK.seed \|\| ADRS`*) | $q \cdot T / 2^{384}$ ($384 - \log_2 T$ bits, ideal perm.) | Illustrates why `PK.seed \|\| ADRS` is mandatory at $128\text{ b}$ |
| **Classical Collision Resistance (Birthday)** | $q^2 / 2^{129}$ (**$64$ bits** — *never relied upon in `P2SPX`/FIPS 205*) | $q^2 / (2 P^6) \approx q^2 / 2^{385}$ (**$192$ bits**, *ideal permutation; `P12` capped at $128$ b by `(8,22)` design, §1.4*) | STARK Merkle commitments (`L0, L1, L2`) & `stateToFp12` |
| **Quantum Collision Resistance (BHT QROM)** | $\Theta(q^3 / 2^{128})$ (**$42.7$ query bits** — *never relied upon*) | $\Theta(q^3 / 2^{384})$ (**$128$ query bits**; CNS17 **$153.6$ b** time at $2^{76.8}$ memory; *ideal permutation; `P12` capped at $128$ b by design, §1.4*) | Quantum STARK Merkle binding & `L1 -> L2` `stateToFp12` |
| **Sponge Indifferentiability (Capacity $c$)** | `P8` ($c = 4\,\text{Fp} \approx 256\text{ b}$): **$128$ b** classic; **$64\text{ b}$** ($c/4$ *estimate*) / $85.3\text{ b}$ ($c/3$, *random-function heuristic*) | `P12` ($c = 6\,\text{Fp} \approx 384\text{ b}$): **$192$ b** classic (*`P12` capped at $128$ b by design, §1.4*); **$96\text{ b}$** ($c/4$ *estimate*, matching `security-budget.md`, unproven for permutation sponges) / $128\text{ b}$ ($c/3$, *random-function heuristic; permutation case open*) | $\mathbf{H}_{\text{msg}}, \mathbf{T}_\ell$ (`P8`); `L0`/`L1` leaves & `L0` transcript (`P12`) |

---

### 1.4 Explicit Algebraic-Hash Caveats for Poseidon2

The ideal-permutation bounds in §§1.2–1.3 treat $P_8$ and $P_{12}$ as black-box random permutations. In reality, Poseidon2 (Grassi, Khovratovich, Schofnegger, AFRICACRYPT 2023, ePrint 2023/323) is a **low-degree arithmetization-oriented (AO) algebraic permutation** over $\mathbb{F}_p$, **not** a NIST-standardized hash function. Every consumer of `pq-stark-prover` must account for four unmitigated algebraic caveats:

1. **Exact Round Budget and Degree Growth (`R_F = 8, R_P = 22`)**:
   Both `P8` ($t = 8$) and `P12` ($t = 12$) execute $R_f = 4$ initial full rounds, $R_P = 22$ single-S-box partial rounds, and $R_f = 4$ final full rounds ($30$ rounds total) with S-box $x \mapsto x^7$. In the forward direction, the formal algebraic degree grows as $7^r$, reaching $7^{22} \approx 2^{61.76} < P$ across the partial rounds alone and $7^{23} \approx 2^{64.57} > P - 1$ by round $23$, saturating the univariate field degree $P - 1$ across the full $30$ rounds (and saturating in $1$–$2$ rounds in the inverse direction via $d^{-1} \approx \frac{4}{7} P$). These round counts are taken verbatim from `Plonky3@4faefa94` (`goldilocks/src/poseidon2.rs`), which follows the Poseidon2 round-generation script for $M = 128$-bit security over a $64$-bit prime ($R_F = 8$ statistical full rounds and $R_P = 22$ partial rounds, matching the interpolation, Gröbner-basis, and safety-margin heuristics of Grassi et al. 2023).

2. **Subspace Round-Skipping, Gröbner Bases, and Resultant Attacks**:
   Recent algebraic cryptanalysis — notably Bariant, Bouvier, Leurent, and Perrin (*Algebraic Attacks against Some Arithmetization-Oriented Primitives*, ToSC 2022, ePrint 2022/367) on affine-subspace round-skipping and Bariant et al. (*Algebraic Freelunch: Efficient Gröbner Basis Attacks Against Arithmetization-Oriented Primitives*, CRYPTO 2024, ePrint 2024/347) on Gröbner-basis complexity — demonstrated that one of the three heuristic Gröbner-basis inequalities in the original Poseidon/Poseidon2 round script underestimated how many initial full rounds can be bypassed via subspace trails and free-lunch monomial orderings, accelerating reduced-round Constrained-Input Constrained-Output (CICO) attacks over $64$-bit primes.
   - **Current status on $(R_F, R_P) = (8, 22)$**: No published attack breaks the full $30$-round $(8, 22)$ Goldilocks `P8` or `P12` permutation below the $128$-bit classical threshold. Moreover, `P2SPX-C-GL8-128s` requires satisfying a **2-lane ($128$-bit) output constraint** (preventing direct 1-variable univariate root-finding over $\mathbb{F}_p$, since $|\mathbb{F}_p| < 2^{64}$ limits any 1-lane CICO problem to $< 64$ bits information-theoretically), and `Poseidon2-W12` commitments require a **6-lane ($384$-bit) output constraint**.
   - **Eroded margin**: Nevertheless, the effective round margin against subspace + Gröbner/resultant CICO attacks on $(8, 22)$ is narrower than originally projected in 2023, and Poseidon2 has roughly four years of public cryptanalysis compared to over two decades for SHA-256 and nearly two decades for Keccak-$f[1600]$.

3. **Quantum Speedups of Algebraic Attacks**:
   Grover amplification can quadratically accelerate guessing phases in hybrid guesswork-plus-Gröbner-basis or resultant solvers. No tight lower bound exists against quantum-assisted algebraic attacks on $(R_F, R_P) = (8, 22)$ over $\mathbb{F}_p$.

4. **End-to-End Conjunction Across Recursive Layers**:
   Although the outer wrapper `L2` (`WrapAIR`) uses **only `K384` (Ethereum Keccak-256)** for its Merkle commitments and Fiat-Shamir transcript, `L2` verifies an `L1` proof committed with `Poseidon2-W12`, `L1` verifies `L0` proofs committed and Fiat-Shamir-challenged with `Poseidon2-W12`, and `L0` verifies `P2SPX-C-GL8-128s` witnesses built over `Poseidon2-GL8`. Consequently, `K384` insulates the outer `L2` proof layer itself from algebraic hash breaks, **not** the end-to-end statement:
   - An algebraic collision in `Poseidon2-W12` breaks `L0`/`L1` Merkle commitment binding, allowing a computationally bounded attacker to prove a false `L1`/`L0` trace inside a valid `K384` `L2` proof.
   - An algebraic `DM-SPR` or `DM-OW` break in `Poseidon2-GL8` allows direct forgery of a `P2SPX-C-GL8-128s` signature, which can then be honestly proven through `L0 -> L1 -> L2`.

---

## 2. Formal Three-Layer Recursive STARK Soundness Composition (`L0 -> L1 -> L2`)

### 2.1 Layer Parameters and Algebraic Geometry

For an operation batch containing $1$ to $128$ signatures, the bridge pads the ordered `(publicKey, digest)` pairs by repeating the last real pair to the smallest supported capacity $N_{\text{sig}} = 4M \in \{16, 64, 128\}$ ($M \in \{4, 16, 32\}$). Each of the $M$ child proofs (`L0`) proves $4$ signatures; one aggregation proof (`L1`) verifies all $M$ `L0` proofs in-circuit; and one outer wrapper proof (`L2`) verifies the `L1` query/DEEP/FRI openings in-circuit while both native and Solidity verifiers directly check the `L1` `K384` transcript and `L1` OOD composition identity ([`docs/recursion.md`](recursion.md)).

| Parameter | `L0`: `SigAir<4>` ([`sig.rs`](../crates/stark-core/src/sig.rs)) | `L1`: `RecAir<M>` ([`recursion/lib.rs`](../crates/recursion/src/lib.rs)) | `L2`: `WrapAir<M>` ([`wrap/lib.rs`](../crates/wrap/src/lib.rs)) |
| --- | --- | --- | --- |
| **Instances per batch** | $M \in \{4, 16, 32\}$ ($4$ sigs each) | $1$ | $1$ |
| **Trace rows $n$ (`period`)** | $262{,}144 = 2^{18}$ (`65,536`) | $8{,}192 M \in \{2^{15}, 2^{17}, 2^{18}\}$ (`8,192`) | $32{,}768 = 2^{15}$ (`32,768`) |
| **Blowup $B$ ($\rho = 1/B$)** | $16$ ($2^{-4}$) | $64$ ($2^{-6}$) | $512$ ($2^{-9}$) |
| **Evaluation domain $D = n B$** | $2^{22} = 4{,}194{,}304$ | $2^{19} M \in \{2^{21}, 2^{23}, 2^{24}\}$ | $2^{24} = 16{,}777{,}216$ |
| **Columns $(\text{Main}, \text{Prep}, \text{Aux})$** | $(62, 38, 0)$ | $(177, 55, 7)$ | $(69, 0, 0)$ |
| **Max degree $d_{\max}$ (quotient chunks)** | $8$ ($7$ chunks) | $8$ ($7$ chunks) | $8$ ($7$ chunks) |
| **Shifted next-row openings $|\texttt{NEXT}|$** | $62$ | $30$ | $44$ |
| **Total cubic OOD openings $\texttt{ood\_len}$** | $100 + 7 + 62 = \mathbf{169}$ | $239 + 7 + 30 = \mathbf{276}$ | $69 + 7 + 44 = \mathbf{120}$ |
| **AIR constraint residuals $N_c$** | $\mathbf{242}$ | $\mathbf{247}$ | $\mathbf{114}$ |
| **Batching factor $K_{\text{batch}} = \max(N_c, \texttt{ood\_len})$** | $\mathbf{242}$ | $\mathbf{276}$ | $\mathbf{120}$ |
| **FRI fold arities $(k_1, \dots, k_R)$ (`final_len`)** | $(8, 8, 8, 8) \to 64$ ($\sum k_r = 32$) | $M{=}4{:}\,(8,8,8)$; $M{=}16{:}\,(8,8,8,4)$; $M{=}32{:}\,(8,8,8,8) \to 64$ | $(8, 8, 8) \to 64$ ($\sum k_r = 24$) |
| **Queries $q$ (sampling mode)** | $46$ (with replacement) | $28$ (with replacement) | $17$ (**distinct**, post-mapping multiproof) |
| **Grinding bits $g$** | $23$ | $24$ | $29$ |
| **Merkle commitment / Fiat-Shamir** | `Poseidon2-W12` / `Poseidon2-W12` | `Poseidon2-W12` / `K384` (`Poseidon2K384`) | `K384` / `K384` |

*(Symbolic degree invariant at `L2`)*: In `WrapAir`, `PREP_COLS = 0`; the four periodic phase selectors have degree $\frac{3}{4} n_2 = 24{,}576$, and the highest-degree selected S-box polynomial has degree $7(n_2 - 1) = 229{,}369$, giving exact maximum residual degree $229{,}369 + 24{,}576 = 253{,}945 < 8 \times 32{,}768 = 262{,}144 = d_{\max} n_2$ ([`crates/wrap/src/p2w12_4row.rs`](../crates/wrap/src/p2w12_4row.rs)).

---

### 2.2 Exact Layer-by-Layer Classical Soundness Terms (BCIKS20 Theorem 1.5)

The soundness estimator ([`crates/stark-core/src/security.rs`](../crates/stark-core/src/security.rs), following ethSTARK v1.2 §§5.10.2, 6.2 and Ben-Sasson, Carmon, Ishai, Kopparty, Saraf, *Proximity Gaps for Reed-Solomon Codes*, FOCS 2020 [BCIKS20], Theorem 1.5) instantiates the finite Johnson-radius list-decoding regime with list parameter $m = 4$ over $\mathbb{F}_{p^3}$ ($|\mathbb{F}_{p^3}| = P^3$). Let:

$$\theta_m = 1 - \sqrt{\rho}\left(1 + \frac{1}{2m}\right) = 1 - \frac{9}{8}\sqrt{\rho}, \qquad L = \frac{m}{\rho - \frac{2m}{D}}, \qquad \Delta_{\text{gap}} = \frac{(m + \tfrac{1}{2})^7 \, D^2}{\rho^{3/2} \, P^3},$$

and $|\mathcal{Z}_{\text{OOD}}| = P^3 - P^2$ (since `ood_point` rejects any $z \in \mathbb{F}_{p^3}$ whose quadratic coefficient $z_2 = 0$, guaranteeing $z, h z \notin \mathbb{F}_p$). Each layer's classical IOP soundness error is $\epsilon_{\text{layer}} = \epsilon_{\text{comp}} + \epsilon_{\text{prox}} + \epsilon_{\text{DEEP}} + \epsilon_{\text{FRI}} + \epsilon_{\text{query}}$ ([`crates/stark-core/src/security.rs`](../crates/stark-core/src/security.rs), [`docs/security-budget.md`](security-budget.md)), where $\epsilon_{\text{comp}} = (N_c - 1) / P^3$ ($\approx 2^{-184}$ to $2^{-185}$) bounds linear combination of $N_c$ constraint residuals with successive powers of one composition challenge $\alpha \in \mathbb{F}_{p^3}$:

1. **Correlated-Agreement Proximity Error ($\epsilon_{\text{prox}}$)** — covers power-challenge batching $(1, \rho_{\text{DEEP}}, \dots, \rho_{\text{DEEP}}^{K_{\text{batch}}-1})$ plus a separate proximity gap for the degree-adjustment factor $(X + \lambda)$ in `Deep::value` ([`crates/stark-core/src/algebra.rs`](../crates/stark-core/src/algebra.rs)):
   $$\epsilon_{\text{prox}} = \frac{K_{\text{batch}} + 1}{3} \, \Delta_{\text{gap}} = \frac{(K_{\text{batch}} + 1) \cdot 4.5^7 \cdot D^2}{3 \, \rho^{3/2} \, P^3}.$$

2. **DEEP-ALI Quotient & Algebraic Linking Error ($\epsilon_{\text{DEEP}}$)** — bounds constraint composition batching by powers of $\alpha \in \mathbb{F}_{p^3}$ across $L$ list candidates and OOD polynomial agreement across $L^2$ candidate pairs at the two opening points $(z, h z)$ outside the trace subgroup and LDE cosets:
   $$\epsilon_{\text{DEEP}} = \frac{K_{\text{batch}} \, L}{P^3} + \frac{\big((d_{\max} + 1) n + 2\big) L^2}{(P^3 - P^2) - 2 D - n}.$$

3. **FRI Commit-Phase Folding Error ($\epsilon_{\text{FRI}}$)** — bounds the geometric tail $\sum_{r \ge 1} \Delta_{\text{gap}, r} \le \Delta_{\text{gap}} / 6$ across arity-$\ge 4$ folding domains plus bad fold challenges $\beta_r \in \mathbb{F}_{p^3}$:
   $$\epsilon_{\text{FRI}} = \frac{\Delta_{\text{gap}}}{6} + \frac{(2m + 1)(D + 1) \sum_{r=1}^R k_r}{\sqrt{\rho} \, P^3}.$$

4. **Grinding-Adjusted FRI Query Error ($\epsilon_{\text{query}}$)** — proof-of-work grinding ($2^{-g}$) applies **exclusively** to the query term, because the $g$-bit nonce is searched *after* all trace roots, OOD openings, FRI roots, and final-polynomial coefficients are absorbed:
   $$\epsilon_{\text{query}} = 2^{-g} \left[\sqrt{\rho}\left(1 + \frac{1}{2m}\right)\right]^q = 2^{-g} \left(\frac{9}{8}\sqrt{\rho}\right)^q.$$
   At `L2`, the verifier enforces $q_2 = 17$ **distinct** 24-bit draws without replacement; hypergeometric sampling without replacement from $D_2 = 2^{24}$ positions has false-acceptance probability strictly below the i.i.d. binomial bound $(\frac{9}{8}\sqrt{\rho_2})^{17}$, so $\epsilon_{\text{query}, 2}$ is a strict upper bound.

5. **`L1` Auxiliary LogUp & `aux[6]` Public Horner RLC Schwartz-Zippel Error ($\epsilon_{\text{aux}}(M)$)**:
   At `L1`, the prover commits `proof.main` ($177$ columns over $n_1 = 8{,}192 M$ rows) and absorbs its 48-byte `Poseidon2-W12` root into `K384` *before* squeezing the cubic challenges $(\gamma, \beta) \in \mathbb{F}_{p^3}^2$ ([`crates/recursion/src/logup.rs`](../crates/recursion/src/logup.rs), [`schedule.rs`](../crates/recursion/src/schedule.rs)):
   - **Memory bus (`aux[0..=4]`)**: $8$ rational terms per row, each denominator $\gamma + \beta(1 + 2^{16}\text{slot}) + \beta \cdot 2^{32}\text{addr} + \beta^2 v_0 + \beta^3 v_1 + \beta^4 v_2$ of degree $4$ in $\beta$. Clearing denominators across $8{,}192 M$ rows yields degree $\le 8 \times 4 \times 8{,}192 M = 32 \cdot 8{,}192 M$.
   - **Range bus (`aux[5]`)**: $4$ scalar range terms per row against $[0, 8{,}192)$, each denominator $\gamma + \beta(2 + x)$ of degree $1$. Clearing denominators yields degree $\le 4 \cdot 8{,}192 M$.
   - **`aux[6]` Public Horner RLC**: Main columns `130..136` absorb $6$ public words on each of $8$ `PUBLIC` rows per child ($48 M$ words total, committed prior to $\beta$). `aux[6]` initializes to $0$ on row $0$, advances by $a \leftarrow a \cdot \beta^6 + \sum_{k=0}^5 c_{130+k} \beta^{5-k}$ on `PUBLIC` rows, holds elsewhere, and subtracts the verifier's independently evaluated Horner polynomial $\sum_{j=0}^{48M-1} w_{\text{pub}, j} \beta^{48M-1-j}$ on the cyclic wrap from row $n_1 - 1$ to row $0$. Any differing sequence of $48 M$ committed words defines a nonzero polynomial in $\beta$ of degree $\le 48 M - 1$, colliding with probability $\le (48 M - 1)/P^3$ ($\le 1{,}535 / P^3 \approx 2^{-181.42}$ at $M = 32$).
   - By the union bound (permitting reuse of $\beta$ across both LogUp buses and the Horner RLC):
     $$\epsilon_{\text{aux}}(M) \le \frac{(32 \cdot 8{,}192 + 4 \cdot 8{,}192 + 48) M}{P^3} = \frac{(36 \cdot 8{,}192 + 48) M}{P^3} = \frac{294{,}960 \, M}{P^3}.$$

#### Numerical Component Breakdown Across Supported Capacities

| Term ($-\log_2 \epsilon$, in bits) | `L0` (`SigAir<4>`, per child) | `L1` (`RecAir<4>`, $N{=}16$) | `L1` (`RecAir<16>`, $N{=}64$) | `L1` (`RecAir<32>`, $N{=}128$) | `L2` (`WrapAir<M>`, all $N$) |
| --- | ---: | ---: | ---: | ---: | ---: |
| Query + grinding ($-\log_2 \epsilon_{\text{query}}$) | $107.183450$ | $103.242100$ | $103.242100$ | $103.242100$ | $102.611275$ |
| Composition batching ($-\log_2 \epsilon_{\text{comp}}$) | $184.09$ | $184.06$ | $184.06$ | $184.06$ | $185.18$ |
| BCIKS20 proximity ($-\log_2 \epsilon_{\text{prox}}$) | $120.471$ | $119.282$ | $115.282$ | $113.282$ | $109.977$ |
| DEEP-ALI linking ($-\log_2 \epsilon_{\text{DEEP}}$) | $158.83$ | $157.83$ | $155.83$ | $154.83$ | $151.83$ |
| FRI folding ($-\log_2 \epsilon_{\text{FRI}}$) | $129.40$ | $128.40$ | $124.40$ | $122.40$ | $117.90$ |
| LogUp + Horner RLC ($-\log_2 \epsilon_{\text{aux}}$) | — | $171.83$ | $169.83$ | $168.83$ | — |
| **Layer proven Johnson bits ($-\log_2 \epsilon_{\text{layer}}$, excludes $\epsilon_{\text{aux}}$)** | **$107.183305$** | **$103.242079$** | **$103.241757$** | **$103.240727$** | **$102.602516$** |

*(Note: `union_bound` adds $\epsilon_{\text{aux}}(M)$ separately to the per-layer sum below.)*

Summing across $M$ children and all three layers via `SoundnessReport::union_bound` ([`docs/security-budget.md`](security-budget.md)):

$$\epsilon_{\text{total}}(M) = M \cdot \epsilon_0 + \epsilon_1(M) + \epsilon_2 + \frac{(36 \cdot 8{,}192 + 48) M}{P^3},$$

giving combined classical Johnson soundness of **$101.747278$ bits** ($N = 5\text{ or }16, M = 4$), **$101.394218$ bits** ($N = 64, M = 16$), and **$101.027347$ bits** ($N = 128, M = 32$), mechanically checked in CI via `cargo run --release -p xtask -- precomputed-recursive --check`.

---

### 2.3 Split Verification and `L1 -> L2` `stateToFp12` Transcript Binding

Between `L1` and `L2`, verification splits cleanly across an outer native/Solidity check and the `WrapAir` trace ([`crates/wrap/src/lib.rs`](../crates/wrap/src/lib.rs), [`contracts/src/P2SpxRecursiveBatchVerifier.sol`](../contracts/src/P2SpxRecursiveBatchVerifier.sol)):

1. **Direct outer transcript & OOD identity check**: `P2SpxRecursiveBatchVerifier` parses the 352-byte bridge header via `BatchBridgeV2.parse` (enforcing `publicInputsHash == keccak256(header[0..352])` over all eleven header fields: `version`, `chainId`, `entryPoint`, `aggregator`, `batchSeq`, `prevHeaderHash`, `opCount`, `merkleBatchRoot`, `validUntil`, `programId`, and `daCommitment`) and operation records. Natively, `bridge::erc4337_glaux_v2::reconstruct_statement` performs the same header, program-ID, and record checks; the caller then passes the reconstructed `pairs` and `publicInputsHash` to `wrap::verify_wrap` (which does not parse the header itself; see `crates/wrap/src/lib.rs:200-217`, `crates/cli/src/recursive.rs:74,101`). Both verifiers then reconstruct the $48 M$ canonical public words, replay the `K384` `L1` transcript from the pinned capacity-specific prefix (`L1_VK_DIGESTS` / `C.L1_PREFIX_{4,16,32}`) over the statement, the 8,504-byte `L1` public context (`main`, `aux`, `quotient`, $3$ or $4$ `FRI` roots, $276$ cubic OOD openings, $64$ cubic final coefficients, and the 8-byte `L1` nonce), enforce $24$ bits of `L1` grinding, and directly verify `RecAir`'s 247-constraint OOD equation $C_{\text{L1}}(z_{\text{L1}}) = \big(\sum_{i=0}^{6} Q_i(z_{\text{L1}}) z_{\text{L1}}^{i n_1}\big)(z_{\text{L1}}^{n_1} - 1)$ against the independently evaluated public Horner polynomial `_publicRlc(s.data, inner.beta)`.
2. **Injective `stateToFp12` link and `L2` header binding**: Immediately after absorbing the 8-byte `L1` nonce (and prior to squeezing the $28$ `L1` query indices), the 48-byte `K384` transcript state $S_{\text{L1}} \in \{0,1\}^{384}$ is split into twelve big-endian 32-bit unsigned integers lifted into $\mathbb{F}_p$:
   $$\mathsf{stateToFp12}(S_{\text{L1}}) = \Big(\operatorname{Fp}\!\big(\operatorname{u32}_{\text{be}}(S_{\text{L1}}[4i..4i+4])\big)\Big)_{i=0}^{11} \in [0, 2^{32})^{12} \subset \mathbb{F}_p^{12}.$$
   In `L2` ([`crates/stark-core/src/lib.rs`](../crates/stark-core/src/lib.rs), [`contracts/src/P2SpxRecursiveBatchVerifier.sol`](../contracts/src/P2SpxRecursiveBatchVerifier.sol), [`docs/wire-format-v2.md`](wire-format-v2.md)), starting from `L2_PREFIX`, the transcript first absorbs the 32 raw bytes of `publicInputsHash = keccak256(abi.encode(header))` with tag `0x04`, and then absorbs `stateToFp12(S_L1)` with tag `0x0b` before the `L2` main root. Thus the `L2` proof cryptographically binds the full pair `(publicInputsHash, S_L1)`. Because $2^{32} < P$, $\mathsf{stateToFp12} : \{0,1\}^{384} \to \mathbb{F}_p^{12}$ is **strictly injective**. Two distinct `L1` transcripts $(\text{statement}, \text{ctx}, \text{nonce}) \neq (\text{statement}', \text{ctx}', \text{nonce}')$ map to the same 12-element `L2` public input if and only if $S_{\text{L1}} = S'_{\text{L1}}$ — a collision in the domain-separated `K384` hash chain (`K384(tag, msg) = Keccak256(0x80 || tag || msg) || trunc_128(Keccak256(0x81 || tag || msg))`). Mutating any of the 352 header bytes changes `publicInputsHash` (except with Keccak-256 collision probability) and therefore alters the `L2` Fiat-Shamir challenges before grinding and query sampling.
3. **Binding strength**: Modeling the two domain-separated Keccak-256 branches (`0x80` and `0x81`) as independent random oracles, $S_{\text{L1}}$ provides **$192$-bit classical collision resistance** ($q^2 / 2^{385}$), **$\ge 256$-bit classical second-preimage resistance** ($384$-bit under the independent-RO idealization; Keccak-256 sponge capacity caps generic security at $c/2 = 256$ bits), **$128$-bit BHT quantum collision resistance** ($\Theta(q^3 / 2^{384})$), and **$\ge 128$-bit quantum second-preimage resistance** ($192$ query bits under the independent-RO idealization). In addition, `WrapAir`'s periodic and sparse selector polynomials (`Table::new` / `WrapBindingAndAir`) are computed directly by the outer verifier from $(\text{ctx}, S_{\text{L1}})$, binding the `L2` constraint relation itself to the exact `L1` roots, OOD sums, fold challenges, and 28 query indices.

*(Completeness boundary at `L0 -> L1`)*: Whereas `L1` and `L2` loop on a zero quadratic OOD limb ($z_2 = 0$), `RecAir` enforces a fixed 8,192-row static verifier slot for each `L0` child, requiring `L0`'s OOD sample ($z_2 \neq 0$) and all $46$ `Poseidon2W12Transcript` query draws ($x < P - 1$) to succeed on the first try. Under uniform field outputs, an honest `L0` proof encounters a rejected draw with probability $\le 47 / P \approx 2^{-58.45}$ per child. This restricts **completeness** only; `RecAir` enforces $z_2 \neq 0$ and rejects any draw whose top 32 bits equal `0xffffffff` (`crates/recursion/src/schedule.rs:405`, equivalent to $x < P - 1$) fail-closed.

---

### 2.4 Recursive Knowledge Extraction in the Classical ROM vs Fiat-Shamir QROM Caveats

#### Classical ROM Straight-Line Extraction (BCS16) and Heuristic In-Circuit Recursion
Under the Ben-Sasson–Chiesa–Spooner theorem (*Interactive Oracle Proofs*, TCC 2016 [BCS16]), compiling a single public-coin IOP via Merkle vector commitments and domain-separated Fiat-Shamir in the **classical Random Oracle Model (ROM)** yields a non-interactive argument of knowledge with a **straight-line (non-rewinding) polynomial-time extractor** $\mathcal{E}^{\text{ROM}}$ that inspects the prover's chronological oracle query log $\mathcal{Q}$, with knowledge error governed by state-restoration soundness $\epsilon_{\text{sr}}(q_{\text{RO}}) + O(q_{\text{RO}}^2 / 2^\lambda)$ (and with the standard round-by-round $\Rightarrow$ state-restoration reduction, $\epsilon_{\text{sr}}(q_{\text{RO}}) \le q_{\text{RO}} \cdot \epsilon_{\text{RBR}}$).

**Important recursion caveat**: BCS16 applies directly to a single oracle-compiled IOP, **not** automatically to recursive composition where the inner hash function (`Poseidon2-W12` for `L0` Merkle openings, `L0` Fiat-Shamir, and `L1` Merkle openings) is instantiated concretely inside the arithmetic circuits (`RecAir` and `WrapAir`) rather than queried as a black-box oracle. Treating three-layer composition via layer-by-layer straight-line extraction is therefore a **heuristic instantiation** (mirroring standard IVC/PCD practice in the ROM):
1. From an accepting `L2` proof and `K384` query transcript $\mathcal{Q}_{\text{K384}}$ (barring a 384-bit `K384` collision, probability $O(q_{\text{K384}}^2 / 2^{384})$), $\mathcal{E}_2$ reconstructs the committed `WrapAir` Merkle trees and list-decodes a list of at most $L_2$ candidate `WrapAir` traces within radius $\theta_2 = 1 - \frac{9}{8}\sqrt{\rho_2}$ (per-attempt failure $\le \epsilon_2$), reading out 28 valid `L1` Merkle/DEEP/FRI query openings consistent with `ctx`, `publicInputsHash`, and the outer `RecAirEval` OOD check.
2. Modeling `Poseidon2-W12` heuristically in the classical Ideal Permutation Model (sponge indifferentiability + Davies-Meyer collision failure $O(q_{\text{P12}}^2 / P^6)$), $\mathcal{E}_1$ reconstructs the `RecAir<M>` main, auxiliary, quotient, and FRI trees from $\mathcal{Q}_{\text{P12}}$ and extracts a valid `RecAir<M>` witness (per-attempt failure $\le \epsilon_1(M) + \epsilon_{\text{aux}}(M)$), yielding $M$ valid `L0` (`SigProof`) transcripts and query witnesses.
3. For each of the $M$ children, $\mathcal{E}_0$ extracts a `SigAir<4>` trace from $\mathcal{Q}_{\text{P12}}$ (union per-attempt failure $\le M \epsilon_0$), from whose witness columns all $4M$ valid `P2SPX-C-GL8-128s` signatures are recovered.

Thus, under this heuristic classical ROM + IPM composition model, the end-to-end recursive knowledge error at $N = 128$ ($M = 32$) scales with the prover's query budget $q_{\text{RO}}$ as:
$$\kappa_{\text{ROM}}(32) \lesssim q_{\text{RO}} \cdot \epsilon_{\text{RBR}}(32) + O\!\left(\frac{q_{\text{K384}}^2}{2^{384}}\right) + O\!\left(\frac{q_{\text{P12}}^2}{P^6}\right),$$
where the interactive IOP union bound $\epsilon_{\text{total}}(32) = 2^{-101.027347}$ is the single-transcript benchmark (and a $q_{\text{RO}}$-query offline prover gains a linear factor $q_{\text{RO}}$ in grinding/query retries classically, versus $q_{\text{QRO}}^2$ quantumly below).

#### Explicit QROM Caveats for Multi-Round FRI Fiat-Shamir (BCS16 / CMS19 / DFM20)
**The classical $101.03$-bit figure does NOT carry over unchanged to the Quantum Random Oracle Model (QROM):**

1. **Failure of passive query-log extraction and generic multi-round Fiat-Shamir loss (`DFM20`)**:
   A quantum prover queries hash oracles in coherent superposition, preventing classical query logging without state disturbance. Generic multi-round QROM Fiat-Shamir reductions for $(2\mu + 1)$-move public-coin protocols — Don, Fehr, and Majenz (*The Measure-and-Reprogram Technique 2.0: Multi-Round Fiat-Shamir and More*, CRYPTO 2020 [DFM20], generalizing Don–Fehr–Majenz–Schaffner CRYPTO 2019 [DFMS19] from 3-move $\Sigma$-protocols) — incur a multiplicative polynomial loss of $O(q_{\text{QRO}}^{2\mu})$ in the number of challenge rounds $\mu$. For a STARK with $\mu = 7\text{--}9$ Fiat-Shamir rounds (lookup at `L1`, composition, OOD, DEEP, $3\text{--}4$ FRI folds, grinding/queries), a generic $q_{\text{QRO}}^{2\mu}$ factor is concrete-security vacuous.

2. **Compressed-oracle BCS extraction and quadratic Grover loss (`CMS19`)**:
   Chiesa, Manohar, and Spooner (*Succinct Arguments in the Quantum Random Oracle Model*, TCC 2019 [CMS19]) bypass the $q_{\text{QRO}}^{2\mu}$ blowup for BCS-compiled IOPs using Zhandry's compressed standard oracle, proving online straight-line QROM extractability **if the underlying IOP satisfies round-by-round (`RBR`) soundness** with error $\epsilon_{\text{RBR}}$, yielding QROM knowledge error:
   $$\kappa_{\text{QROM}} \le O\!\left(q_{\text{QRO}}^2 \cdot \epsilon_{\text{RBR}}\right) + O\!\left(\frac{q_{\text{QRO}}^3}{2^{n_{\text{digest}}}}\right).$$
   Notice the unavoidable quadratic factor $q_{\text{QRO}}^2 \cdot \epsilon_{\text{RBR}}$: an offline quantum adversary can apply Grover amplitude amplification jointly over pre-nonce transcript variations and the 64-bit grinding nonce to satisfy **both** the $g$-bit proof-of-work predicate **and** $q$ bad FRI queries simultaneously in $O(1 / \sqrt{\epsilon_{\text{query}}})$ quantum hash queries. Consequently:
   - Grinding effectiveness heuristically drops from $g$ bits to **$g / 2$ quantum bits** ($11.5, 12, 14.5$ bits at `L0, L1, L2`);
   - For a non-interactive Fiat-Shamir STARK with classical proven soundness bound $\epsilon_{\text{classic}} \approx 2^{-101.03}$, the CMS19-style scaling $O(q_{\text{QRO}}^2 \cdot \epsilon_{\text{RBR}})$ **heuristically suggests $\approx 50.5$ bits** of offline QROM query security (taking $\epsilon_{\text{RBR}} \approx \epsilon_{\text{classic}}$ and treating grinding as giving $g/2$ quantum bits; neither step is formally covered by CMS19, which models the interactive IOP without proof-of-work grinding). This is a **proof-derived heuristic lower-bound estimate**, not a known attack (compare: a $128$-bit classical bound heuristically suggests $\approx 64$ QROM query bits, matching NIST Category 1 AES-128 Grover query complexity).

3. **Open QROM Proof Gaps for This Construction**:
   - **Tight `RBR` constants at the finite-$m$ Johnson bound**: While round-by-round soundness for FRI in the list-decoding regime has been established (Block, Garreta, Katz, Thaler, Tiwari, Zając, *Fiat-Shamir Security of FRI and Related SNARKs*, ASIACRYPT 2023, ePrint 2023/1071), obtaining tight concrete `RBR` constants matching BCIKS20 Theorem 1.5 at $1 - \frac{9}{8}\sqrt{\rho}$ ($m = 4$) without extra list-size slack remains an active area of refinement.
   - **Hybrid QIPM + QROM recursive composition**: `L0` and `L1` commit via the algebraic permutation `Poseidon2-W12` (capacity $c \approx 384$ bits) rather than a uniform random oracle. While $c/3$ quantum sponge indifferentiability is proven for sponges built from a random *function* (Czajkowski et al. 2019), quantum indifferentiability of **permutation-based** sponges at $c/3$ or $c/4$ remains open (leading this repository to quote the $c/4 = 96$-bit capacity *estimate* in `docs/security-budget.md`, unproven for permutation sponges, with $c/3 = 128$ bits as a random-function heuristic only). No mechanized end-to-end QROM + QIPM proof composing `P8 -> P12 -> K384` exists today.

---

## 3. 160-bit & 192-bit Long-Term Post-Quantum Readiness (Hegotá / Post-Quantum Horizon)

### 3.1 Multi-Target Quantum Threat Model Over a 30–50 Year Horizon

Over a 30–50 year deployment horizon — aligned with ongoing Ethereum post-quantum roadmap discussions (Hegotá and leanEthereum research) — two assumptions behind 128-bit (NIST Category 1) parameter sets face long-term pressure:
1. **Erosion of NIST `MAXDEPTH` constraints**: NIST Category 1 is defined by the cost of AES-128 key search under a depth limit `MAXDEPTH` (NIST evaluates `MAXDEPTH` in $[2^{40}, 2^{96}]$; the table below uses `MAXDEPTH` $= 2^{64}$, whereas SHA-256 collision resistance defines Category 2). Parallelizing Grover across $S$ processors reduces depth by $\sqrt{S}$ while increasing total gate work by $\sqrt{S}$ ($W_{\text{total}} \approx 2^{128} / \text{MAXDEPTH}$ oracle evaluations). Over 30–50 years, faster logical gate clocks (`MAXDEPTH` $> 2^{64}$, e.g. $2^{80}$) directly reduce the real-world cost of $2^{64}$-query Grover attacks on a $128$-bit `SK.seed` or $128$-bit `DM-SPR` node.
2. **Ecosystem-wide multi-account population ($U \gg 1$)**: Across $U$ on-chain accounts (e.g., $U = 2^{32}$ accounts), an $n$-bit `PK.seed` incurs pairwise seed-collision probability $\binom{U}{2} / 2^n$ ($2^{-65}$ at $n = 128$, vs $2^{-97}$ at $n = 160$ and $2^{-129}$ at $n = 192$), and untweaked STARK/commitment digests require $2n_{\text{target}}$ bits classically and $3n_{\text{target}}$ bits under BHT quantum collision search (motivating estimated $\ge 40\text{ B} = 320$-bit digest / $160$-bit signature targets in post-quantum Ethereum discussions).

| Scheme | `SCHEME_ID` | Underlying Hash | Node / Seed $n$ | PK / Sig Bytes | Classical `DM-SPR` / `PRF` | Unrestricted Quantum Grover Queries | Quantum Work at `MAXDEPTH` $= 2^{64}$ (NIST Gate Equivalent) | `PK.seed` Collision at $U = 2^{32}$ |
| --- | :---: | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `P2SPX-C-GL8-128s` | `3` | `Poseidon2-GL8` (algebraic) | $16\text{ B}$ ($2\,\text{Fp} \approx 128\text{ b}$) | $33\text{ B}$ / $7{,}368\text{ B}$ | $128\text{ b}$ *(ideal perm.)* | $2^{64}$ *(ideal perm.)* | $2^{64}$ oracle units *(ideal perm.)* | $2^{-65}$ |
| `SLH-DSA-SHA2-128s` (FIPS 205 Cat. 1) | `1` | SHA-256 (NIST; FIPS 205 §11.2) | $16\text{ B}$ ($128\text{ b}$) | $32\text{ B}$ / $7{,}856\text{ B}$ | **$128\text{ b}$** | **$2^{64}$** | **$2^{64}$** oracle units (NIST Cat. 1 $\approx 2^{170}/\text{MAXDEPTH}$ quantum gates; $2^{143}$ classical AES-128 gate eq.) | $2^{-65}$ |
| `leanSPHINCS` (`160`-bit target; implemented in `lean-sphincs/`) | `2` *(reserved in v2)* | $160\text{-b}$ tweakable hash ($\ge 40\text{ B}$ commit) | $20\text{ B}$ ($160\text{ b}$) | $40\text{ B}$ / $6{,}772\text{ B}$ *(was est. $10\text{--}12\text{ KB}$)* | **$160\text{ b}$** | **$2^{80}$** ($65{,}536\times$ `128s`) | **$2^{96}$** oracle units | $2^{-97}$ |
| `SLH-DSA-SHA2-192s` (FIPS 205 Cat. 3) | *(future ID)* | SHA-256 / SHA-512 (NIST; FIPS 205 §11.2) | $24\text{ B}$ ($192\text{ b}$) | $48\text{ B}$ / $16{,}224\text{ B}$ | **$192\text{ b}$** | **$2^{96}$** | **$2^{128}$** oracle units (NIST Cat. 3 $\approx 2^{233}/\text{MAXDEPTH}$ quantum gates; $2^{207}$ classical AES-192 gate eq.) | $2^{-129}$ |

---

### 3.2 Quantitative Margins of the Recursive STARK Hash & Field Layer — and Exact Requirements for $\ge 128$ Proven Johnson Bits

#### Hash, Sponge, and Extension-Field Headroom Already Present in v2
`K384` and $\mathbb{F}_{p^3}$ were sized above the $40\text{ B}$ ($320$-bit) / $160$-bit threshold from inception; the $384$-bit `Poseidon2-W12` digest exceeds it **only in the ideal-permutation model** (its concrete $(8, 22)$ round schedule targets $128$-bit security, see below):
- **`K384` outer commitments & `L1`/`L2` Fiat-Shamir (`48 B = 384 bits`, $+64$ bits over $40\text{ B}$)**:
  - Classical collision resistance: **$192$ bits** ($+32$ bits above $160$-bit target).
  - Quantum collision resistance: **$128$ bits** under BHT ($384 / 3$) and **$153.6$ bits** time at $2^{76.8}$ classical memory under CNS17 (vs $106.7$ BHT bits for a $40\text{ B}$ digest).
  - Quantum Grover preimage / `stateToFp12` second-preimage resistance: **$\ge 128$ query bits** (Keccak-256 capacity floor; $192$ query bits under independent-RO idealization).
- **`Poseidon2-W12` inner Merkle commitments (`6 Fp = 48 B ≈ 384 bits`, capacity $c = 6\,\text{Fp} \approx 384$ bits)**:
  - Ideal-permutation classical collision & sponge indifferentiability: **$192$ bits**; however, the concrete `(8, 22)` round schedule targets **$128$-bit security** (§1.4), so `L0`/`L1` commitment security is **capped at $128$ bits** pending cryptanalysis, and genuine $160$/$192$-bit readiness requires a re-derived round schedule (or switching `L0`/`L1` commitments to a standard hash).
  - Ideal-permutation quantum collision (BHT): **$128$ bits** ($96$-bit $c/4$ capacity *estimate* matching `docs/security-budget.md`, unproven for permutation sponges; $128$-bit $c/3$ random-function heuristic only, permutation case open).
- **Cubic challenge field $\mathbb{F}_{p^3}$ (`24 B ≈ 192 bits`)**:
  - $|\mathbb{F}_{p^3}| = P^3 \approx 2^{192}$ ($+32$ bits above $160$ bits); `L1` LogUp + Public Horner error is $2^{-168.83}$ even at $N = 128$ ($M = 32$).

#### Exact Parameter Changes Required for $\ge 128$ Proven Classical Johnson Bits
Raising the recursive STARK acceptance budget from $\ge 101.03$ proven classical Johnson bits to **$\ge 128.00$ proven classical Johnson bits** at $N = 128$ ($M = 32$) under [`SoundnessReport::calculate`](../crates/stark-core/src/security.rs) exposes a critical mathematical ceiling that separates query parameters from extension-field size:

1. **The BCIKS20 Theorem 1.5 Non-Query Ceiling Over $\mathbb{F}_{p^3}$**:
   In `SoundnessReport::calculate`, the query-independent algebraic floor $\epsilon_{\text{before}} = \epsilon_{\text{comp}} + \epsilon_{\text{prox}} + \epsilon_{\text{DEEP}} + \epsilon_{\text{FRI}}$ is dominated by $\epsilon_{\text{prox}} = \frac{K_{\text{batch}}+1}{3} \frac{4.5^7 n^2 B^{3.5}}{P^3}$:
   - At `L2` ($n_2 = 2^{15}, B_2 = 512, K_2 = 120$): $-\log_2 \epsilon_{\text{before}, 2} = \mathbf{109.97\text{ bits}}$.
   - At `L1` ($n_1 = 2^{18}, B_1 = 64, K_1 = 276, M = 32$): $-\log_2 \epsilon_{\text{before}, 1} = \mathbf{113.28\text{ bits}}$ (and even at the minimum legal blowup $B_1 = 8$, $-\log_2 \epsilon_{\text{before}, 1}(B_1{=}8) = \mathbf{123.78\text{ bits}} < 128$).
   - At `L0` ($n_0 = 2^{18}, B_0 = 16, K_0 = 242$): $-\log_2 \epsilon_{\text{before}, 0} = \mathbf{120.47\text{ bits}}$.

   **Therefore, increasing `queries` and `grinding` alone over $\mathbb{F}_{p^3}$ cannot achieve $\ge 128$ proven bits under BCIKS20 Theorem 1.5.** Achieving $\ge 128$ proven Johnson bits cleanly under BCIKS20 requires moving challenges to the **quartic extension $\mathbb{F}_{p^4} = \mathbb{F}_p[u]/(u^4 - 7)$** ($|\mathbb{F}_{p^4}| = P^4 \approx 2^{256}$, pushing $-\log_2 \epsilon_{\text{before}} \ge 170$ bits across all layers). (By contrast, merely substituting a linear-in-$D$ proximity dependence over $\mathbb{F}_{p^3}$ would still leave `L2` around $\approx 134$ bits rather than $> 150$ bits, requiring explicit theorem-level recomputation before claiming $\mathbb{F}_{p^3}$ sufficiency.)

2. **Exact `(blowup, queries, grinding)` Schedule for $\ge 128$ Proven Johnson Bits Over $\mathbb{F}_{p^4}$ ($m = 4$)**:
   Using only blowup factors currently admitted by `crates/stark-core/src/lib.rs:92` (`8 | 16 | 64 | 256 | 512`), once $\epsilon_{\text{before}} \le 2^{-170}$ via $\mathbb{F}_{p^4}$ ($\approx 2^{-170.3}$ at Profile B's `L1` $B_1 = 256$), each query at blowup $B$ contributes $b_q(B) = \frac{1}{2}\log_2 B - \log_2(9/8) = \frac{1}{2}\log_2 B - 0.169925$ proven Johnson bits. To satisfy $32 \epsilon_0 + \epsilon_1 + \epsilon_2 \le 2^{-128}$ at $M = 32$:

   | Layer | Current v2 `(B, q, g)` | Current Query Bits | `>= 128`-bit Profile A (Minimal Blowup Change, `Fp4`) | `>= 128`-bit Profile B (Keeps $q_1 = 28$, `Fp4`) |
   | --- | --- | ---: | --- | --- |
   | **`L0` (`SigAir<4>`)** | `(16, 46, 23)` | $107.18$ | `(16, 61, 24)` $\to \mathbf{135.63\text{ b}}$ | `(16, 61, 24)` $\to \mathbf{135.63\text{ b}}$ |
   | **`L1` (`RecAir<32>`)** | `(64, 28, 24)` | $103.24$ | `(64, 38, 24)` $\to \mathbf{131.54\text{ b}}$ *(requires larger `WrapAir` trace)* | **`(256, 28, 24)` $\to \mathbf{131.24\text{ b}}$** *(keeps $q_1 = 28$)* |
   | **`L2` (`WrapAir<32>`)** | `(512, 17, 29)` | $102.61$ | `(512, 24, 29)` $\to \mathbf{132.92\text{ b}}$ (or `(512, 23, 31)` $\to 130.59\text{ b}$) | `(512, 24, 29)` $\to \mathbf{132.92\text{ b}}$ |
   | **3-Layer Union ($M=32$)** | — | **$101.03\text{ b}$** *(with `Fp3`)* | **$129.84\text{ b}$** *(with `Fp4`)* | **$129.74\text{ b}$** *(with `Fp4`)* |

   *(Schedule preservation in Profile B)*: In `WrapAir`, each of the $28$ query segments occupies a fixed $256$-slot window and uses $234$ slots at $M = 32, B_1 = 64$ ($22$ spare slots; [`docs/recursion.md`](recursion.md)). Raising $B_1 : 64 \to 256$ adds $2$ Merkle depth levels to each of the **$8$** opened trees (including the preprocessed fixed tree, $+16$ slots $\implies 250 \le 256$ slots per query) while keeping $q_1 = 28$ under $\mathbb{F}_{p^3}$ (under $\mathbb{F}_{p^4}$, wider extension openings add leaf-absorption slots). Under the CMS19-style QROM scaling (§2.4), a $129.8$-bit classical STARK heuristically raises the offline QROM query lower-bound estimate from $\sim 50.5$ bits to **$\sim 64.9$ quantum query bits** (subject to the same grinding and `RBR` caveats noted in §2.4).

---

### 3.3 Concrete Same-Address Migration Path in Glaux (`SCHEME_ID = 3 -> 1 -> 2 / 192s`)

*(Cross-repository context — not verified in this repository: the smart-account contracts `GlauxCold`, `Glaux7579Adapter`, `SEL_PQ_MODULE`, `SEL_UPGRADE`, and experimental EOA-migration modules live in the companion repository [`glaux-eth/glaux`](https://github.com/glaux-eth/glaux) (`v0.10.0`); `StarkBatchAggregatorV2` currently lives in [`contracts/test/StarkBatchAggregatorV2.sol`](../contracts/test/StarkBatchAggregatorV2.sol) as a reference harness.)*

Glaux separates **account identity** (a deterministic `CREATE2` EIP-1167 smart-account clone in `glaux-eth/glaux`), **dormant post-quantum cold reserve** (enrolled `SLH-DSA-SHA2-128s` root, unmodifiable by classical curves alone), and **pluggable daily PQ execution / ERC-4337 aggregation** ([`crates/bridge/src/erc4337_glaux_v1/mod.rs`](../crates/bridge/src/erc4337_glaux_v1/mod.rs), [`contracts/test/StarkBatchAggregatorV2.sol`](../contracts/test/StarkBatchAggregatorV2.sol)):

1. **Phase 1 — Experimental High-Throughput Batching (`P2SPX-C-GL8-128s`, `SCHEME_ID = 3`)**:
   `P2SpxRecursiveBatchVerifier.sol` pins `SCHEME_ID = 3`, `PROGRAM_ID = keccak256("glaux.p2spx.stark.v2.scheme3")`, compile-time `constant` runtime codehashes `WRAP_HASH` and `REC_HASH`, and `immutable` `WRAP`/`REC` evaluator addresses, verifying 128-signature batches on-chain at `38,314` gas/signature (`107,800` RLP bytes) on today's EVM (`Prague` and `Osaka`, `0 MODEXP`, `0 CLZ`, call-site scanned). Accounts opt into STARK-aggregated ERC-4337 execution through `Glaux7579Adapter` (60-byte prefix `validator[20] || namespace[32] || generation[8]`) paired with a `StarkBatchAggregatorV2` instance whose constructor pins `(VERIFIER, VERIFIER_HASH, PROGRAM_ID)`; `GlauxPqDailyModule` uses a separate `0x01` protocol and cannot pair directly with `StarkBatchAggregatorV2` ([`contracts/test/StarkBatchAggregatorV2.sol:65-66`](../contracts/test/StarkBatchAggregatorV2.sol)).

2. **Phase 2 — Standard NIST SHA-256 Aggregation (`SLH-DSA-SHA2-128s`, `SCHEME_ID = 1`, shipped in `v0.3.0`/`v0.3.1`)**:
   Replacing the inner `L0` Poseidon2-GL8 `SigAir` with a SHA-256 `SLH-DSA-SHA2-128s` AIR (removing algebraic-hash assumptions from the signature scheme itself) requires a new `IStarkBatchVerifier`, a scheme-1 aggregator contract (the current reference `StarkBatchAggregatorV2.sol:23,223,265` hard-codes `SCHEME_ID = 3`), and a 32-byte key-record layout (current v2 records fix 33-byte `P2SPX` keys; `SCHEME_ID_SLH_DSA = 1` is already defined in `bridge::erc4337_glaux_v1`), while keeping `BatchHeader`, `PerOpSignature`, and the outer `K384` format unchanged. At the account level (in `glaux-eth/glaux`), a 2-seat PQ quorum rotates only the active daily module / `Glaux7579Adapter` validator via `SEL_PQ_MODULE` on `GlauxCold` — **at the exact same account address**, with zero asset migration.

3. **Phase 3 — 160-bit `leanSPHINCS` (`SCHEME_ID = 2`) and 192-bit `SLH-DSA-SHA2-192s` Reserve Upgrade (`SEL_UPGRADE`)**:
   - **Daily/aggregated `160`-bit migration (`SCHEME_ID = 2`)**: `SCHEME_ID_LEAN_SPHINCS_RESERVED = 2` is reserved in `crates/bridge/src/erc4337_glaux_v1/mod.rs:15`. Activating `SCHEME_ID = 2` requires a new verifier, a scheme-specific aggregator (since current `StarkBatchAggregatorV2` fixes `SCHEME_ID = 3`), bridge support for scheme `2` (the live v2 bridge hard-codes `SCHEME_ID = 3` in `erc4337_glaux_v2/mod.rs:10,24` and `records.rs:130`, and `erc4337_glaux_v1/mod.rs:69` also rejects scheme `2`), and a key-record layout accommodating 20-byte seeds/roots (v2 records currently fix 33-byte `P2SPX` keys). The `BatchHeader` and `PerOpSignature` ABIs and outer `K384` format remain unchanged; at the account level, only a module/validator rotation is needed at the same address.
   - **Cold-reserve upgrade to `SLH-DSA-SHA2-192s` (`SEL_UPGRADE`)**: When long-term horizon policy warrants retiring the `128`-bit `SLH-DSA-SHA2-128s` cold reserve in favor of `192`-bit NIST FIPS 205 `SLH-DSA-SHA2-192s` (or a future standardized post-quantum reserve), a 2-seat `SLH-DSA` quorum executes `SEL_UPGRADE` on `GlauxCold` (in `glaux-eth/glaux`), preserving any active daily PQ scheme and delegating core account authority to a codehash-pinned replacement core — **preserving the account's permanent address across every EVM chain**.

---

## 4. Open Questions & Independent Cryptanalysis Targets

### 4.1 Verification & Proof Classification Matrix

| Claim / Theorem | (a) Mechanically Verified in Rust & Solidity | (b) Proof Sketch (Not Peer-Reviewed; Under Ideal-Permutation / Classical ROM Assumptions) | (c) Open Target for External Cryptanalysts |
| --- | --- | --- | --- |
| **Goldilocks $\mathbb{F}_p, \mathbb{F}_{p^2}, \mathbb{F}_{p^3}$ canonicality & field laws** | Checked across boundary/random suites (`pq-field`), noncanonical wire rejection in Rust & Solidity (`BatchBridgeV2`, `K384Multiproof.canonical`) | Standard finite-field algebra ($P$ prime, $\gcd(7, P-1)=1$, $u^3 - 2$ irreducible) | Audit Yul / assembly carry-mask arithmetic (`BatchBridgeV2.spread`, `WrapBindingAndAir`, `GoldilocksExt3`) for subtle edge-case overflows |
| **`Plonky3@4faefa94` `P8` & `P12` constants & KAT parity** | Exact KATs (`poseidon2::tests::plonky3`, `poseidon2_w12::upstream_kat`), `CONSTANTS_DIGEST` & `CONSTANTS_SHA256` pinned | — | Independent algebraic cryptanalysis of 30-round $(R_F{=}8, R_P{=}22)$ Goldilocks `P8` and `P12` |
| **`P2SPX-C-GL8-128s` tweak disjointness & constant 2,042-call budget** | `verify_counting` asserts `count == 2042`; bitfield bounds checked via `debug_assert!` in `Address::pack` (debug builds) | Game-hopping EUF-CMA reduction sketch ($G_0 \to G_4$, incl. Hülsing–Kudinov chain `DM-UD`/`DM-DSPR`) to `PRF`, `FORS+C-ITSR` ($\le 2^{-136.88}$ per `H_msg` evaluation at $q_s=2^{64}$), `DM-SPR`, `DM-OW` | Verify absence of multi-block / cross-mode algebraic interactions between `F`, `H`, `T_13`, `T_32`, and `H_msg` over real `P8` |
| **`SigAir<4>` (`L0`) constraint completeness & soundness** | `242` constraints, degree $< 8n_0$, `sigproof_v2_mutations` (`crates/stark-core/src/sig.rs:150-189`: 15 proof mutations + 1 statement mutation) rejected on committed/ground proofs | Interactive IOP DEEP-ALI + FRI soundness $\ge 107.183305$ classical Johnson bits ($m = 4$) | Formalize machine-checked equivalence (`Lean` / `Coq`) between `SigAir` polynomial constraints and `pq_sig::verify` semantics (under-constrained witness audit) |
| **`RecAir<M>` (`L1`) LogUp + `aux[6]` Public Horner RLC & `L0` replay** | `247` constraints, `276` openings, `xtask recursion-keys --check`, `RecursiveAirNegative` suite, Rust vs `RecAirEval.sol` parity | Schwartz-Zippel bound $\epsilon_{\text{aux}} \le \frac{(36 \cdot 8192 + 48)M}{P^3}$ ($\le 2^{-168.83}$); interactive IOP layer Johnson bits $\ge 103.240727$ | Audit fixed 8,192-row `RecAir` ALU/memory schedule and LogUp multiplicities for unintended witness degrees of freedom or port-aliasing bugs |
| **`WrapAir<M>` (`L2`) 4-row `P12` chip, FRI folds & `(publicInputsHash, stateToFp12)` link** | `114` residuals, symbolic max degree $253{,}945 < 8 \cdot 32{,}768$, `139` negative tests split between `RecursiveVerifierNegative` and `RecursiveAirNegative`, plus the 7 header-field mutations in `E2EAggregatorEntryPointV2`, Prague == Osaka bytecode parity (`0 CLZ`, `0 MODEXP`) | `stateToFp12` injectivity ($2^{32} < P$); `publicInputsHash` L2 transcript absorption; `K384` $192$-b classical / $128$-b BHT collision binding; interactive IOP 3-layer union bound $\ge 101.027347$ bits ($N=128$) | Audit Yul evaluator lowering (`xtask/src/wrap.yul`, 85-bit 3-lane packed additions, fixed memory-offset guard) and multiproof post-mapping deduplication |
| **Recursive knowledge extraction (`L2 -> L1 -> L0`)** | End-to-end positive/negative vector checks (`vectors/v2`, `N = 5, 16, 64, 128`) on mock ERC-4337 v0.7 `EntryPoint` | Single-layer BCS16 ROM extraction ($O(q_{\text{RO}} \cdot \epsilon_{\text{RBR}})$) | **Heuristic in-circuit recursion** (inner `Poseidon2-W12` hashes evaluated inside `RecAir`/`WrapAir` rather than as oracle queries); tight QROM `RBR` constants at finite-$m$ Johnson radius $1 - \frac{9}{8}\sqrt{\rho}$ and hybrid QIPM + QROM recursive extraction |
| **Signer side-channel & fault resistance** | `#![forbid(unsafe_code)]`, deterministic KATs | Deterministic signing avoids bad-RNG nonce reuse | Reference signer uses variable-time counter/attempt loops (`sign` in `pq-sig`); constant-time / side-channel / fault-attack hardening is **unimplemented** |

---

### 4.2 Concrete Challenges Suggested for Independent Cryptanalysts

External researchers evaluating this repository are encouraged to target four concrete problems (responsible disclosure for vulnerabilities affecting committed code: `glaux-eth@protonmail.com`, see [`SECURITY.md`](../SECURITY.md)):

1. **2-Lane (`P8`) and 6-Lane (`P12`) Goldilocks Poseidon2 CICO Cryptanalysis**:
   Determine the maximum round count $(R_F, R_P)$ up to $(8, 22)$ over $P = 2^{64} - 2^{32} + 1$ ($S(x) = x^7$, `Plonky3@4faefa94` matrices) for which (a) 2-lane second-preimage CICO on `P8` with 4 fixed prefix lanes $(S \| A)$ can be solved in $< 2^{128}$ classical operations (or $< 2^{64}$ quantum operations), or (b) 6-lane collision / CICO on Davies-Meyer `compress_p2w12` or `Poseidon2W12Sponge` ($c = 6$) can be solved in $< 2^{128}$ classical or quantum operations via subspace linearization, Faugère $F_4/F_5$, Macaulay resultants, or Graeffe root-finding.
2. **Formal Completeness & Soundness Audit of Fixed-Schedule In-Circuit Verifiers (`SigAir`, `RecAir`, `WrapAir`)**:
   Prove or falsify witness uniqueness and constraint soundness for the 62-column `P8` signature microprogram (`crates/air/`), the 177-column + 7-aux LogUp `RecAir` schedule (`crates/recursion/`), and the 69-column 4-row `P12` `WrapAir` schedule (`crates/wrap/`), focusing on cycle boundaries, inactive padding slots, bit/quad/canonicality range checks, and Yul evaluator lowering (`xtask/`).
3. **Tight QROM Round-by-Round Soundness at the Johnson Bound**:
   Establish explicit, non-asymptotic round-by-round soundness constants $\epsilon_{\text{RBR}}$ for power-batched DEEP-ALI + radix-8 FRI over $\mathbb{F}_{p^3}$ (and $\mathbb{F}_{p^4}$) at proximity $1 - \frac{9}{8}\sqrt{\rho}$, quantifying the exact QROM knowledge error under `CMS19` without asymptotic $O(\cdot)$ suppression.
4. **ERC-4337 Aggregator & Account-Validator Boundary Review**:
   Verify the composition boundary between `StarkBatchAggregatorV2`, `BatchBridgeV2`, and account-level validators (`PerOpSignature` canonical ABI decoding, `keyIds` / `schemeId` ownership enforcement by `userOp.sender`, repeat-last slot padding for 1-key and 2-key operations, and `SEL_PQ_MODULE` / `SEL_UPGRADE` epoch isolation).

---

## References

1. NIST, *FIPS 205: Stateless Hash-Based Digital Signature Standard (SLH-DSA)*, August 2024.
2. D. J. Bernstein, A. Hülsing, S. Kölbl, R. Niederhagen, J. Rijneveld, P. Schwabe, *The SPHINCS+ Signature Framework*, ACM CCS 2019.
3. A. Hülsing, J. Rijneveld, F. Song, *Mitigating Multi-Target Attacks in Hash-Based Signatures*, PKC 2016.
4. A. Hülsing, M. Kudinov, E. Ronen, E. Yogev, *SPHINCS+C: Compressing SPHINCS+ With (Almost) No Cost*, IEEE S&P 2023 (IACR ePrint 2022/778); A. Hülsing, M. Kudinov, *Recovering the Tight Security Proof of SPHINCS+*, ASIACRYPT 2022.
5. L. Grassi, D. Khovratovich, M. Schofnegger, *Poseidon2: A Faster Version of the Poseidon Hash Function*, AFRICACRYPT 2023 (ePrint 2023/323).
6. A. Bariant, C. Bouvier, G. Leurent, L. Perrin, *Algebraic Attacks against Some Arithmetization-Oriented Primitives*, IACR ToSC 2022 (ePrint 2022/367); A. Bariant, A. Boeuf, A. Lemoine, I. Manterola Ayala, M. Øygarden, L. Perrin, H. Raddum, *Algebraic Freelunch: Efficient Gröbner Basis Attacks Against Arithmetization-Oriented Primitives*, CRYPTO 2024 (ePrint 2024/347).
7. E. Ben-Sasson, D. Carmon, Y. Ishai, S. Kopparty, S. Saraf, *Proximity Gaps for Reed-Solomon Codes*, IEEE FOCS 2020 [BCIKS20].
8. StarkWare Team, *ethSTARK Documentation — Version 1.2*, IACR ePrint 2021/582.
9. U. Haböck, *A Summary on the FRI Low Degree Test*, IACR ePrint 2022/1216 (rev. 2024); A. R. Block, A. Garreta, J. Katz, J. Thaler, P. R. Tiwari, M. Zając, *Fiat-Shamir Security of FRI and Related SNARKs*, ASIACRYPT 2023 (ePrint 2023/1071).
10. E. Ben-Sasson, A. Chiesa, N. Spooner, *Interactive Oracle Proofs*, TCC 2016 [BCS16].
11. A. Chiesa, P. Manohar, N. Spooner, *Succinct Arguments in the Quantum Random Oracle Model*, TCC 2019 (ePrint 2019/834) [CMS19].
12. J. Don, S. Fehr, C. Majenz, C. Schaffner, *Security of the Fiat-Shamir Transformation in the Quantum Random Oracle Model*, CRYPTO 2019 (ePrint 2019/190) [DFMS19]; J. Don, S. Fehr, C. Majenz, *The Measure-and-Reprogram Technique 2.0: Multi-Round Fiat-Shamir and More*, CRYPTO 2020 [DFM20]; J. Don, S. Fehr, C. Majenz, C. Schaffner, *Online Extractability in the Quantum Random Oracle Model*, EUROCRYPT 2022 [DFMS22].
13. G. Brassard, P. Høyer, A. Tapp, *Quantum Cryptanalysis of Hash and Claw-Free Functions*, LATIN 1998 [BHT98]; A. Chailloux, M. Naya-Plasencia, A. Schrottenloher, *An Efficient Quantum Collision Search Algorithm and Implications on Symmetric Cryptography*, ASIACRYPT 2017 [CNS17].
14. J. Czajkowski, L. Groot Bruinderink, A. Hülsing, C. Schaffner, D. Unruh, *Post-Quantum Security of the Sponge Construction*, PQCrypto 2018.
15. J. Czajkowski, C. Majenz, C. Schaffner, S. Zur, *Quantum Lazy Sampling and Game-Playing Proofs for Quantum Indifferentiability*, IACR ePrint 2019/428.
