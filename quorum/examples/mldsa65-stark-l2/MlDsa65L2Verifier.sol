// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {K384} from "stark-lib/K384.sol";
import {K384Multiproof as Merkle} from "stark-lib/K384Multiproof.sol";
import {GoldilocksExt3 as F} from "stark-lib/GoldilocksExt3.sol";
import {GoldilocksExt2 as G} from "stark-lib/GoldilocksExt2.sol";
import {Cubic as U} from "stark-lib/Cubic.sol";
import {MlDsa65L2Key as Key, MlDsa65L2AirEval} from "./MlDsa65L2AirEval.sol";

/// Transparent C16 K384 STARK L2 verifier for FIPS 204 ML-DSA-65 (`SCHEME_ID = 0x04`, pure mode `0x00`).
/// Authenticates `1..=16` distinct enrolled signers against a depth-7 Keccak-256 roster tree,
/// enforces version-1 C16 quorum policy thresholds, binds `(rosterRoot, policy, domainHash, actionHash)`
/// to `actionDigest` and the K384 Fiat-Shamir transcript, and verifies the recursive STARK proof.
///
/// Two assumptions are outside what this contract can check (see quorum/docs/mldsa65-stark-l2.md):
/// - `domainHash` is opaque here. Each signature covers only `(domainHash, actionHash)`, while
///   `rosterRoot` and `policy` are bound by `actionDigest` and the proof. The relying application
///   should make `domainHash` commit to the roster root and to the policy word with its epoch, as
///   well as to the chain and account. Otherwise approvals signed under one roster or policy
///   epoch can be aggregated again under a later one that still enrolls the same keys.
/// - The circuit does not prove `A = ExpandA(rho)`. It uses the matrix committed by each `keyId`.
///   Whoever builds the roster must recompute every `keyId` off-chain from the full 1,952-byte
///   public key and must never accept a bare `keyId` from a signer.
contract MlDsa65L2Verifier {
    error InvalidEvaluator();

    bytes2 public constant SCHEME_MAGIC = 0x0400;
    bytes32 public constant PROGRAM_ID = keccak256("glaux.mldsa65.stark.l2.v1");
    bytes32 public constant ACTION_TAG = keccak256("glaux.quorum.mldsa65.action.v1");

    address public immutable AIR;
    bytes32 public immutable airCodeHash;

    uint256 private constant RECORD_BYTES = 277;
    uint256 private constant P = 0xffffffff00000001;
    uint256 private constant ROOT8 = 18446744069397807105;
    uint256 private constant DOMAIN = 1 << 22;
    uint256 private constant OOD = 192;
    uint256 private constant FRI = OOD + 277 * 24;
    uint256 private constant FINAL = FRI + 3 * 48;
    uint256 private constant NONCE = FINAL + 16 * 24;
    uint256 private constant HEADER = NONCE + 8;

    constructor(address evaluator) {
        // Pin the compiled evaluator, not its self-reported evaluatorId(), which any contract can return.
        // Keep this expression in the constructor. In runtime code it would embed the whole evaluator
        // and exceed EIP-170, so verifyProof compares against the immutable instead.
        bytes32 expected = keccak256(type(MlDsa65L2AirEval).runtimeCode);
        if (evaluator.codehash != expected) revert InvalidEvaluator();
        AIR = evaluator;
        airCodeHash = expected;
    }

    struct Replay {
        uint256 gamma;
        uint256 beta;
        uint256 publicEval;
        uint256 alpha;
        uint256 z;
        uint256 rho;
        uint256 linear;
        uint256[3] folds;
        uint256[] draws;
    }

    struct StatementAcc {
        uint256 mode;
        uint256 threshold;
        uint256 totalWeight;
        bytes32 prevHi;
        uint128 prevLo;
        uint8 prevIdx;
        bytes batch;
        bytes suffix;
    }

    function actionDigestFor(bytes32 rosterRoot, uint256 policy, bytes32 domainHash, bytes32 actionHash)
        public
        pure
        returns (bytes32)
    {
        return keccak256(abi.encode(ACTION_TAG, PROGRAM_ID, rosterRoot, policy, domainHash, actionHash));
    }

    function verifyProof(bytes32 rosterRoot, bytes32 actionDigest, uint256 policy, bytes calldata proof)
        external
        view
        returns (bool)
    {
        if (AIR.codehash != airCodeHash || rosterRoot == bytes32(0) || proof.length < 163) return false;
        uint256 count = uint8(proof[34]);
        uint256 end = 163 + count * RECORD_BYTES;
        if (
            count == 0 || count > 16 || proof.length < end + 32 + HEADER || bytes2(proof[:2]) != SCHEME_MAGIC
                || bytes32(proof[2:34]) != PROGRAM_ID || bytes32(proof[35:67]) != rosterRoot
                || uint256(bytes32(proof[131:163])) != policy
                || actionDigestFor(rosterRoot, policy, bytes32(proof[67:99]), bytes32(proof[99:131])) != actionDigest
        ) return false;
        bytes memory words = _statement(proof, rosterRoot, policy, count, end);
        if (words.length == 0) return false;
        bytes calldata p = proof[end + 32:];
        if (
            keccak256(p[:48]) != keccak256(Key.FIXED) || !Merkle.canonical(p[OOD:FRI])
                || !Merkle.canonical(p[FINAL:NONCE])
        ) return false;
        Replay memory r;
        if (!_transcript(p, keccak256(proof[:end + 32]), words, r) || !_verifyFri(p, r)) return false;
        return MlDsa65L2AirEval(AIR).evaluate(p[OOD:FRI], r.z, r.gamma, r.beta, r.publicEval, r.alpha);
    }

    function _parsePolicy16(uint256 policy) private pure returns (bool ok, uint256 mode, uint256 threshold) {
        mode = (policy >> 240) & 0xff;
        threshold = (policy >> 160) & 0xffffffff;
        uint256 epoch = (policy >> 96) & 0xffffffffffffffff;
        ok = (policy >> 248) == 1 && mode <= 1 && ((policy >> 232) & 0xff) == 7 && ((policy >> 224) & 0xff) == 16
            && ((policy >> 192) & 0xffffffff) == 0 && threshold != 0 && (mode == 1 || threshold <= 16) && epoch != 0
            && uint96(policy) == 0;
    }

    function _isCanonical48(bytes32 hi, bytes16 lo) private pure returns (bool) {
        if (hi == bytes32(0) && lo == bytes16(0)) return false;
        for (uint256 i; i < 4; ++i) {
            if (uint64(bytes8(hi)) >= P) return false;
            hi <<= 64;
        }
        return uint64(bytes8(lo)) < P && uint64(uint128(lo)) < P;
    }

    function _verifyMerkle7(
        uint8 idx,
        uint32 weight,
        bytes32 hi,
        bytes16 lo,
        bytes calldata siblings,
        bytes32 rosterRoot
    ) private pure returns (bool) {
        bytes32 node = keccak256(abi.encodePacked("glaux.mldsa65.roster.leaf.v1", uint8(4), hi, lo, weight));
        for (uint256 d; d < 7; ++d) {
            bytes32 sib = bytes32(siblings[d * 32:(d + 1) * 32]);
            node = ((idx >> d) & 1) == 0
                ? keccak256(abi.encodePacked(uint8(1), node, sib))
                : keccak256(abi.encodePacked(uint8(1), sib, node));
        }
        return node == rosterRoot;
    }

    function _pack32(bytes32 h) private pure returns (bytes memory) {
        uint256 v = uint256(h);
        return abi.encodePacked(
            uint64(v >> 208),
            uint64((v >> 160) & 0xffffffffffff),
            uint64((v >> 112) & 0xffffffffffff),
            uint64((v >> 64) & 0xffffffffffff),
            uint64((v >> 16) & 0xffffffffffff),
            uint64(v & 0xffff)
        );
    }

    function _processSigner(
        bytes calldata rec,
        bytes32 rosterRoot,
        uint256 i,
        StatementAcc memory acc,
        bytes memory words
    ) private pure returns (bool) {
        uint8 idx = uint8(rec[0]);
        uint32 weight = uint32(bytes4(rec[1:5]));
        bytes32 hi = bytes32(rec[5:37]);
        bytes16 lo = bytes16(rec[37:53]);
        if (idx >= 128 || weight == 0 || (acc.mode == 0 && weight != 1) || !_isCanonical48(hi, lo)) {
            return false;
        }
        if (i != 0 && (idx <= acc.prevIdx || hi < acc.prevHi || (hi == acc.prevHi && uint128(lo) <= acc.prevLo))) {
            return false;
        }
        if (!_verifyMerkle7(idx, weight, hi, lo, rec[53:277], rosterRoot)) return false;
        acc.prevIdx = idx;
        acc.prevHi = hi;
        acc.prevLo = uint128(lo);
        acc.totalWeight += weight;
        acc.batch = bytes.concat(acc.batch, hi, lo);
        bytes memory suffix = acc.suffix;
        assembly ("memory-safe") {
            let dst := add(add(words, 32), mul(i, 160))
            calldatacopy(dst, add(rec.offset, 5), 48)
            mcopy(add(dst, 48), add(suffix, 32), 112)
        }
        return true;
    }

    // Reconstruct BatchStatement::encode and the 320 repeat-last padded public field elements.
    // Internal so tests can observe a statement rejection separately from a STARK rejection.
    function _statement(bytes calldata proof, bytes32 rosterRoot, uint256 policy, uint256 count, uint256 end)
        internal
        pure
        returns (bytes memory words)
    {
        StatementAcc memory acc;
        {
            (bool okPolicy, uint256 mode, uint256 threshold) = _parsePolicy16(policy);
            if (!okPolicy) return new bytes(0);
            acc.mode = mode;
            acc.threshold = threshold;
        }
        acc.batch = abi.encodePacked("glaux.mldsa65.scheme4.batch.v1", hex"0400", uint64(count), proof[67:131]);
        acc.suffix =
            abi.encodePacked(_pack32(bytes32(proof[67:99])), _pack32(bytes32(proof[99:131])), uint64(4), uint64(1));
        words = new bytes(320 * 8);
        for (uint256 i; i < count; ++i) {
            uint256 at = 163 + i * RECORD_BYTES;
            if (!_processSigner(proof[at:at + RECORD_BYTES], rosterRoot, i, acc, words)) return new bytes(0);
        }
        if ((acc.mode == 0 ? count : acc.totalWeight) < acc.threshold) return new bytes(0);
        if (bytes32(proof[end:end + 32]) != keccak256(acc.batch)) return new bytes(0);
        assembly ("memory-safe") {
            let dst := add(add(words, 32), mul(count, 160))
            let src := sub(dst, 160)
            for {} lt(dst, add(words, 2592)) { dst := add(dst, 160) } { mcopy(dst, src, 160) }
        }
    }

    function _transcript(bytes calldata p, bytes32 publicInputsHash, bytes memory words, Replay memory r)
        private
        pure
        returns (bool)
    {
        K384.State memory state = K384.prefix(Key.PREFIX);
        K384.absorb(state, abi.encodePacked(publicInputsHash));
        K384.absorbFpSlice(state, words);
        K384.absorbCalldata(state, K384.ABSORB, p[48:96]);
        r.gamma = K384.squeezeFp3(state);
        r.beta = K384.squeezeFp3(state);
        for (uint256 i; i < words.length; i += 8) {
            uint256 k;
            assembly ("memory-safe") { k := and(mload(add(add(words, 8), i)), 0xffffffffffffffff) }
            r.publicEval = U.add(F.mul(r.publicEval, r.beta), F.fromBase(k));
        }
        K384.absorbCalldata(state, K384.ABSORB, p[96:144]);
        r.alpha = K384.squeezeFp3(state);
        K384.absorbCalldata(state, K384.ABSORB, p[144:OOD]);
        do {
            r.z = K384.squeezeFp3(state);
        } while (uint64(r.z) == 0);
        K384.absorbCalldata(state, K384.ABSORB_FP3_SLICE, p[OOD:FRI]);
        r.rho = K384.squeezeFp3(state);
        r.linear = K384.squeezeFp3(state);
        for (uint256 i; i < 3; ++i) {
            K384.absorbCalldata(state, K384.ABSORB, p[FRI + 48 * i:FRI + 48 * (i + 1)]);
            r.folds[i] = K384.squeezeFp3(state);
        }
        K384.absorbCalldata(state, K384.ABSORB_FP3_SLICE, p[FINAL:NONCE]);
        if (!K384.validNonce(state, uint64(bytes8(p[NONCE:HEADER])), 29)) return false;
        K384.absorbCalldata(state, K384.ABSORB, p[NONCE:HEADER]);
        r.draws = new uint256[](17);
        for (uint256 i; i < 17;) {
            uint256 id = K384.query(state, 22);
            uint256 j;
            while (j < i && r.draws[j] != id) ++j;
            if (j == i) r.draws[i++] = id;
        }
        return true;
    }

    function _trace(uint256 id) private pure returns (uint256) {
        return ((id & 511) << 13) | (id >> 9);
    }

    function _authenticate(bytes calldata p, uint256[] memory draws, Merkle.Level[7] memory levels)
        private
        pure
        returns (bool)
    {
        uint256[] memory ids = new uint256[](17);
        for (uint256 i; i < 17; ++i) {
            ids[i] = _trace(draws[i]);
        }
        uint256[7] memory widths = [uint256(1416), 448, 168, 168, 192, 192, 192];
        uint256[7] memory roots = [uint256(48), 0, 96, 144, FRI, FRI + 48, FRI + 96];
        uint256 at = HEADER;
        uint256 size = DOMAIN;
        for (uint256 i; i < 7; ++i) {
            if (i >= 4) size >>= 3;
            if (i > 0 && i < 4) levels[i] = Merkle.Level(levels[0].ids, levels[0].count, at, size, widths[i]);
            else levels[i] = Merkle.positions(i == 0 ? ids : draws, size, widths[i], at);
            at = Merkle.read(p, levels[i], roots[i]);
            if (at == 0) return false;
        }
        return at == p.length;
    }

    struct Deep {
        uint256[277] weights;
        uint256 current;
        uint256 shifted;
        uint256 hz;
        bytes next;
    }

    function _load(bytes calldata p, uint256 at) private pure returns (uint256 v) {
        assembly ("memory-safe") { v := shr(64, calldataload(add(p.offset, at))) }
    }

    function _prepare(bytes calldata p, Replay memory r) private pure returns (Deep memory d) {
        d.hz = U.mulBase(r.z, Key.TRACE);
        d.next = Key.NEXT;
        uint256 w = 1 << 128;
        for (uint256 i; i < 277; ++i) {
            d.weights[i] = w;
            uint256 t = F.mul(w, _load(p, OOD + i * 24));
            if (i < 247) d.current = U.add(d.current, t);
            else d.shifted = U.add(d.shifted, t);
            w = F.mul(w, r.rho);
        }
    }

    // Dot product of a base-field leaf with packed cubic powers of rho.
    // Even 177 unreduced 64 by 64 bit products fit in each accumulator.
    function _dot(bytes calldata p, uint256 at, uint256 n, uint256[277] memory weights, uint256 first)
        private
        pure
        returns (uint256 value)
    {
        assembly ("memory-safe") {
            let a := 0
            let b := 0
            let c := 0
            let ptr := add(weights, shl(5, first))
            let src := add(p.offset, at)
            for { let end := add(src, shl(3, n)) } lt(src, end) { src := add(src, 8) } {
                let x := shr(192, calldataload(src))
                let w := mload(ptr)
                a := add(a, mul(x, shr(128, w)))
                b := add(b, mul(x, and(shr(64, w), 0xffffffffffffffff)))
                c := add(c, mul(x, and(w, 0xffffffffffffffff)))
                ptr := add(ptr, 32)
            }
            value := or(shl(128, mod(a, P)), or(shl(64, mod(b, P)), mod(c, P)))
        }
    }

    function _rows(bytes calldata p, Merkle.Level[7] memory levels, Deep memory d, uint256 id)
        private
        pure
        returns (uint256 a, uint256 h)
    {
        uint256 main = Merkle.offset(levels[0], id);
        uint256 aux = Merkle.offset(levels[2], id);
        a = U.add(_dot(p, main, 177, d.weights, 0), _dot(p, Merkle.offset(levels[1], id), 56, d.weights, 177));
        uint256 q = Merkle.offset(levels[3], id);
        for (uint256 i; i < 7; ++i) {
            a = U.add(a, F.mul(d.weights[233 + i], _load(p, aux + 24 * i)));
            a = U.add(a, F.mul(d.weights[240 + i], _load(p, q + 24 * i)));
        }
        for (uint256 i; i < 30; ++i) {
            uint256 col = uint8(d.next[i]);
            uint256 v = col < 177 ? F.fromBase(_load(p, main + 8 * col) >> 128) : _load(p, aux + 24 * (col - 233));
            h = U.add(h, F.mul(d.weights[247 + i], v));
        }
    }

    function _pow(uint256 g, uint256 e) private pure returns (uint256 v) {
        assembly ("memory-safe") {
            v := 1
            for {} e { e := shr(1, e) } {
                if and(e, 1) { v := mulmod(v, g, P) }
                g := mulmod(g, g, P)
            }
        }
    }

    // Inverse radix-8 DFT followed by evaluation at beta / x_base.
    function _fold(uint256[8] memory group, uint256 ratio) private pure returns (uint256 value) {
        for (uint256 stride = 4; stride > 0; stride >>= 1) {
            for (uint256 i; i < 8; i += 2 * stride) {
                for (uint256 j; j < stride; ++j) {
                    uint256 a = group[i + j];
                    uint256 b = group[i + j + stride];
                    group[i + j] = U.add(a, b);
                    group[i + j + stride] = U.mulBase(U.sub(a, b), _pow(ROOT8, 8 - j * (4 / stride)));
                }
            }
        }
        // Decimation in frequency leaves the coefficients in bit-reversed order.
        for (uint256 i = 8; i > 0;) {
            --i;
            uint256 rev = ((i & 1) << 2) | (i & 2) | (i >> 2);
            value = U.add(F.mul(value, ratio), group[rev]);
        }
        return U.mulBase(value, P - (P - 1) / 8);
    }

    function _fri(
        bytes calldata p,
        Merkle.Level[7] memory levels,
        Replay memory r,
        uint256 id,
        uint256 x,
        uint256 expected
    ) private pure returns (bool) {
        uint256 size = DOMAIN;
        uint256[8] memory group;
        for (uint256 k; k < 3; ++k) {
            size >>= 3;
            uint256 at = Merkle.offset(levels[4 + k], id);
            for (uint256 j; j < 8; ++j) {
                group[j] = _load(p, at + j * 24);
            }
            uint256 digit = (id / size) & 7;
            if (group[digit] != expected) return false;
            uint256 inv = mulmod(G.inverse(uint64(x)), _pow(ROOT8, digit), P);
            expected = _fold(group, U.mulBase(r.folds[k], inv));
            x = _pow(x, 8);
        }
        uint256 y;
        for (uint256 i = 16; i > 0;) {
            y = U.add(U.mulBase(y, x), _load(p, FINAL + 24 * (--i)));
        }
        return y == expected;
    }

    function _verifyFri(bytes calldata p, Replay memory r) private pure returns (bool) {
        Merkle.Level[7] memory levels;
        if (!_authenticate(p, r.draws, levels)) return false;
        Deep memory d = _prepare(p, r);
        for (uint256 i; i < 17; ++i) {
            uint256 id = r.draws[i];
            uint256 x = mulmod(7, _pow(Key.LDE, id), P);
            (uint256 a, uint256 h) = _rows(p, levels, d, _trace(id));
            uint256 base = F.fromBase(x);
            a = F.mul(U.sub(a, d.current), F.inv(U.sub(base, r.z)));
            h = F.mul(U.sub(h, d.shifted), F.inv(U.sub(base, d.hz)));
            uint256 expected = F.mul(U.add(a, h), U.add(base, r.linear));
            if (!_fri(p, levels, r, id, x, expected)) return false;
        }
        return true;
    }
}
