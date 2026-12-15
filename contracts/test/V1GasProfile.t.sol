// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {TestBase, Meta} from "./TestBase.sol";
import {P2SpxAirEval} from "../src/P2SpxAirEval.sol";
import {P2SpxPrecomputed as C} from "../src/generated/P2SpxPrecomputed.sol";
import {GoldilocksExt2 as F} from "../src/lib/GoldilocksExt2.sol";
import {KeccakMultiproof as Merkle} from "../src/lib/KeccakMultiproof.sol";
import {BatchBridge} from "../src/lib/BatchBridge.sol";

/// Test-only copy of the frozen verifier with cumulative gas checkpoints.
/// Each interval includes its checkpoint bookkeeping. The production call
/// is timed separately so this overhead remains visible.
contract ProfiledV1 {
    bytes32 public immutable PROGRAM_ID;
    uint8 public immutable LEAF_SCHEME_ID;
    uint8 public immutable BLOWUP;
    uint8 public immutable QUERIES;
    uint8 public immutable GRINDING;
    address public immutable AIR_EVAL;
    bytes32 private immutable ROOT1;
    bytes32 private immutable ROOT2;
    bytes32 private immutable ROOT4;
    uint256 internal constant PERIOD = 1 << 20;

    /// @dev The three trusted roots are in padded slot order 1, 2, 4.
    constructor(
        bytes32 programId,
        uint8 leafSchemeId,
        uint8 blowup,
        uint8 queries,
        uint8 grindingBits,
        bytes32[3] memory preprocessedRoots,
        address airEval
    ) {
        require(programId != 0 && leafSchemeId == 3 && blowup == 16);
        require(queries >= 19 && grindingBits >= 24 && grindingBits <= 32);
        require(preprocessedRoots[0] == C.PREPROCESSED_ROOT_V1_N1);
        require(preprocessedRoots[1] == C.PREPROCESSED_ROOT_V1_N2);
        require(preprocessedRoots[2] == C.PREPROCESSED_ROOT_V1_N4);
        require(airEval.codehash == keccak256(type(P2SpxAirEval).runtimeCode));
        PROGRAM_ID = programId;
        LEAF_SCHEME_ID = leafSchemeId;
        BLOWUP = blowup;
        QUERIES = queries;
        GRINDING = grindingBits;
        AIR_EVAL = airEval;
        ROOT1 = preprocessedRoots[0];
        ROOT2 = preprocessedRoots[1];
        ROOT4 = preprocessedRoots[2];
    }

    struct Proof {
        uint256[8] checkpoints;
        uint256 size;
        uint64 generator;
        bytes32 fixedRoot;
        uint128 z;
        uint128 hz;
        uint128 lambda;
        uint128[169] ood;
        uint128[169] weights;
        uint128 atZ;
        uint128 atHz;
        uint256 rounds;
        bytes32[4] roots;
        uint128[4] beta;
        uint256 poly;
        uint256 polyLength;
        uint256 cursor;
        uint256[] queries;
        uint128[] expected;
        uint128[] denominators;
    }

    function profile(bytes32 publicInputsHash, bytes calldata proof) external view returns (uint256[8] memory) {
        uint256 start = gasleft();
        BatchBridge.Statement memory s;
        if (!BatchBridge.parse(proof, PROGRAM_ID, publicInputsHash, LEAF_SCHEME_ID, s)) revert();
        bytes calldata p = proof[s.end:];
        if (
            p.length < 2772 || p[0] != 0x01 || uint8(p[1]) != BLOWUP || uint8(p[2]) != QUERIES
                || uint8(p[3]) != GRINDING
        ) {
            revert();
        }
        Proof memory t;
        t.checkpoints[0] = start;
        t.checkpoints[1] = gasleft();
        t.size = s.slots * PERIOD;
        t.generator = s.slots == 1 ? C.ROOT_SLOT_16 : s.slots == 2 ? C.ROOT_SLOT_32 : C.ROOT_SLOT_64;
        t.fixedRoot = s.slots == 1 ? ROOT1 : s.slots == 2 ? ROOT2 : ROOT4;
        bytes32 state = keccak256(
            abi.encodePacked(
                uint8(2),
                keccak256("glaux.p2spx.stark.v1"),
                p[:4],
                C.CONSTANTS_DIGEST,
                t.fixedRoot,
                publicInputsHash,
                s.digest
            )
        );
        if (!_ood(p, s, t, state)) revert();
        t.checkpoints[4] = gasleft();
        require(_open(p, t));
        t.checkpoints[6] = gasleft();
        require(_fri(p, t) && t.cursor == p.length);
        t.checkpoints[7] = gasleft();
        return t.checkpoints;
    }

    function _challenge(bytes32 state, uint8 tag, uint8 index) private pure returns (uint128) {
        uint256 a = uint256(keccak256(abi.encodePacked(tag, state, index, uint8(0)))) % F.P;
        uint256 offset = tag & 1;
        uint256 b = uint256(keccak256(abi.encodePacked(tag, state, index, uint8(1)))) % (F.P - offset) + offset;
        // Both components are reduced modulo the 64-bit prime.
        // forge-lint: disable-next-line(unsafe-typecast)
        return uint128((a << 64) | b);
    }

    // Only called on authenticated leaf payloads or length-checked fixed sections.
    function _read(bytes calldata p, uint256 at) private pure returns (uint128 v) {
        assembly ("memory-safe") { v := shr(128, calldataload(add(p.offset, at))) }
    }

    function _ood(bytes calldata p, BatchBridge.Statement memory s, Proof memory t, bytes32 state)
        private
        view
        returns (bool)
    {
        if (!Merkle.canonical(p[68:2772])) return false;
        state = keccak256(abi.encodePacked(uint8(3), state, p[4:36]));
        uint128 alpha = _challenge(state, 16, 0);
        state = keccak256(abi.encodePacked(uint8(4), state, p[36:68]));
        t.z = _challenge(state, 17, 0);
        t.hz = F.scale(t.z, s.slots == 1 ? C.ROOT_SLOT : s.slots == 2 ? C.ROOT_SLOT_2 : C.ROOT_SLOT_4);
        for (uint256 i; i < 169; ++i) {
            t.ood[i] = _read(p, 68 + 16 * i);
        }
        t.checkpoints[2] = gasleft();
        uint128 zn = F.pow(t.z, s.slots * 65536);
        uint128 q;
        for (uint256 i = 131; i > 124;) {
            q = F.add(F.mul(q, zn), t.ood[--i]);
        }
        if (F.mul(q, F.sub(zn, F.ONE)) != P2SpxAirEval(AIR_EVAL).evaluate(t.ood, s.words, s.slots, t.z, alpha)) {
            return false;
        }
        state = keccak256(abi.encodePacked(uint8(5), state, p[68:2772]));
        _weights(t, _challenge(state, 18, 0));
        t.checkpoints[3] = gasleft();
        t.lambda = _challenge(state, 20, 0);
        return _commits(p, t, state);
    }

    function _weights(Proof memory t, uint128 rho) private pure {
        uint128 w = F.ONE;
        for (uint256 i; i < 169; ++i) {
            t.weights[i] = w;
            uint128 term = F.mul(w, t.ood[i]);
            if (i >= 62 && i < 124) t.atHz = F.add(t.atHz, term);
            else t.atZ = F.add(t.atZ, term);
            w = F.mul(w, rho);
        }
    }

    function _commits(bytes calldata p, Proof memory t, bytes32 state) private view returns (bool) {
        t.rounds = t.size == PERIOD ? 3 : 4;
        t.polyLength = t.size == 2 * PERIOD ? 8 : 16;
        t.poly = 2772 + 32 * t.rounds;
        uint256 nonce = t.poly + t.polyLength * 16;
        t.cursor = nonce + 8;
        if (t.cursor > p.length || !Merkle.canonical(p[t.poly:nonce])) return false;
        for (uint8 r; r < t.rounds; ++r) {
            uint256 at = 2772 + 32 * uint256(r);
            t.roots[r] = bytes32(p[at:at + 32]);
            state = keccak256(abi.encodePacked(uint8(6), state, t.roots[r]));
            t.beta[r] = _challenge(state, 19, 2 + r);
        }
        state = keccak256(abi.encodePacked(uint8(7), state, p[t.poly:nonce]));
        state = keccak256(abi.encodePacked(uint8(8), state, p[nonce:t.cursor]));
        if (uint256(state) >> (256 - uint256(GRINDING)) != 0) return false;
        t.queries = new uint256[](QUERIES);
        uint256 count;
        for (uint256 i; count < QUERIES; ++i) {
            if (i > type(uint32).max) return false;
            bytes32 draw;
            if (i < 256) {
                // Draws below 256 use the one-byte encoding.
                // forge-lint: disable-next-line(unsafe-typecast)
                draw = keccak256(abi.encodePacked(uint8(9), state, uint8(i)));
            } else {
                // The loop rejects counter exhaustion above.
                // forge-lint: disable-next-line(unsafe-typecast)
                draw = keccak256(abi.encodePacked(uint8(9), state, uint32(i)));
            }
            count = _insert(t.queries, count, uint256(draw) % t.size);
        }
        return true;
    }

    function _insert(uint256[] memory ids, uint256 count, uint256 x) private pure returns (uint256) {
        uint256 i = count;
        while (i != 0 && ids[i - 1] > x) --i;
        if (i != 0 && ids[i - 1] == x) return count;
        for (uint256 j = count; j > i; --j) {
            ids[j] = ids[j - 1];
        }
        ids[i] = x;
        return count + 1;
    }

    function _project(uint256[] memory queries, uint256 size) internal pure returns (uint256[] memory ids) {
        ids = new uint256[](queries.length);
        uint256 count;
        for (uint256 i; i < queries.length; ++i) {
            count = _insert(ids, count, queries[i] % size);
        }
        assembly ("memory-safe") { mstore(ids, count) }
    }

    // The projected set is built from these same queries.
    function _index(uint256[] memory ids, uint256 x) internal pure returns (uint256 i) {
        while (ids[i] != x) ++i;
    }

    struct Rows {
        uint256 main;
        uint256 quot;
        uint256 prep;
        uint256[] ids;
    }

    function _open(bytes calldata p, Proof memory t) private view returns (bool) {
        Rows memory rows;
        rows.main = t.cursor + 4;
        t.cursor = Merkle.read(p, t.cursor, bytes32(p[4:36]), 0, t.size, 496, t.queries);
        if (t.cursor == 0) return false;
        rows.quot = t.cursor + 4;
        t.cursor = Merkle.read(p, t.cursor, bytes32(p[36:68]), 1, t.size, 112, t.queries);
        if (t.cursor == 0) return false;
        rows.prep = t.cursor + 4;
        rows.ids = _project(t.queries, PERIOD);
        t.cursor = Merkle.read(p, t.cursor, t.fixedRoot, 255, PERIOD, 304, rows.ids);
        if (t.cursor == 0) return false;
        t.checkpoints[5] = gasleft();
        t.expected = new uint128[](t.queries.length);
        t.denominators = new uint128[](t.queries.length);
        for (uint256 i; i < t.queries.length; ++i) {
            _deep(p, t, rows, i);
            rows.main += 496;
            rows.quot += 112;
        }
        return true;
    }

    function _deep(bytes calldata p, Proof memory t, Rows memory rows, uint256 i) private pure {
        uint128 a = F.sub(0, t.atZ);
        uint128 b = F.sub(0, t.atHz);
        uint256 at = rows.prep + 304 * _index(rows.ids, t.queries[i] % PERIOD);
        unchecked {
            for (uint256 j; j < 62; ++j) {
                uint64 v = uint64(_read(p, rows.main + j * 8) >> 64);
                a = F.add(a, F.scale(t.weights[j], v));
                b = F.add(b, F.scale(t.weights[62 + j], v));
            }
            for (uint256 j; j < 7; ++j) {
                a = F.add(a, F.mul(t.weights[124 + j], _read(p, rows.quot + j * 16)));
            }
            for (uint256 j; j < 38; ++j) {
                a = F.add(a, F.scale(t.weights[131 + j], uint64(_read(p, at + j * 8) >> 64)));
            }
        }
        uint128 x = F.lift(uint64(mulmod(7, F.power(t.generator, t.queries[i]), F.P)));
        uint128 d = F.sub(x, t.z);
        uint128 e = F.sub(x, t.hz);
        t.expected[i] = F.mul(F.add(x, t.lambda), F.add(F.mul(a, e), F.mul(b, d)));
        t.denominators[i] = F.mul(d, e);
    }

    struct Round {
        uint256 size;
        uint256 arity;
        uint256 count;
        uint256 start;
        uint256[] ids;
        uint64 offset;
        uint64 root;
    }

    function _fri(bytes calldata p, Proof memory t) private pure returns (bool) {
        Round memory r;
        r.offset = 7;
        r.root = t.generator;
        r.size = t.size;
        for (uint256 j; j < t.rounds; ++j) {
            r.arity = j == 3 ? 4 : 16;
            r.count = r.size / r.arity;
            r.ids = _project(t.queries, r.count);
            r.start = t.cursor + 4;
            t.cursor = Merkle.read(p, t.cursor, t.roots[j], 2 + j, r.count, 16 * r.arity, r.ids);
            if (t.cursor == 0 || !_round(p, t, r, j)) return false;
            r.offset = F.power(r.offset, r.arity);
            r.root = F.power(r.root, r.arity);
            r.size = r.count;
        }
        for (uint256 i; i < t.queries.length; ++i) {
            uint64 x = _point(r, t.queries[i] % r.size);
            uint128 v;
            for (uint256 j = t.polyLength; j > 0;) {
                v = F.add(F.scale(v, x), _read(p, t.poly + 16 * (--j)));
            }
            if (v != t.expected[i]) return false;
        }
        return true;
    }

    function _point(Round memory r, uint256 i) private pure returns (uint64) {
        return uint64(mulmod(r.offset, F.power(r.root, i), F.P));
    }

    function _round(bytes calldata p, Proof memory t, Round memory r, uint256 j) private pure returns (bool) {
        for (uint256 i; i < t.queries.length; ++i) {
            uint256 index = t.queries[i] % r.size;
            uint256 base = index % r.count;
            uint256 at = r.start + 16 * r.arity * _index(r.ids, base);
            uint128 entry = _read(p, at + 16 * (index / r.count));
            if (j == 0) entry = F.mul(entry, t.denominators[i]);
            if (entry != t.expected[i]) return false;
            uint128 point = F.scale(t.beta[j], F.inverse(_point(r, base)));
            t.expected[i] = _fold(p, at, r.arity, point);
        }
        return true;
    }

    /// Fused radix-2 inverse DFT and evaluation. Pair f(w) with f(-w)
    /// to obtain even + (point / w) * odd difference. Square the evaluation
    /// point and generator at each stage and apply 1/arity only once.
    function _fold(bytes calldata p, uint256 at, uint256 arity, uint128 point) private pure returns (uint128) {
        uint128[16] memory v;
        unchecked {
            for (uint256 i; i < arity; ++i) {
                v[i] = _read(p, at + i * 16);
            }
            uint64 step = arity == 16 ? C.INV_ROOT_16 : C.INV_ROOT_4;
            for (uint256 h = arity / 2; h > 0; h >>= 1) {
                uint128 w = point;
                for (uint256 i; i < h; ++i) {
                    uint128 a = v[i];
                    uint128 b = v[i + h];
                    v[i] = F.add(F.add(a, b), F.mul(w, F.sub(a, b)));
                    w = F.scale(w, step);
                }
                point = F.square(point);
                step = uint64(mulmod(step, step, F.P));
            }
            return F.scale(v[0], arity == 16 ? C.INV_16 : C.INV_4);
        }
    }
}

contract V1GasProfile is TestBase {
    ProfiledV1 private profiler;

    function setUp() public override {
        super.setUp();
        profiler = ProfiledV1(
            deploy(
                "V1GasProfile.t.sol:ProfiledV1", abi.encode(Meta.PROGRAM_ID, Meta.SCHEME_ID, 16, 19, 24, roots(), air)
            )
        );
    }

    function measure(uint256 count) private {
        (Meta.Vector memory v, bytes memory proof) = vector(count);
        require(verifier.verifyProof(v.publicInputsHash, proof));
        emit log_named_uint("frozen verifyProof", callGas());
        uint256[8] memory g = profiler.profile(v.publicInputsHash, proof);
        emit log_named_uint("bridge and calldata decode", g[0] - g[1]);
        emit log_named_uint("initial transcript, challenges and OOD decode", g[1] - g[2]);
        emit log_named_uint("AIR, OOD identity and DEEP weights", g[2] - g[3]);
        emit log_named_uint("FRI challenges, PoW and query draws", g[3] - g[4]);
        emit log_named_uint("trace and quotient Merkle openings", g[4] - g[5]);
        emit log_named_uint("DEEP evaluations", g[5] - g[6]);
        emit log_named_uint("FRI folds, Merkle openings and terminal polynomial", g[6] - g[7]);
        emit log_named_uint("checkpoint total", g[0] - g[7]);
    }

    function testProfileN1() public {
        measure(1);
    }

    function testProfileN4() public {
        measure(4);
    }
}
