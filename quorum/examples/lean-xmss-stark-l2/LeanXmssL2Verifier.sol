// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {QuorumFp4Field as F} from "../../contracts/src/QuorumFp4Field.sol";
import {ILeanXmssL2AirEval, LeanXmssL2AirEval, LeanXmssL2Constants as C} from "./LeanXmssL2AirEval.sol";

interface ILeanXmssL2Verifier {
    function PROGRAM_ID() external pure returns (bytes32);

    function verifyQuorumProof(bytes32 rosterRoot, bytes32 actionDigest, uint256 policy, bytes calldata proof)
        external
        view
        returns (bool);
}

/// @notice Single-Statement L2 STARK verifier (`K320` + `Fp4`) for up to `C = 16` distinct-key
///         `leanXMSS` (`H = 32`, `GoldilocksPoseidon2W12`) approvals.
/// @dev Unaudited research benchmark for a STATEFUL signature scheme.
///      Zero storage, zero `CLZ`, zero `MODEXP`, `<= 24,576 B` runtime, Prague == Osaka identical.
///      Codehash-pins `LeanXmssL2AirEval` at deployment and re-checks `EXTCODEHASH` on every call.
contract LeanXmssL2Verifier is ILeanXmssL2Verifier {
    error InvalidAirEval();

    uint256 private constant P = 0xffffffff00000001;
    uint256 private constant MASK = 0xffffffffffffffff;

    // Roster & wire constants
    bytes1 public constant ROSTER_LEAF_TAG = 0x00;
    uint256 public constant CAPACITY = 16;
    uint256 public constant ROSTER_DEPTH = 7;
    uint256 public constant ROSTER_SIZE = 128;
    uint256 public constant PUBLIC_KEY_BYTES = 56;
    uint256 public constant SIBLINGS_BYTES = ROSTER_DEPTH * 32; // 224 B
    uint256 public constant EPOCH_OFFSET = 1 + PUBLIC_KEY_BYTES + SIBLINGS_BYTES; // 281
    uint256 public constant RECORD_BYTES = EPOCH_OFFSET + 4; // 285 B
    uint64 public constant PARAM_ID_H32 = 0x02640020;

    // L2 STARK geometry & header offsets
    uint256 private constant MAIN_COLS = 185;
    uint256 private constant PREP_COLS = 58;
    uint256 private constant AUX_COLS = 7;
    uint256 private constant QUOT_COLS = 7;
    uint256 private constant WIDTH = MAIN_COLS + PREP_COLS + AUX_COLS; // 250
    uint256 private constant SPLIT = WIDTH + QUOT_COLS; // 257
    uint256 private constant NEXT_LEN = 32;
    uint256 private constant OOD_LEN = SPLIT + NEXT_LEN; // 289
    uint256 private constant QUERIES = 25;
    uint8 private constant QUERY_BITS = 23;
    uint8 private constant GRINDING_BITS = 22;
    uint256 private constant FINAL_LEN = 32;

    uint256 private constant L2_OOD_START = 120; // 3 * 40 B (main, aux, quotient)
    uint256 private constant L2_OOD_BYTES = OOD_LEN * 32; // 9,248 B
    uint256 private constant L2_FRI_ROOTS_START = L2_OOD_START + L2_OOD_BYTES; // 9,368
    uint256 private constant L2_FINAL_START = L2_FRI_ROOTS_START + 3 * 40; // 9,488
    uint256 private constant L2_NONCE_START = L2_FINAL_START + FINAL_LEN * 32; // 10,512
    uint256 public constant L2_HEADER_BYTES = L2_NONCE_START + 8; // 10,520

    address public immutable AIR_EVAL;
    bytes32 public immutable AIR_EVAL_CODE_HASH;

    struct K384State {
        bytes32 hi;
        uint128 lo;
    }

    struct Challenges {
        uint256 gamma;
        uint256 beta;
        uint256 alpha;
        uint256 z;
        uint256 rho;
        uint256 linear;
        uint256[3] friBeta;
        uint256[QUERIES] draws;
    }

    struct Level {
        uint256[] ids;
        uint256 count;
        uint256 start;
        uint256 size;
        uint256 width;
    }

    struct DeepData {
        uint256[OOD_LEN] powers;
        uint256 current;
        uint256 shifted;
        uint256 hz;
        uint256[8] roots;
    }

    struct K320Node {
        uint256 id;
        bytes32 hi;
        uint64 lo;
    }

    constructor(address airEval_) {
        bool invalidCode;
        assembly ("memory-safe") {
            extcodecopy(airEval_, 0, 0, 1)
            invalidCode := or(iszero(extcodesize(airEval_)), eq(byte(0, mload(0)), 0xef))
        }
        if (invalidCode) revert InvalidAirEval();
        bytes32 expected = keccak256(type(LeanXmssL2AirEval).runtimeCode);
        if (airEval_.codehash != expected) revert InvalidAirEval();
        AIR_EVAL = airEval_;
        AIR_EVAL_CODE_HASH = expected;
    }

    function PROGRAM_ID() external pure override returns (bytes32) {
        return C.PROGRAM_ID;
    }

    /// @notice Parse version-1 count-mode policy (`C = 16`, depth `7`, `1 <= k <= 16`, `epoch != 0`).
    function thresholdOf(uint256 policy) public pure returns (uint256 k) {
        if (
            (policy >> 248) != 1 || ((policy >> 240) & 0xff) != 0 || ((policy >> 232) & 0xff) != ROSTER_DEPTH
                || ((policy >> 224) & 0xff) != CAPACITY || ((policy >> 192) & 0xffffffff) != 0
        ) {
            return 0;
        }
        k = (policy >> 160) & 0xffffffff;
        if (k == 0 || k > CAPACITY) return 0;
        uint256 policyEpoch = (policy >> 96) & 0xffffffffffffffff;
        if (policyEpoch == 0 || (policy & type(uint96).max) != 0) return 0;
    }

    /// @notice Canonically pack `actionDigest` into 5 little-endian Goldilocks words (`4 x 56-bit + 1 x 32-bit`),
    ///         matching `lean_xmss_poseidon::message_words` byte-for-byte.
    function messageWords(bytes32 actionDigest) public pure returns (uint64[5] memory words) {
        unchecked {
            for (uint256 i; i < 5; ++i) {
                uint256 start = 7 * i;
                uint256 len = i == 4 ? 4 : 7;
                uint64 acc = 0;
                for (uint256 m; m < len; ++m) {
                    acc |= uint64(uint8(actionDigest[start + m])) << uint64(8 * m);
                }
                words[i] = acc;
            }
        }
    }

    /// @notice Expose `K384Transcript::squeeze_fp4` (`0x0f` transition + four `0x05` draws) for vector testing.
    function squeezeQuarticForTest(bytes32 stateHi, uint128 stateLo)
        external
        pure
        returns (uint256 challenge, bytes32 nextHi, uint128 nextLo)
    {
        K384State memory st = K384State(stateHi, stateLo);
        challenge = _squeezeFp4(st);
        return (challenge, st.hi, st.lo);
    }

    function verifyQuorumProof(bytes32 rosterRoot, bytes32 actionDigest, uint256 policy, bytes calldata proof)
        external
        view
        override
        returns (bool)
    {
        // Fail closed if placeholder VK constants have not been generated yet or helper code drifted.
        if (C.L2_FIXED_ROOT_HI == bytes32(0) || rosterRoot == bytes32(0)) return false;
        if (AIR_EVAL.codehash != AIR_EVAL_CODE_HASH) return false;

        uint256 k = thresholdOf(policy);
        if (k == 0) return false;
        uint256 prefixBytes = k * RECORD_BYTES;
        if (proof.length < prefixBytes + L2_HEADER_BYTES) return false;

        if (!_checkRoster(rosterRoot, proof[:prefixBytes])) return false;
        bytes32 stmtHash = _computeStatementHash(rosterRoot, actionDigest, policy, k, proof[:prefixBytes]);
        bytes memory publicBytes = _buildPublicBytes(actionDigest, k, proof[:prefixBytes]);

        bytes calldata l2 = proof[prefixBytes:];
        if (!_canonicalFp4Slice(l2[L2_OOD_START:L2_FRI_ROOTS_START])) return false;
        if (!_canonicalFp4Slice(l2[L2_FINAL_START:L2_NONCE_START])) return false;

        Challenges memory c;
        if (!_replayL2Transcript(stmtHash, publicBytes, l2, c)) return false;

        uint256 publicEval = _publicEval(publicBytes, c.beta);
        if (!_callAirEval(l2[L2_OOD_START:L2_FRI_ROOTS_START], c.z, c.gamma, c.beta, c.alpha, publicEval)) {
            return false;
        }
        return _verifyK320MultiproofAndFri(l2, c);
    }

    function _checkRoster(bytes32 rosterRoot, bytes calldata records) private pure returns (bool) {
        bytes32[CAPACITY] memory keyHashes;
        uint256 count = 0;
        uint256 nextIndex = 0;
        for (uint256 off; off < records.length; off += RECORD_BYTES) {
            uint256 idx = uint8(records[off]);
            if (idx < nextIndex || idx >= ROSTER_SIZE) return false;
            nextIndex = idx + 1;

            if (!_canonicalFpWords(records[off + 1:off + 1 + PUBLIC_KEY_BYTES])) return false;
            if (_rosterRoot(idx, records[off + 1:off + EPOCH_OFFSET]) != rosterRoot) return false;

            bytes32 kh = keccak256(records[off + 1:off + 1 + PUBLIC_KEY_BYTES]);
            for (uint256 prev; prev < count; ++prev) {
                if (keyHashes[prev] == kh) return false;
            }
            keyHashes[count++] = kh;
        }
        return true;
    }

    function _computeStatementHash(
        bytes32 rosterRoot,
        bytes32 actionDigest,
        uint256 policy,
        uint256 k,
        bytes calldata records
    ) private pure returns (bytes32) {
        bytes memory stmtPreimage = new bytes(128 + k * 61);
        bytes32 pid = C.PROGRAM_ID;
        assembly ("memory-safe") {
            let p := add(stmtPreimage, 32)
            mstore(p, pid)
            mstore(add(p, 32), rosterRoot)
            mstore(add(p, 64), actionDigest)
            mstore(add(p, 96), policy)
            for { let s := 0 } lt(s, k) { s := add(s, 1) } {
                let recPtr := add(records.offset, mul(s, 285))
                let dst := add(add(p, 128), mul(s, 61))
                calldatacopy(dst, recPtr, 57)
                calldatacopy(add(dst, 57), add(recPtr, 281), 4)
            }
        }
        return keccak256(stmtPreimage);
    }

    function _buildPublicBytes(bytes32 actionDigest, uint256 k, bytes calldata records)
        private
        pure
        returns (bytes memory publicBytes)
    {
        uint64[5] memory msgLimbs = messageWords(actionDigest);
        uint256 msgWord0 = (uint256(msgLimbs[0]) << 192) | (uint256(msgLimbs[1]) << 128) | (uint256(msgLimbs[2]) << 64)
            | uint256(msgLimbs[3]);
        uint256 limb4Shifted = uint256(msgLimbs[4]) << 192;
        publicBytes = new bytes(CAPACITY * 15 * 8); // 1,920 B
        for (uint256 slot; slot < CAPACITY; ++slot) {
            uint256 srcSlot = slot < k ? slot : (k - 1);
            uint256 recOff = srcSlot * RECORD_BYTES;
            uint256 epochWord = uint256(uint32(bytes4(records[recOff + EPOCH_OFFSET:recOff + RECORD_BYTES])));
            uint256 slotDst = slot * 120;
            uint256 tailWord = limb4Shifted | (epochWord << 128) | (uint256(PARAM_ID_H32) << 64) | 1;
            assembly ("memory-safe") {
                let dst := add(add(publicBytes, 32), slotDst)
                calldatacopy(dst, add(add(records.offset, recOff), 1), 56)
                mstore(add(dst, 56), msgWord0)
                mstore(add(dst, 88), tailWord)
            }
        }
    }

    function _rosterRoot(uint256 index, bytes calldata member) private pure returns (bytes32 node) {
        node = keccak256(abi.encodePacked(ROSTER_LEAF_TAG, member[:PUBLIC_KEY_BYTES]));
        for (uint256 at = PUBLIC_KEY_BYTES; at < member.length; at += 32) {
            assembly ("memory-safe") {
                let sibling := calldataload(add(member.offset, at))
                switch and(index, 1)
                case 0 {
                    mstore(0, node)
                    mstore(32, sibling)
                }
                default {
                    mstore(0, sibling)
                    mstore(32, node)
                }
                node := keccak256(0, 64)
            }
            index >>= 1;
        }
    }

    function _canonicalFpWords(bytes calldata slice) private pure returns (bool ok) {
        if ((slice.length & 7) != 0) return false;
        assembly ("memory-safe") {
            ok := 1
            let end := add(slice.offset, slice.length)
            for { let ptr := slice.offset } lt(ptr, end) { ptr := add(ptr, 8) } {
                if iszero(lt(shr(192, calldataload(ptr)), P)) {
                    ok := 0
                    break
                }
            }
        }
    }

    function _canonicalFp4Slice(bytes calldata slice) private pure returns (bool) {
        return (slice.length & 31) == 0 && _canonicalFpWords(slice);
    }

    function _publicEval(bytes memory publicBytes, uint256 beta) private pure returns (uint256 acc) {
        for (uint256 off; off < 1920; off += 8) {
            uint256 w;
            assembly ("memory-safe") {
                w := and(mload(add(add(publicBytes, 8), off)), MASK)
            }
            acc = F.add(F.mul(acc, beta), F.fromBase(w));
        }
    }

    function _callAirEval(bytes calldata ood, uint256 z, uint256 gamma, uint256 beta, uint256 alpha, uint256 publicEval)
        private
        view
        returns (bool valid)
    {
        address target = AIR_EVAL;
        if (target.codehash != AIR_EVAL_CODE_HASH) return false;
        bytes memory input = abi.encodeCall(ILeanXmssL2AirEval.evaluate, (ood, z, gamma, beta, alpha, publicEval));
        assembly ("memory-safe") {
            let success := staticcall(gas(), target, add(input, 32), mload(input), 0, 32)
            valid := and(and(success, eq(returndatasize(), 32)), eq(mload(0), 1))
        }
    }

    // --- K320 / K384 Fiat-Shamir Transcript ---

    function _absorbMemory(K384State memory st, uint8 tag, bytes memory payload) private pure {
        bytes32 hi = st.hi;
        uint128 lo = st.lo;
        assembly ("memory-safe") {
            let free := mload(64)
            let len := mload(payload)
            mstore8(free, 0x80)
            mstore8(add(free, 1), tag)
            mstore(add(free, 2), hi)
            mstore(add(free, 34), shl(128, lo))
            mcopy(add(free, 50), add(payload, 32), len)
            let total := add(50, len)
            hi := keccak256(free, total)
            mstore8(free, 0x81)
            lo := shr(128, keccak256(free, total))
        }
        st.hi = hi;
        st.lo = lo;
    }

    function _absorbCalldata(K384State memory st, uint8 tag, bytes calldata payload) private pure {
        bytes32 hi = st.hi;
        uint128 lo = st.lo;
        assembly ("memory-safe") {
            let free := mload(64)
            let len := payload.length
            mstore8(free, 0x80)
            mstore8(add(free, 1), tag)
            mstore(add(free, 2), hi)
            mstore(add(free, 34), shl(128, lo))
            calldatacopy(add(free, 50), payload.offset, len)
            let total := add(50, len)
            hi := keccak256(free, total)
            mstore8(free, 0x81)
            lo := shr(128, keccak256(free, total))
        }
        st.hi = hi;
        st.lo = lo;
    }

    function _squeezeFp4(K384State memory st) private pure returns (uint256 x) {
        bytes32 hi = st.hi;
        uint128 lo = st.lo;
        assembly ("memory-safe") {
            function step() -> h {
                mstore8(0, 0x80)
                h := keccak256(0, 50)
                mstore8(0, 0x81)
                mstore(34, keccak256(0, 50))
                mstore(2, h)
            }
            let saved := mload(64)
            mstore(2, hi)
            mstore(34, shl(128, lo))
            // Mandatory 0x0f quartic domain transition before the four 0x05 draws.
            mstore8(1, 0x0f)
            pop(step())
            mstore8(1, 0x05)
            for { let i := 0 } lt(i, 4) {} {
                let v := shr(192, step())
                if lt(v, P) {
                    x := or(shl(64, x), v)
                    i := add(i, 1)
                }
            }
            hi := mload(2)
            lo := shr(128, mload(34))
            mstore(64, saved)
        }
        st.hi = hi;
        st.lo = lo;
    }

    function _validNonce(K384State memory st, uint64 nonce, uint8 bits) private pure returns (bool ok) {
        bytes32 hi = st.hi;
        uint128 lo = st.lo;
        assembly ("memory-safe") {
            let free := mload(64)
            mstore8(free, 0x80)
            mstore8(add(free, 1), 0x07)
            mstore(add(free, 2), hi)
            mstore(add(free, 34), or(shl(128, lo), shl(64, nonce)))
            let d := keccak256(free, 58)
            ok := iszero(shr(sub(256, bits), d))
        }
    }

    function _queryDraw(K384State memory st, uint8 bits) private pure returns (uint256 draw) {
        bytes32 hi = st.hi;
        uint128 lo = st.lo;
        assembly ("memory-safe") {
            let free := mload(64)
            mstore8(free, 0x80)
            mstore8(add(free, 1), 0x06)
            mstore(add(free, 2), hi)
            mstore(add(free, 34), shl(128, lo))
            mstore8(add(free, 50), bits)
            hi := keccak256(free, 51)
            mstore8(free, 0x81)
            lo := shr(128, keccak256(free, 51))
            draw := and(shr(192, hi), sub(shl(bits, 1), 1))
        }
        st.hi = hi;
        st.lo = lo;
    }

    function _replayL2Transcript(bytes32 stmtHash, bytes memory publicBytes, bytes calldata l2, Challenges memory c)
        private
        pure
        returns (bool)
    {
        K384State memory st = K384State(C.L2_VK_PREFIX_HI, C.L2_VK_PREFIX_LO);
        _absorbMemory(st, 0x04, abi.encodePacked(stmtHash));
        _absorbMemory(st, 0x0b, publicBytes);
        _absorbCalldata(st, 0x04, l2[0:40]); // main
        c.gamma = _squeezeFp4(st);
        c.beta = _squeezeFp4(st);
        _absorbCalldata(st, 0x04, l2[40:80]); // aux
        c.alpha = _squeezeFp4(st);
        _absorbCalldata(st, 0x04, l2[80:120]); // quotient
        uint256 z = _squeezeFp4(st);
        while (uint64(z) == 0) {
            z = _squeezeFp4(st);
        }
        c.z = z;

        _absorbCalldata(st, 0x0e, l2[L2_OOD_START:L2_FRI_ROOTS_START]);
        c.rho = _squeezeFp4(st);
        c.linear = _squeezeFp4(st);
        for (uint256 i; i < 3; ++i) {
            _absorbCalldata(st, 0x04, l2[L2_FRI_ROOTS_START + 40 * i:L2_FRI_ROOTS_START + 40 * (i + 1)]);
            c.friBeta[i] = _squeezeFp4(st);
        }
        _absorbCalldata(st, 0x0e, l2[L2_FINAL_START:L2_NONCE_START]);

        uint64 nonce = uint64(bytes8(l2[L2_NONCE_START:L2_HEADER_BYTES]));
        if (!_validNonce(st, nonce, GRINDING_BITS)) return false;
        _absorbCalldata(st, 0x04, l2[L2_NONCE_START:L2_HEADER_BYTES]);

        uint256 count = 0;
        while (count < QUERIES) {
            uint256 id = _queryDraw(st, QUERY_BITS);
            bool dup = false;
            for (uint256 j; j < count; ++j) {
                if (c.draws[j] == id) {
                    dup = true;
                    break;
                }
            }
            if (!dup) {
                c.draws[count++] = id;
            }
        }
        return true;
    }

    // --- K320 Deduplicated Multiproof + Quartic DEEP + 3-Round Radix-8 FRI ---

    function _positions(uint256[QUERIES] memory draws, uint256 size, uint256 width, uint256 start, bool cosets)
        private
        pure
        returns (Level memory l)
    {
        uint256[] memory ids = new uint256[](QUERIES);
        uint256 count = 0;
        for (uint256 d; d < QUERIES; ++d) {
            uint256 id = draws[d] & (size - 1);
            if (cosets) {
                // n = 16,384 = 2^14, b = size >> 14 = 512: position(id, n, b) = ((id & 511) << 14) | (id >> 9).
                uint256 b = size >> 14;
                id = ((id & (b - 1)) << 14) | (id / b);
            }
            uint256 pos = count;
            bool exists = false;
            for (uint256 j; j < count; ++j) {
                if (ids[j] == id) {
                    exists = true;
                    break;
                }
                if (ids[j] > id) {
                    pos = j;
                    break;
                }
            }
            if (exists) continue;
            for (uint256 j = count; j > pos; --j) {
                ids[j] = ids[j - 1];
            }
            ids[pos] = id;
            ++count;
        }
        l = Level(ids, count, start, size, width);
    }

    function _leafIndex(Level memory l, uint256 draw, bool cosets) private pure returns (uint256 idx) {
        uint256 id = draw & (l.size - 1);
        if (cosets) {
            uint256 b = l.size >> 14;
            id = ((id & (b - 1)) << 14) | (id / b);
        }
        uint256 lo = 0;
        uint256 hi = l.count;
        while (lo < hi) {
            uint256 mid = (lo + hi) >> 1;
            uint256 v = l.ids[mid];
            if (v == id) return mid;
            if (v < id) lo = mid + 1;
            else hi = mid;
        }
        revert();
    }

    function _hashK320Leaf(bytes calldata l2, uint256 leafOff, uint256 width)
        private
        pure
        returns (bytes32 h0, uint64 h1)
    {
        assembly ("memory-safe") {
            let free := mload(64)
            mstore8(free, 0x80)
            mstore8(add(free, 1), 0x01)
            calldatacopy(add(free, 2), add(l2.offset, leafOff), width)
            let total := add(2, width)
            h0 := keccak256(free, total)
            mstore8(free, 0x81)
            h1 := shr(192, keccak256(free, total))
        }
    }

    function _hashK320Pair(bytes32 leftHi, uint64 leftLo, bytes32 rightHi, uint64 rightLo)
        private
        pure
        returns (bytes32 pHi, uint64 pLo)
    {
        assembly ("memory-safe") {
            let free := mload(64)
            mstore8(free, 0x80)
            mstore8(add(free, 1), 0x02)
            mstore(add(free, 2), leftHi)
            mstore(add(free, 34), shl(192, leftLo))
            mstore(add(free, 42), rightHi)
            mstore(add(free, 74), shl(192, rightLo))
            pHi := keccak256(free, 82)
            mstore8(free, 0x81)
            pLo := shr(192, keccak256(free, 82))
        }
    }

    function _loadDigest320(bytes calldata l2, uint256 off) private pure returns (bytes32 hi, uint64 lo) {
        assembly ("memory-safe") {
            let ptr := add(l2.offset, off)
            hi := calldataload(ptr)
            lo := shr(192, calldataload(add(ptr, 32)))
        }
    }

    function _writeParentPair(K320Node memory dst, K320Node memory left, K320Node memory right) private pure {
        uint256 nextId = left.id >> 1;
        (bytes32 pHi, uint64 pLo) = _hashK320Pair(left.hi, left.lo, right.hi, right.lo);
        dst.id = nextId;
        dst.hi = pHi;
        dst.lo = pLo;
    }

    function _writeParentWithCalldata(K320Node memory dst, K320Node memory cur, bytes calldata l2, uint256 cursor)
        private
        pure
    {
        uint256 nextId = cur.id >> 1;
        (bytes32 sibHi, uint64 sibLo) = _loadDigest320(l2, cursor);
        (bytes32 pHi, uint64 pLo) = (cur.id & 1) == 0
            ? _hashK320Pair(cur.hi, cur.lo, sibHi, sibLo)
            : _hashK320Pair(sibHi, sibLo, cur.hi, cur.lo);
        dst.id = nextId;
        dst.hi = pHi;
        dst.lo = pLo;
    }

    function _walkK320Levels(bytes calldata l2, K320Node[] memory nodes, uint256 size, uint256 cursor)
        private
        pure
        returns (uint256 active, uint256 nextCursor)
    {
        active = nodes.length;
        for (; size > 1; size >>= 1) {
            uint256 dst = 0;
            uint256 src = 0;
            while (src < active) {
                K320Node memory cur = nodes[src];
                if ((cur.id & 1) == 0 && src + 1 < active && nodes[src + 1].id == cur.id + 1) {
                    _writeParentPair(nodes[dst++], cur, nodes[src + 1]);
                    src += 2;
                } else {
                    if (cursor + 40 > l2.length) return (0, 0);
                    _writeParentWithCalldata(nodes[dst++], cur, l2, cursor);
                    cursor += 40;
                    src += 1;
                }
            }
            active = dst;
        }
        return (active, cursor);
    }

    function _readK320Tree(bytes calldata l2, Level memory l, bytes32 expectedHi, uint64 expectedLo)
        private
        pure
        returns (uint256 nextCursor)
    {
        uint256 cursor = l.start + l.count * l.width;
        if (l.count == 0 || cursor > l2.length || !_canonicalFpWords(l2[l.start:cursor])) return 0;

        K320Node[] memory nodes = new K320Node[](l.count);
        for (uint256 i; i < l.count; ++i) {
            (bytes32 h0, uint64 h1) = _hashK320Leaf(l2, l.start + i * l.width, l.width);
            nodes[i] = K320Node(l.ids[i], h0, h1);
        }

        uint256 active;
        (active, nextCursor) = _walkK320Levels(l2, nodes, l.size, cursor);
        if (active != 1 || nodes[0].hi != expectedHi || nodes[0].lo != expectedLo) return 0;
    }

    function _authenticateAllTrees(bytes calldata l2, Challenges memory c, Level[7] memory levels)
        private
        pure
        returns (bool)
    {
        uint256 cursor = L2_HEADER_BYTES;
        uint256 traceSize = uint256(1) << QUERY_BITS; // 2^23

        levels[0] = _positions(c.draws, traceSize, MAIN_COLS * 8, cursor, true);
        (bytes32 rHi, uint64 rLo) = _loadDigest320(l2, 0);
        cursor = _readK320Tree(l2, levels[0], rHi, rLo);
        if (cursor == 0) return false;

        levels[1] = Level(levels[0].ids, levels[0].count, cursor, traceSize, PREP_COLS * 8);
        cursor = _readK320Tree(l2, levels[1], C.L2_FIXED_ROOT_HI, C.L2_FIXED_ROOT_LO);
        if (cursor == 0) return false;

        levels[2] = Level(levels[0].ids, levels[0].count, cursor, traceSize, AUX_COLS * 32);
        (rHi, rLo) = _loadDigest320(l2, 40);
        cursor = _readK320Tree(l2, levels[2], rHi, rLo);
        if (cursor == 0) return false;

        levels[3] = Level(levels[0].ids, levels[0].count, cursor, traceSize, QUOT_COLS * 32);
        (rHi, rLo) = _loadDigest320(l2, 80);
        cursor = _readK320Tree(l2, levels[3], rHi, rLo);
        if (cursor == 0) return false;

        uint256 friSize = traceSize;
        for (uint256 j; j < 3; ++j) {
            friSize >>= 3;
            levels[4 + j] = _positions(c.draws, friSize, 8 * 32, cursor, false);
            (rHi, rLo) = _loadDigest320(l2, L2_FRI_ROOTS_START + 40 * j);
            cursor = _readK320Tree(l2, levels[4 + j], rHi, rLo);
            if (cursor == 0) return false;
        }
        return cursor == l2.length;
    }

    function _prepareDeep(bytes calldata l2, Challenges memory c) private pure returns (DeepData memory d) {
        uint256[OOD_LEN] memory powers = d.powers;
        uint256 dst;
        assembly ("memory-safe") {
            dst := powers
        }
        (d.current, d.shifted) = F.prepare(l2, L2_OOD_START, SPLIT, OOD_LEN, c.rho, dst);
        d.hz = F.scale(c.z, C.ROOT_14);
        d.roots[0] = 1;
        unchecked {
            for (uint256 i = 1; i < 8; ++i) {
                d.roots[i] = mulmod(d.roots[i - 1], C.ROOT_3, P);
            }
        }
    }

    function _baseDot(bytes calldata l2, uint256 byteOff, uint256[OOD_LEN] memory powers, uint256 pStart, uint256 count)
        private
        pure
        returns (uint256 value)
    {
        // count <= 185: sum of 185 products of two 64-bit limbs is < 185 * 2^128 < 2^136 << 2^256.
        assembly ("memory-safe") {
            let src := add(l2.offset, byteOff)
            let w := add(powers, shl(5, pStart))
            let end := add(w, shl(5, count))
            let u := 0
            let v := 0
            let r := 0
            let t := 0
            for {} lt(w, end) {
                w := add(w, 32)
                src := add(src, 8)
            } {
                let k := shr(192, calldataload(src))
                let pw := mload(w)
                u := add(u, mul(k, shr(192, pw)))
                v := add(v, mul(k, and(shr(128, pw), MASK)))
                r := add(r, mul(k, and(shr(64, pw), MASK)))
                t := add(t, mul(k, and(pw, MASK)))
            }
            value := or(or(shl(192, mod(u, P)), shl(128, mod(v, P))), or(shl(64, mod(r, P)), mod(t, P)))
        }
    }

    function _loadFpWord(bytes calldata l2, uint256 off) private pure returns (uint256 w) {
        assembly ("memory-safe") {
            w := shr(192, calldataload(add(l2.offset, off)))
        }
    }

    function _evalShiftedAtQuery(
        bytes calldata l2,
        uint256[OOD_LEN] memory powers,
        uint256 mainOff,
        uint256 fixedOff,
        uint256 auxOff
    ) private pure returns (uint256 h) {
        bytes memory nextCols = C.L2_NEXT;
        unchecked {
            for (uint256 j; j < NEXT_LEN; ++j) {
                uint256 col = (uint256(uint8(nextCols[2 * j])) << 8) | uint256(uint8(nextCols[2 * j + 1]));
                uint256 term;
                if (col < MAIN_COLS) {
                    term = F.scale(powers[SPLIT + j], _loadFpWord(l2, mainOff + 8 * col));
                } else if (col < MAIN_COLS + PREP_COLS) {
                    term = F.scale(powers[SPLIT + j], _loadFpWord(l2, fixedOff + 8 * (col - MAIN_COLS)));
                } else {
                    term = F.mul(powers[SPLIT + j], F.load(l2, auxOff + 32 * (col - MAIN_COLS - PREP_COLS)));
                }
                h = F.add(h, term);
            }
        }
    }

    function _evalRowCombinations(
        bytes calldata l2,
        uint256[OOD_LEN] memory powers,
        Level[7] memory levels,
        uint256 traceIdx
    ) private pure returns (uint256 a, uint256 h) {
        {
            uint256 mainOff = levels[0].start + traceIdx * (MAIN_COLS * 8);
            uint256 fixedOff = levels[1].start + traceIdx * (PREP_COLS * 8);
            uint256 auxOff = levels[2].start + traceIdx * (AUX_COLS * 32);
            a = _baseDot(l2, mainOff, powers, 0, MAIN_COLS);
            a = F.add(a, _baseDot(l2, fixedOff, powers, MAIN_COLS, PREP_COLS));
            h = _evalShiftedAtQuery(l2, powers, mainOff, fixedOff, auxOff);
            unchecked {
                for (uint256 i; i < AUX_COLS; ++i) {
                    uint256 w = F.load(l2, auxOff + 32 * i);
                    a = F.add(a, F.mul(powers[MAIN_COLS + PREP_COLS + i], w));
                }
            }
        }
        unchecked {
            uint256 quotOff = levels[3].start + traceIdx * (QUOT_COLS * 32);
            for (uint256 i; i < QUOT_COLS; ++i) {
                uint256 w = F.load(l2, quotOff + 32 * i);
                a = F.add(a, F.mul(powers[WIDTH + i], w));
            }
        }
    }

    function _evalDeepAtQuery(
        bytes calldata l2,
        Challenges memory c,
        DeepData memory d,
        Level[7] memory levels,
        uint256 x,
        uint256 traceIdx
    ) private pure returns (bool ok, uint256 val) {
        (uint256 a, uint256 h) = _evalRowCombinations(l2, d.powers, levels, traceIdx);
        x = F.fromBase(x);
        uint256 u = F.sub(x, c.z);
        uint256 v = F.sub(x, d.hz);
        a = F.mul(F.sub(a, d.current), v);
        h = F.mul(F.sub(h, d.shifted), u);
        uint256 invDen;
        (ok, invDen) = F.inv(F.mul(u, v));
        if (!ok) return (false, 0);
        return (true, F.mul(F.add(x, c.linear), F.mul(F.add(a, h), invDen)));
    }

    /// @dev Radix-8 inverse DFT + Horner evaluation at `ratio = beta_j * (x_base)^-1` over 8 `Fp4` calldata words.
    function _fold8(uint256 at, uint256 ratio) private pure returns (uint256 acc) {
        uint256 scratch;
        assembly ("memory-safe") {
            function four(dst, a, b, c, d) {
                let u := add(a, c)
                let v := add(b, d)
                mstore(dst, add(u, v))
                mstore(add(dst, 512), sub(add(shl(52, P), u), v))
                let k := sub(add(shl(102, P), a), c)
                let l := shl(48, b)
                let h := shl(48, d)
                mstore(add(dst, 256), sub(add(k, h), l))
                mstore(add(dst, 768), sub(add(k, l), h))
            }
            function pair(src) -> sum, diff {
                let lo := shr(192, calldataload(src))
                let hi := shr(192, calldataload(add(src, 128)))
                sum := add(lo, hi)
                diff := sub(add(P, lo), hi)
            }
            function lane(dst, src) {
                let a, e := pair(src)
                let b, f := pair(add(src, 32))
                let c, g := pair(add(src, 64))
                let d, h := pair(add(src, 96))
                four(dst, a, b, c, d)
                four(add(dst, 128), e, sub(shl(40, f), shl(8, f)), shl(48, sub(shl(1, P), g)), shl(24, h))
            }
            scratch := mload(64)
            lane(scratch, at)
            lane(add(scratch, 32), add(at, 8))
            lane(add(scratch, 64), add(at, 16))
            lane(add(scratch, 96), add(at, 24))
        }
        assembly ("memory-safe") {
            function horner(p, z) -> result {
                let x := shr(192, z)
                let y := and(shr(128, z), MASK)
                let u := and(shr(64, z), MASK)
                let v := and(z, MASK)
                let i := add(p, 896)
                let a := mload(i)
                let b := mload(add(i, 32))
                let c := mload(add(i, 64))
                let d := mload(add(i, 96))
                for {} gt(i, p) {} {
                    i := sub(i, 128)
                    let aa := mod(add(mload(i), add(mul(a, x), mul(7, add(add(mul(b, v), mul(c, u)), mul(d, y))))), P)
                    let bb :=
                        mod(
                            add(mload(add(i, 32)), add(add(mul(a, y), mul(b, x)), mul(7, add(mul(c, v), mul(d, u))))),
                            P
                        )
                    let cc :=
                        mod(
                            add(mload(add(i, 64)), add(add(mul(a, u), mul(b, y)), add(mul(c, x), mul(7, mul(d, v))))),
                            P
                        )
                    d := mod(add(mload(add(i, 96)), add(add(mul(a, v), mul(b, u)), add(mul(c, y), mul(d, x)))), P)
                    a := aa
                    b := bb
                    c := cc
                }
                let inv := 0xdfffffff20000001
                result := or(
                    or(shl(192, mulmod(a, inv, P)), shl(128, mulmod(b, inv, P))),
                    or(shl(64, mulmod(c, inv, P)), mulmod(d, inv, P))
                )
            }
            acc := horner(scratch, ratio)
        }
    }

    function _evalFinalPoly32(bytes calldata l2, uint256 point) private pure returns (uint256 acc) {
        acc = F.load(l2, L2_FINAL_START + (FINAL_LEN - 1) * 32);
        unchecked {
            for (uint256 i = FINAL_LEN - 1; i != 0;) {
                --i;
                acc = F.add(F.scale(acc, point), F.load(l2, L2_FINAL_START + i * 32));
            }
        }
    }

    function _checkSingleQuery(
        bytes calldata l2,
        Challenges memory c,
        DeepData memory d,
        Level[7] memory levels,
        uint256 id
    ) private pure returns (bool) {
        uint256 x = mulmod(7, F.fpPow(C.ROOT_23, id), P);
        uint256 v;
        {
            uint256 traceIdx = _leafIndex(levels[0], id, true);
            bool ok;
            (ok, v) = _evalDeepAtQuery(l2, c, d, levels, x, traceIdx);
            if (!ok) return false;
        }
        (, uint256 invX) = F.fpInv(x);
        for (uint256 j; j < 3; ++j) {
            Level memory fl = levels[4 + j];
            uint256 at = fl.start + _leafIndex(fl, id, false) * 256;
            uint256 lane = (id / fl.size) & 7;
            if (F.load(l2, at + 32 * lane) != v) return false;
            assembly ("memory-safe") {
                at := add(l2.offset, at)
            }
            v = _fold8(at, F.scale(c.friBeta[j], mulmod(invX, d.roots[lane], P)));
            assembly ("memory-safe") {
                function eighth(t) -> r {
                    r := mulmod(t, t, P)
                    r := mulmod(r, r, P)
                    r := mulmod(r, r, P)
                }
                x := eighth(x)
                invX := eighth(invX)
            }
        }
        return v == _evalFinalPoly32(l2, x);
    }

    function _verifyK320MultiproofAndFri(bytes calldata l2, Challenges memory c) private pure returns (bool) {
        Level[7] memory levels;
        if (!_authenticateAllTrees(l2, c, levels)) return false;
        DeepData memory d = _prepareDeep(l2, c);
        for (uint256 q; q < QUERIES; ++q) {
            if (!_checkSingleQuery(l2, c, d, levels, c.draws[q])) return false;
        }
        return true;
    }
}
