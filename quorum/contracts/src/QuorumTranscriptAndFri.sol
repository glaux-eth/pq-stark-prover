// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {K384} from "stark-lib/K384.sol";
import {K384Multiproof as Merkle} from "stark-lib/K384Multiproof.sol";
import {QuorumSaltedFri as Fri} from "./QuorumSaltedFri.sol";
import {IQuorumTranscriptAndFri, L1Derived, QuorumTranscript} from "./IQuorumEvaluator.sol";
import {QuorumWire as Wire} from "./QuorumWire.sol";
import {QuorumPrecomputed as C} from "./generated/QuorumPrecomputed.sol";

contract QuorumTranscriptAndFri is IQuorumTranscriptAndFri {
    uint256 private constant P = 0xffffffff00000001;
    uint256 private constant MASK = 0xffffffffffffffff;
    uint256 private constant L1_NONCE = Wire.CONTEXT * 8;
    uint256 private constant L2_FINAL = 3192;
    uint256 private constant L2_NONCE = 4752;

    function run(bytes32 sh, bytes calldata stmt112, uint256 m, bytes calldata ctx9032, bytes calldata l2)
        external
        pure
        returns (QuorumTranscript memory)
    {
        // Reserve the fixed polynomial and DEEP scratch before allocating the result.
        assembly ("memory-safe") {
            mstore(0x40, 11968)
        }
        return _run(sh, stmt112, m, ctx9032, l2);
    }

    function _run(bytes32 sh, bytes calldata statement, uint256 m, bytes calldata ctx, bytes calldata l2)
        private
        pure
        returns (QuorumTranscript memory result)
    {
        if (
            statement.length != Wire.STATEMENT_BYTES || ctx.length != Wire.CONTEXT_BYTES
                || l2.length < Wire.L2_HEADER_BYTES || (m != 4 && m != 16 && m != 32)
        ) return result;
        if (
            !Merkle.canonical(statement[:48]) || !Merkle.canonical(ctx[:L1_NONCE])
                || !Merkle.canonical(l2[Wire.L2_OOD_START:Wire.L2_OOD_END]) || !Merkle.canonical(l2[L2_FINAL:L2_NONCE])
        ) return result;
        if (m == 4 && (bytes32(ctx[288:320]) != 0 || bytes16(ctx[320:336]) != 0)) return result;

        K384.State memory state = K384.prefix(
            m == 4 ? C.QUORUM_L1B_VK_DIGEST_4 : m == 16 ? C.QUORUM_L1B_VK_DIGEST_16 : C.QUORUM_L1B_VK_DIGEST_32
        );
        bytes memory words = _statementWords(statement);
        if (!_l1Transcript(ctx, m, words, state, result)) return result;
        Fri.Challenges memory outer;
        if (!_l2Transcript(l2, sh, state, outer) || !Fri.verify(l2, outer)) return result;
        result.publicEval = _publicEval(words, result.beta);
        result.z2 = outer.z;
        result.alpha2 = outer.alpha;
        result.ok = true;
    }

    /// Copy six canonical root limbs, then W32-encode the action digest and policy.
    function _statementWords(bytes calldata statement) internal pure returns (bytes memory words) {
        words = new bytes(144);
        assembly ("memory-safe") {
            let dst := add(words, 32)
            calldatacopy(dst, statement.offset, 48)
            dst := add(dst, 48)
            for { let i := 48 } lt(i, 112) { i := add(i, 32) } {
                let src := calldataload(add(statement.offset, i))
                for { let j := 0 } lt(j, 5) { j := add(j, 1) } {
                    mstore(dst, shl(192, shr(208, src)))
                    src := shl(48, src)
                    dst := add(dst, 8)
                }
                // Fill the low eight bytes of the word ending at the final limb.
                let last := sub(dst, 24)
                mstore(last, or(mload(last), shr(240, src)))
                dst := add(dst, 8)
            }
        }
    }

    function _publicEval(bytes memory words, uint256 beta) private pure returns (uint256 value) {
        assembly ("memory-safe") {
            let x := shr(128, beta)
            let y := and(shr(64, beta), MASK)
            let z := and(beta, MASK)
            let twiceY := shl(1, y)
            let twiceZ := shl(1, z)
            let a := 0
            let b := 0
            let c := 0
            // Techniques adapted from MuncleUscles/pq-ratchets (#983, #984, #988, #990, MIT).
            // _statementWords emits 18 base-field coefficients. With M = 2^64 - 1,
            // the first step bounds (a,b,c) by (5M^2+M, 4M^2, 3M^2). The second
            // step is bounded by 19M^3+M^2+M < 2^197.
            // Load each coefficient at the low end of a word within the allocation.
            let end := add(words, mload(words))
            for { let ptr := words } lt(ptr, end) { ptr := add(ptr, 16) } {
                {
                    let k := and(mload(add(ptr, 8)), MASK)
                    let u := add(k, add(add(mul(a, x), mul(b, twiceZ)), mul(c, twiceY)))
                    let h := add(add(mul(a, y), mul(b, x)), mul(c, twiceZ))
                    c := add(add(mul(a, z), mul(b, y)), mul(c, x))
                    a := u
                    b := h
                }
                let k := and(mload(add(ptr, 16)), MASK)
                let u := mod(add(k, add(add(mul(a, x), mul(b, twiceZ)), mul(c, twiceY))), P)
                let h := mod(add(add(mul(a, y), mul(b, x)), mul(c, twiceZ)), P)
                c := mod(add(add(mul(a, z), mul(b, y)), mul(c, x)), P)
                a := u
                b := h
            }
            value := or(shl(128, a), or(shl(64, b), c))
        }
    }

    function _l1Transcript(
        bytes calldata ctx,
        uint256 m,
        bytes memory words,
        K384.State memory state,
        QuorumTranscript memory result
    ) internal pure returns (bool) {
        K384.absorbFpSlice(state, words);
        K384.absorbCalldata(state, K384.ABSORB, ctx[:48]);
        result.gamma = K384.squeezeFp3(state);
        result.beta = K384.squeezeFp3(state);
        K384.absorbCalldata(state, K384.ABSORB, ctx[48:96]);
        result.alpha = K384.squeezeFp3(state);
        K384.absorbCalldata(state, K384.ABSORB, ctx[96:144]);
        L1Derived memory d = result.derived;
        d.z = K384.squeezeFp3(state);
        if (uint64(d.z) == 0) return false;
        K384.absorbCalldata(state, K384.ABSORB_FP3_SLICE, ctx[Wire.L1_OOD_START:Wire.L1_FINAL_START]);
        d.rho = K384.squeezeFp3(state);
        d.linear = K384.squeezeFp3(state);
        d.eta = K384.squeezeFp3(state);
        if (d.eta == 0) return false;
        uint256 rounds = m == 4 ? 3 : 4;
        for (uint256 i; i < rounds; ++i) {
            K384.absorbCalldata(state, K384.ABSORB, ctx[144 + 48 * i:192 + 48 * i]);
            d.beta[i] = K384.squeezeFp3(state);
        }
        K384.absorbCalldata(state, K384.ABSORB_FP3_SLICE, ctx[Wire.L1_FINAL_START:L1_NONCE]);
        if (!K384.validNonce(state, uint64(bytes8(ctx[L1_NONCE:])), 24)) return false;
        K384.absorbCalldata(state, K384.ABSORB, ctx[L1_NONCE:]);
        K384.queries(state, m == 4 ? 21 : m == 16 ? 23 : 24, d.draws);
        return true;
    }

    function _l2Transcript(bytes calldata p, bytes32 sh, K384.State memory l1, Fri.Challenges memory c)
        internal
        pure
        returns (bool)
    {
        K384.State memory state = K384.prefix(C.L2_PREFIX);
        K384.absorb(state, abi.encodePacked(sh));
        K384.absorbFpSlice(state, K384.stateToFp12(l1));
        K384.absorbCalldata(state, K384.ABSORB, p[:48]);
        c.alpha = K384.squeezeFp3(state);
        K384.absorbCalldata(state, K384.ABSORB, p[48:96]);
        c.z = K384.squeezeFp3(state);
        if (uint64(c.z) == 0) return false;
        K384.absorbCalldata(state, K384.ABSORB_FP3_SLICE, p[Wire.L2_OOD_START:Wire.L2_OOD_END]);
        c.rho = K384.squeezeFp3(state);
        c.linear = K384.squeezeFp3(state);
        c.eta = K384.squeezeFp3(state);
        if (c.eta == 0) return false;
        for (uint256 i; i < 3; ++i) {
            K384.absorbCalldata(state, K384.ABSORB, p[Wire.L2_OOD_END + 48 * i:Wire.L2_OOD_END + 48 * (i + 1)]);
            c.beta[i] = K384.squeezeFp3(state);
        }
        K384.absorbCalldata(state, K384.ABSORB_FP3_SLICE, p[L2_FINAL:L2_NONCE]);
        if (!K384.validNonce(state, uint64(bytes8(p[L2_NONCE:Wire.L2_HEADER_BYTES])), 29)) return false;
        K384.absorbCalldata(state, K384.ABSORB, p[L2_NONCE:Wire.L2_HEADER_BYTES]);
        c.draws = _draw(state);
        return true;
    }

    function _draw(K384.State memory state) private pure returns (uint256[] memory ids) {
        ids = new uint256[](17);
        for (uint256 i; i < ids.length;) {
            uint256 id = K384.query(state, 24);
            uint256 j;
            while (j < i && ids[j] != id) ++j;
            if (j == i) ids[i++] = id;
        }
    }
}
