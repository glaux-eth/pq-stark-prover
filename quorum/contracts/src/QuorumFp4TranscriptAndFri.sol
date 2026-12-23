// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {QuorumFp4Field as F} from "./QuorumFp4Field.sol";
import {K384} from "stark-lib/K384.sol";
import {K384Multiproof as Merkle} from "stark-lib/K384Multiproof.sol";
import {QuorumFp4SaltedFri as Fri} from "./QuorumFp4SaltedFri.sol";
import {IQuorumFp4TranscriptAndFri, Fp4Derived, QuorumFp4Transcript} from "./IQuorumFp4Evaluator.sol";
import {QuorumFp4Wire as Wire} from "./QuorumFp4Wire.sol";
import {QuorumFp4Precomputed as C} from "./generated/QuorumFp4Precomputed.sol";

library QuorumFp4K384 {
    function absorbFp4(K384.State memory state, bytes calldata value) internal pure {
        require(value.length == 32 && Merkle.canonical(value));
        K384.absorbCalldata(state, 0x0d, value);
    }

    // Callers check whole field sections before replay.
    function absorbSlice(K384.State memory state, bytes calldata values) internal pure {
        require(values.length % 32 == 0);
        K384.absorbCalldata(state, 0x0e, values);
    }

    function squeeze(K384.State memory state) internal pure returns (uint256 x) {
        // Prefix 0x0f, then four independent rejection draws with tag
        // 0x05. Keep the 48-byte state in scratch throughout.
        assembly ("memory-safe") {
            function step() -> hi {
                mstore8(0, 0x80)
                hi := keccak256(0, 50)
                mstore8(0, 0x81)
                mstore(32, shr(16, keccak256(0, 50)))
                mstore(2, hi)
            }
            mstore(32, shl(112, mload(add(state, 32))))
            mstore(2, mload(state))
            mstore8(1, 0x0f)
            pop(step())
            mstore8(1, 5)
            for { let i := 0 } lt(i, 4) {} {
                let v := shr(192, step())
                if lt(v, 0xffffffff00000001) {
                    x := or(shl(64, x), v)
                    i := add(i, 1)
                }
            }
            mstore(state, mload(2))
            mstore(add(state, 32), and(shr(112, mload(32)), 0xffffffffffffffffffffffffffffffff))
        }
    }
}

contract QuorumFp4TranscriptAndFri is IQuorumFp4TranscriptAndFri {
    uint256 private constant L1_NONCE = Wire.CONTEXT * 8;
    uint256 private constant L2_FINAL = 4048;
    uint256 private constant L2_NONCE = 6128;

    function run(bytes32 sh, bytes calldata stmt112, uint256 m, bytes calldata ctx14296, bytes calldata l2)
        external
        pure
        virtual
        returns (QuorumFp4Transcript memory)
    {
        return _run(sh, stmt112, m, ctx14296, l2);
    }

    function _run(bytes32 sh, bytes calldata statement, uint256 m, bytes calldata ctx, bytes calldata l2)
        private
        pure
        returns (QuorumFp4Transcript memory result)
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

    function _publicEval(bytes memory words, uint256 beta) internal pure returns (uint256 value) {
        for (uint256 i; i < 144; i += 8) {
            uint256 k;
            assembly ("memory-safe") { k := and(mload(add(add(words, 8), i)), 0xffffffffffffffff) }
            value = F.add(F.mul(value, beta), F.fromBase(k));
        }
    }

    function _outerKey() internal pure virtual returns (bytes memory, uint8, uint8) {
        return (C.L2_PREFIX, 26, 32);
    }

    function _l1Transcript(
        bytes calldata ctx,
        uint256 m,
        bytes memory words,
        K384.State memory state,
        QuorumFp4Transcript memory result
    ) internal pure returns (bool) {
        K384.absorbFpSlice(state, words);
        K384.absorbCalldata(state, K384.ABSORB, ctx[:48]);
        result.gamma = QuorumFp4K384.squeeze(state);
        result.beta = QuorumFp4K384.squeeze(state);
        K384.absorbCalldata(state, K384.ABSORB, ctx[48:96]);
        result.alpha = QuorumFp4K384.squeeze(state);
        K384.absorbCalldata(state, K384.ABSORB, ctx[96:144]);
        Fp4Derived memory d = result.derived;
        d.z = QuorumFp4K384.squeeze(state);
        if (uint64(d.z) == 0) return false;
        QuorumFp4K384.absorbSlice(state, ctx[Wire.L1_OOD_START:Wire.L1_FINAL_START]);
        d.rho = QuorumFp4K384.squeeze(state);
        d.linear = QuorumFp4K384.squeeze(state);
        d.eta = QuorumFp4K384.squeeze(state);
        if (d.eta == 0) return false;
        uint256 rounds = m == 4 ? 3 : 4;
        for (uint256 i; i < rounds; ++i) {
            K384.absorbCalldata(state, K384.ABSORB, ctx[144 + 48 * i:192 + 48 * i]);
            d.beta[i] = QuorumFp4K384.squeeze(state);
        }
        QuorumFp4K384.absorbSlice(state, ctx[Wire.L1_FINAL_START:L1_NONCE]);
        if (!K384.validNonce(state, uint64(bytes8(ctx[L1_NONCE:])), 24)) return false;
        K384.absorbCalldata(state, K384.ABSORB, ctx[L1_NONCE:]);
        // The wrap absorbs the post-grind state, before terminal query draws.
        uint256[49] memory draws = d.draws;
        uint256 bits = m == 4 ? 22 : m == 16 ? 24 : 25;
        assembly ("memory-safe") {
            mstore(32, shl(112, mload(add(state, 32))))
            mstore(2, mload(state))
            mstore8(1, 6)
            let mask := sub(shl(bits, 1), 1)
            for { let end := add(draws, 1568) } lt(draws, end) { draws := add(draws, 32) } {
                mstore8(50, bits)
                mstore8(0, 0x80)
                let hi := keccak256(0, 51)
                mstore8(0, 0x81)
                mstore(32, shr(16, keccak256(0, 51)))
                mstore(2, hi)
                mstore(draws, and(shr(192, hi), mask))
            }
        }
        return true;
    }

    function _l2Transcript(bytes calldata p, bytes32 sh, K384.State memory l1, Fri.Challenges memory c)
        internal
        pure
        returns (bool)
    {
        (bytes memory prefix, uint8 bits, uint8 grinding) = _outerKey();
        c.bits = bits;
        K384.State memory state = K384.prefix(prefix);
        K384.absorb(state, abi.encodePacked(sh));
        K384.absorbFpSlice(state, K384.stateToFp12(l1));
        K384.absorbCalldata(state, K384.ABSORB, p[:48]);
        c.alpha = QuorumFp4K384.squeeze(state);
        K384.absorbCalldata(state, K384.ABSORB, p[48:96]);
        c.z = QuorumFp4K384.squeeze(state);
        if (uint64(c.z) == 0) return false;
        QuorumFp4K384.absorbSlice(state, p[Wire.L2_OOD_START:Wire.L2_OOD_END]);
        c.rho = QuorumFp4K384.squeeze(state);
        c.linear = QuorumFp4K384.squeeze(state);
        c.eta = QuorumFp4K384.squeeze(state);
        if (c.eta == 0) return false;
        for (uint256 i; i < 3; ++i) {
            K384.absorbCalldata(state, K384.ABSORB, p[Wire.L2_OOD_END + 48 * i:Wire.L2_OOD_END + 48 * (i + 1)]);
            c.beta[i] = QuorumFp4K384.squeeze(state);
        }
        QuorumFp4K384.absorbSlice(state, p[L2_FINAL:L2_NONCE]);
        if (!K384.validNonce(state, uint64(bytes8(p[L2_NONCE:Wire.L2_HEADER_BYTES])), grinding)) return false;
        K384.absorbCalldata(state, K384.ABSORB, p[L2_NONCE:Wire.L2_HEADER_BYTES]);
        c.draws = _draw(state, bits);
        return true;
    }

    function _draw(K384.State memory state, uint8 bits) private pure returns (uint256[] memory ids) {
        ids = new uint256[](26);
        for (uint256 i; i < ids.length;) {
            uint256 id = K384.query(state, bits);
            assembly ("memory-safe") {
                let ptr := add(ids, 32)
                let end := add(ptr, shl(5, i))
                mstore(end, id)
                for {} iszero(eq(mload(ptr), id)) { ptr := add(ptr, 32) } {}
                i := add(i, eq(ptr, end))
            }
        }
    }
}
