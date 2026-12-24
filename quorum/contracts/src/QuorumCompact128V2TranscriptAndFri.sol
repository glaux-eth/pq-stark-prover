// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {QuorumFp4SaltedFri as Common} from "./QuorumFp4SaltedFri.sol";
import {K384} from "stark-lib/K384.sol";
import {K384Multiproof as Merkle} from "stark-lib/K384Multiproof.sol";
import {QuorumCompact128V2Fri as Fri} from "./QuorumCompact128V2Fri.sol";
import {QuorumFp4Transcript} from "./IQuorumFp4Evaluator.sol";
import {QuorumCompact128V2Wire as Wire} from "./QuorumCompact128V2Wire.sol";
import {QuorumFp4Precomputed as C} from "./generated/QuorumFp4Precomputed.sol";
import {QuorumCompact128V2Precomputed as V} from "./generated/QuorumCompact128V2Precomputed.sol";
import {QuorumFp4TranscriptAndFri, QuorumFp4K384} from "./QuorumFp4TranscriptAndFri.sol";

contract QuorumCompact128V2TranscriptAndFri is QuorumFp4TranscriptAndFri {
    uint256 private constant INNER_NONCE = Wire.CONTEXT * 8;

    function run(bytes32 sh, bytes calldata statement, uint256 m, bytes calldata ctx, bytes calldata l2)
        external
        pure
        override
        returns (QuorumFp4Transcript memory result)
    {
        if (
            statement.length != Wire.STATEMENT_BYTES || ctx.length != Wire.CONTEXT_BYTES
                || l2.length < Wire.L2_HEADER_BYTES || (m != 16 && m != 32)
        ) return result;
        if (
            !Merkle.canonical(statement[:48]) || !Merkle.canonical(ctx[:INNER_NONCE])
                || !Merkle.canonical(l2[Wire.L2_OOD_START:Wire.L2_OOD_END])
                || !Merkle.canonical(l2[V.FINAL_START:V.NONCE])
        ) return result;
        K384.State memory state = K384.prefix(m == 16 ? C.QUORUM_L1B_VK_DIGEST_16 : C.QUORUM_L1B_VK_DIGEST_32);
        bytes memory words = _statementWords(statement);
        if (!_l1Transcript(ctx, m, words, state, result)) return result;
        Common.Challenges memory outer;
        if (!_compactTranscript(l2, sh, state, outer) || !Fri.verify(l2, outer)) return result;
        result.publicEval = _publicEval(words, result.beta);
        result.z2 = outer.z;
        result.alpha2 = outer.alpha;
        result.ok = true;
    }

    function _compactTranscript(bytes calldata p, bytes32 sh, K384.State memory l1, Common.Challenges memory c)
        internal
        pure
        returns (bool)
    {
        c.bits = V.BITS;
        K384.State memory state = K384.prefix(V.L2_PREFIX);
        K384.absorb(state, abi.encodePacked(sh));
        K384.absorbFpSlice(state, K384.stateToFp12(l1));
        K384.absorbCalldata(state, K384.ABSORB, p[:40]);
        c.alpha = QuorumFp4K384.squeeze(state);
        K384.absorbCalldata(state, K384.ABSORB, p[40:80]);
        c.z = QuorumFp4K384.squeeze(state);
        if (uint64(c.z) == 0) return false;
        QuorumFp4K384.absorbSlice(state, p[Wire.L2_OOD_START:Wire.L2_OOD_END]);
        c.rho = QuorumFp4K384.squeeze(state);
        c.linear = QuorumFp4K384.squeeze(state);
        c.eta = QuorumFp4K384.squeeze(state);
        if (c.eta == 0) return false;
        for (uint256 i; i < V.ROUNDS; ++i) {
            K384.absorbCalldata(state, K384.ABSORB, p[Wire.L2_OOD_END + 40 * i:Wire.L2_OOD_END + 40 * (i + 1)]);
            c.beta[i] = QuorumFp4K384.squeeze(state);
        }
        QuorumFp4K384.absorbSlice(state, p[V.FINAL_START:V.NONCE]);
        if (!_validWork(state, uint64(bytes8(p[V.NONCE:Wire.L2_HEADER_BYTES])))) return false;
        K384.absorbCalldata(state, K384.ABSORB, p[V.NONCE:Wire.L2_HEADER_BYTES]);
        c.draws = _compactDraw(state);
        return true;
    }

    function _validWork(K384.State memory state, uint64 nonce) internal pure returns (bool) {
        return K384.validNonce(state, nonce, V.GRIND);
    }

    function _compactDraw(K384.State memory state) internal pure returns (uint256[] memory ids) {
        ids = new uint256[](V.QUERIES);
        for (uint256 i; i < ids.length;) {
            uint256 id = K384.query(state, V.BITS);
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
