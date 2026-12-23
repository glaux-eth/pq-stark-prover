// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {QuorumFp4SaltedFri as Common} from "./QuorumFp4SaltedFri.sol";
import {K384} from "stark-lib/K384.sol";
import {K384Multiproof as Merkle} from "stark-lib/K384Multiproof.sol";
import {QuorumSingleL2Fri as Fri} from "./QuorumSingleL2Fri.sol";

import {QuorumFp4Field as F} from "./QuorumFp4Field.sol";
import {QuorumSingleL2Wire as Wire} from "./QuorumSingleL2Wire.sol";
import {QuorumFp4K384} from "./QuorumFp4TranscriptAndFri.sol";

interface IQuorumSingleL2AirEval {
    function evaluate(bytes calldata ood, uint256 z, uint256 gamma, uint256 beta, uint256 publicEval, uint256 alpha)
        external
        pure
        returns (bool);
}

contract QuorumSingleL2RecursiveVerifier {
    error InvalidHelper();
    bytes32 private constant AIR_HASH = 0x8b8129b6418460fc0e209e916480acc160e1b63000065c6a170bb0f4a79b5c12;
    address public immutable SINGLE_AIR;
    uint256 private constant FINAL = 10024;
    uint256 private constant NONCE = 12104;
    bytes private constant PREFIX =
        hex"016229b61b508064c8d481ca582dfe5772aa149e7cf969c2721e58be93fbf5f404cee712bc073554c424033c03d2d593";

    constructor(address evaluator) {
        if (evaluator.codehash != AIR_HASH) revert InvalidHelper();
        SINGLE_AIR = evaluator;
    }

    function PROGRAM_ID() public pure returns (bytes32) {
        return Wire.PROGRAM_ID;
    }

    struct Replay {
        Common.Challenges c;
        uint256 gamma;
        uint256 beta;
        uint256 publicEval;
    }

    function verifyQuorumProof(bytes32 statementHash, uint256 policyWord, bytes calldata proof)
        external
        view
        returns (bool)
    {
        (uint256 m, uint256 start) = Wire.parse(statementHash, policyWord, proof);
        if (m != 4 || SINGLE_AIR.codehash != AIR_HASH) return false;
        bytes calldata p = proof[start:];
        if (!Merkle.canonical(p[Wire.L2_OOD_START:Wire.L2_OOD_END]) || !Merkle.canonical(p[FINAL:NONCE])) return false;
        Replay memory r;
        if (!_transcript(p, statementHash, _statementWords(proof[:112]), r) || !Fri.verify(p, r.c)) return false;
        return IQuorumSingleL2AirEval(SINGLE_AIR).evaluate(
            p[Wire.L2_OOD_START:Wire.L2_OOD_END], r.c.z, r.gamma, r.beta, r.publicEval, r.c.alpha
        );
    }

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

    function _transcript(bytes calldata p, bytes32 sh, bytes memory words, Replay memory r)
        private
        pure
        returns (bool)
    {
        Common.Challenges memory c = r.c;
        uint8 bits = 24;
        c.bits = bits;
        K384.State memory state = K384.prefix(PREFIX);
        K384.absorb(state, abi.encodePacked(sh));
        K384.absorbFpSlice(state, words);
        K384.absorbCalldata(state, K384.ABSORB, p[:40]);
        r.gamma = QuorumFp4K384.squeeze(state);
        r.beta = QuorumFp4K384.squeeze(state);
        r.publicEval = _publicEval(words, r.beta);
        K384.absorbCalldata(state, K384.ABSORB, p[40:80]);
        c.alpha = QuorumFp4K384.squeeze(state);
        K384.absorbCalldata(state, K384.ABSORB, p[80:120]);
        c.z = QuorumFp4K384.squeeze(state);
        if (uint64(c.z) == 0) return false;
        QuorumFp4K384.absorbSlice(state, p[Wire.L2_OOD_START:Wire.L2_OOD_END]);
        c.rho = QuorumFp4K384.squeeze(state);
        c.linear = QuorumFp4K384.squeeze(state);
        c.eta = QuorumFp4K384.squeeze(state);
        if (c.eta == 0) return false;
        for (uint256 i; i < 2; ++i) {
            K384.absorbCalldata(state, K384.ABSORB, p[Wire.L2_OOD_END + 40 * i:Wire.L2_OOD_END + 40 * (i + 1)]);
            c.beta[i] = QuorumFp4K384.squeeze(state);
        }
        QuorumFp4K384.absorbSlice(state, p[FINAL:NONCE]);
        if (!K384.validNonce(state, uint64(bytes8(p[NONCE:Wire.L2_HEADER_BYTES])), 28)) return false;
        K384.absorbCalldata(state, K384.ABSORB, p[NONCE:Wire.L2_HEADER_BYTES]);
        c.draws = _draw(state, bits);
        return true;
    }

    function _draw(K384.State memory state, uint8 bits) private pure returns (uint256[] memory ids) {
        ids = new uint256[](21);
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
