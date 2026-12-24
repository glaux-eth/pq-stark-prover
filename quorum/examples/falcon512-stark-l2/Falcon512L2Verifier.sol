// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {K384} from "stark-lib/K384.sol";
import {K384Multiproof as Merkle} from "stark-lib/K384Multiproof.sol";
import {QuorumFp4Field as F} from "../../contracts/src/QuorumFp4Field.sol";
import {QuorumFp4SaltedFri as Common} from "../../contracts/src/QuorumFp4SaltedFri.sol";
import {QuorumFp4K384} from "../../contracts/src/QuorumFp4TranscriptAndFri.sol";
import {QuorumFp4Wire as BaseWire} from "../../contracts/src/QuorumFp4Wire.sol";
import {Falcon512L2AirEval, Falcon512L2Constants as Key} from "./Falcon512L2AirEval.sol";
import {Falcon512L2Fri as Fri} from "./Falcon512L2Fri.sol";

/// @notice Verifies one recursive proof that a threshold of enrolled Falcon-512 (Round-3 padded)
///         keys signed `actionDigest`.
/// @dev Unaudited research code. The proof is the 112-byte statement
///      `rosterRoot48 || actionDigest || policy` followed by the K320 multiproof. It carries no
///      action preimage, so the caller must derive `actionDigest` itself with chain, account,
///      program and nonce binding. Some malformed inputs revert instead of returning false.
contract Falcon512L2Verifier {
    error InvalidHelper();

    bytes32 public constant PROGRAM_ID = keccak256("glaux.quorum.falcon512.l2.v1");
    uint256 private constant STATEMENT = 112;
    uint256 private constant OOD = 120;
    uint256 private constant OOD_END = 9944;
    uint256 private constant FINAL = 10024;
    uint256 private constant NONCE = 12104;
    uint256 private constant HEADER = 12112;

    Falcon512L2AirEval public immutable AIR;
    // solc 0.8.30, optimizer 10,000, no IR or metadata, Prague and Osaka.
    bytes32 public constant AIR_CODE_HASH = 0xc95b3a6f54faa6dba94bc36cb9811908b3b0c1dfb7aae3afe7e0673e9a939672;
    address private immutable SELF = address(this);

    struct Replay {
        Common.Challenges c;
        uint256 gamma;
        uint256 beta;
        uint256 publicEval;
    }

    constructor(address evaluator) {
        if (evaluator.codehash != AIR_CODE_HASH) revert InvalidHelper();
        AIR = Falcon512L2AirEval(evaluator);
    }

    function verifyQuorumProof(bytes32 statementHash, uint256 policyWord, bytes calldata proof)
        external
        view
        returns (bool)
    {
        if (address(this) != SELF) return false;
        uint256 m = _parse(statementHash, policyWord, proof);
        if (m == 0 || address(AIR).codehash != AIR_CODE_HASH) return false;
        bytes calldata p = proof[STATEMENT:];
        if (!Merkle.canonical(p[OOD:OOD_END]) || !Merkle.canonical(p[FINAL:NONCE])) return false;
        Replay memory r;
        if (!_transcript(p, m, statementHash, _statementWords(proof[:STATEMENT]), r)) return false;
        if (!Fri.verify(p, r.c, m)) return false;
        return AIR.evaluate(p[OOD:OOD_END], m, r.c.z, r.gamma, r.beta, r.publicEval, r.c.alpha);
    }

    /// Returns the number of four-slot groups, or zero.
    function _parse(bytes32 statementHash, uint256 policy, bytes calldata proof) private pure returns (uint256) {
        if (proof.length < STATEMENT + HEADER) return 0;
        if (keccak256(abi.encodePacked(PROGRAM_ID, proof[:STATEMENT])) != statementHash) return 0;
        if (uint256(bytes32(proof[80:112])) != policy) return 0;
        if (!BaseWire.isCanonicalDigest48(bytes32(proof[:32]), bytes16(proof[32:48]))) return 0;
        return BaseWire.capacity(policy) / 4;
    }

    // Six root limbs, then five 48-bit limbs and one 16-bit limb for each remaining word.
    function _statementWords(bytes calldata statement) private pure returns (bytes memory words) {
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
        for (uint256 i; i < 144; i += 8) {
            uint256 k;
            assembly ("memory-safe") { k := and(mload(add(add(words, 8), i)), 0xffffffffffffffff) }
            value = F.add(F.mul(value, beta), F.fromBase(k));
        }
    }

    // The statement hash is absorbed directly after the key and before the statement words.
    function _transcript(bytes calldata p, uint256 m, bytes32 statementHash, bytes memory words, Replay memory r)
        private
        pure
        returns (bool)
    {
        Common.Challenges memory c = r.c;
        c.bits = 24;
        K384.State memory state = K384.prefix(Key.prefix(m));
        K384.absorb(state, abi.encodePacked(statementHash));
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
        QuorumFp4K384.absorbSlice(state, p[OOD:OOD_END]);
        c.rho = QuorumFp4K384.squeeze(state);
        c.linear = QuorumFp4K384.squeeze(state);
        c.eta = QuorumFp4K384.squeeze(state);
        if (c.eta == 0) return false;
        for (uint256 i; i < 2; ++i) {
            K384.absorbCalldata(state, K384.ABSORB, p[OOD_END + 40 * i:OOD_END + 40 * (i + 1)]);
            c.beta[i] = QuorumFp4K384.squeeze(state);
        }
        QuorumFp4K384.absorbSlice(state, p[FINAL:NONCE]);
        if (!K384.validNonce(state, uint64(bytes8(p[NONCE:HEADER])), 28)) return false;
        K384.absorbCalldata(state, K384.ABSORB, p[NONCE:HEADER]);
        c.draws = _draw(state);
        return true;
    }

    // Sample 21 distinct 24-bit positions in transcript order.
    function _draw(K384.State memory state) private pure returns (uint256[] memory ids) {
        ids = new uint256[](21);
        for (uint256 i; i < ids.length;) {
            uint256 id = K384.query(state, 24);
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
