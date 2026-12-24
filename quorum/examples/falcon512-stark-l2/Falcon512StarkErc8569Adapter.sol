// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {IERC165, IQuorumVerifier} from "../IQuorumVerifier.sol";
import {Fp4VerifierCall} from "../fp4-erc8569/Fp4Compact128Erc8569Adapter.sol";
import {QuorumFp4Wire as BaseWire} from "../../contracts/src/QuorumFp4Wire.sol";
import {Falcon512L2Verifier} from "./Falcon512L2Verifier.sol";

/// @notice ERC-8569 adapter for the Falcon-512 recursive STARK verifier.
/// @dev Unaudited research example. `rosterRoot` is the Keccak-256 hash of the 48-byte Poseidon2
///      roster root. The verifier is pinned by EXTCODEHASH and program ID at deployment. Delegated
///      execution returns false, and so does any verifier or helper revert.
contract Falcon512StarkErc8569Adapter is IQuorumVerifier {
    error InvalidProgramId();

    bytes32 public constant PROGRAM_ID = keccak256("glaux.quorum.falcon512.l2.v1");

    address public immutable SELF;
    address public immutable PROOF_VERIFIER;
    bytes32 public immutable VERIFIER_CODE_HASH;

    constructor(address verifier) {
        SELF = address(this);
        // Rejects empty accounts and 0xef01-prefixed delegation indicators.
        bytes32 codeHash = Fp4VerifierCall.pin(verifier);
        bytes memory probe = abi.encodeWithSignature("PROGRAM_ID()");
        if (!Fp4VerifierCall.checkWord(verifier, codeHash, probe, PROGRAM_ID)) revert InvalidProgramId();
        PROOF_VERIFIER = verifier;
        VERIFIER_CODE_HASH = codeHash;
    }

    function supportsInterface(bytes4 interfaceId) external pure override returns (bool) {
        return interfaceId == type(IERC165).interfaceId || interfaceId == type(IQuorumVerifier).interfaceId;
    }

    /// @dev The proof has no action preimage. The caller must compute `actionDigest` from the action
    ///      it will execute, including the chain, account, PROGRAM_ID and a nonce.
    function verifyQuorum(bytes32 rosterRoot, bytes32 actionDigest, uint256 policy, bytes calldata proof)
        external
        view
        override
        returns (bool)
    {
        if (address(this) != SELF || proof.length < 112) return false;
        if (keccak256(proof[:48]) != rosterRoot) return false;
        if (!BaseWire.isCanonicalDigest48(bytes32(proof[:32]), bytes16(proof[32:48]))) return false;
        if (bytes32(proof[48:80]) != actionDigest || uint256(bytes32(proof[80:112])) != policy) return false;
        if (BaseWire.capacity(policy) == 0) return false;

        bytes32 statementHash = keccak256(abi.encodePacked(PROGRAM_ID, proof[:112]));
        bytes memory input = abi.encodeCall(Falcon512L2Verifier.verifyQuorumProof, (statementHash, policy, proof));
        return Fp4VerifierCall.check(PROOF_VERIFIER, VERIFIER_CODE_HASH, input);
    }
}
