// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {IERC165, IQuorumVerifier} from "./IQuorumVerifier.sol";
import {IQuorumProofVerifier} from "../contracts/src/ZeroDkgQuorumController.sol";
import {QuorumWire as Wire} from "../contracts/src/QuorumWire.sol";
import {QuorumRuntime as Runtime} from "../contracts/src/generated/QuorumRuntime.sol";

/// @dev Both the signer and the adapter pin their immediate dependency.
library VerifierCall {
    error InvalidVerifier();

    function pin(address target) internal view returns (bytes32) {
        bool invalidCode;
        assembly ("memory-safe") {
            extcodecopy(target, 0, 0, 1)
            invalidCode := or(iszero(extcodesize(target)), eq(byte(0, mload(0)), 0xef))
        }
        if (invalidCode) revert InvalidVerifier();
        return target.codehash;
    }

    function check(address target, bytes32 codeHash, bytes memory input) internal view returns (bool valid) {
        if (target.codehash != codeHash) return false;
        // Copy at most one word and accept only a successful, canonical ABI true.
        assembly ("memory-safe") {
            let success := staticcall(gas(), target, add(input, 32), mload(input), 0, 32)
            valid := and(and(success, eq(returndatasize(), 32)), eq(mload(0), 1))
        }
    }
}

contract ZeroDkgQuorumVerifierAdapter is IQuorumVerifier {
    address public immutable SELF;
    IQuorumProofVerifier public immutable verifier;
    bytes32 public immutable verifierCodeHash;

    constructor(IQuorumProofVerifier verifier_) {
        SELF = address(this);
        verifierCodeHash = VerifierCall.pin(address(verifier_));
        verifier = verifier_;
    }

    function supportsInterface(bytes4 interfaceId) external pure override returns (bool) {
        return interfaceId == type(IERC165).interfaceId || interfaceId == type(IQuorumVerifier).interfaceId;
    }

    /// @dev The consumer must independently hash the intended ACTION_TAG, CANCEL_TAG, or ROTATE_TAG preimage.
    /// The digest is opaque here. QuorumWire checks the proof's discriminant, typed preimage and digest.
    function verifyQuorum(bytes32 rosterRoot, bytes32 actionDigest, uint256 policy, bytes calldata proof)
        external
        view
        override
        returns (bool)
    {
        if (address(this) != SELF) return false;
        if (proof.length < 112 || keccak256(proof[:48]) != rosterRoot) return false;
        if (!Wire.isCanonicalDigest48(bytes32(proof[:32]), bytes16(proof[32:48]))) return false;
        bytes32 statementHash = keccak256(abi.encodePacked(Runtime.PROGRAM_ID, proof[:48], actionDigest, policy));
        bytes memory input = abi.encodeCall(IQuorumProofVerifier.verifyQuorumProof, (statementHash, policy, proof));
        return VerifierCall.check(address(verifier), verifierCodeHash, input);
    }
}
