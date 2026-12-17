// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {IQuorumVerifier} from "./IQuorumVerifier.sol";
import {VerifierCall} from "./ZeroDkgQuorumVerifierAdapter.sol";
import {ZeroDkgQuorumController as Controller} from "../contracts/src/ZeroDkgQuorumController.sol";
import {QuorumWire as Wire} from "../contracts/src/QuorumWire.sol";
import {QuorumRuntime as Runtime} from "../contracts/src/generated/QuorumRuntime.sol";

interface IERC1271 {
    function isValidSignature(bytes32 hash, bytes calldata signature) external view returns (bytes4);
}

/// @notice The consumer supplies a domain-separated digest and enforces replay protection.
/// @dev For a native Safe transaction hash with the Zero-DKG wire format, use ZeroDkgSafeTxSigner below.
contract SafeQuorumErc1271Signer is IERC1271 {
    IQuorumVerifier public immutable verifier;
    bytes32 public immutable verifierCodeHash;
    bytes32 public immutable rosterRoot;
    uint256 public immutable policy;

    constructor(IQuorumVerifier verifier_, bytes32 rosterRoot_, uint256 policy_) {
        verifierCodeHash = VerifierCall.pin(address(verifier_));
        verifier = verifier_;
        rosterRoot = rosterRoot_;
        policy = policy_;
    }

    function actionDigest(bytes32 hash) public view virtual returns (bytes32) {
        return hash;
    }

    function isValidSignature(bytes32 hash, bytes calldata signature) external view override returns (bytes4) {
        bytes memory input =
            abi.encodeCall(IQuorumVerifier.verifyQuorum, (rosterRoot, actionDigest(hash), policy, signature));
        if (!VerifierCall.check(address(verifier), verifierCodeHash, input)) return 0xffffffff;
        return IERC1271.isValidSignature.selector;
    }
}

/// @notice Encodes a Safe transaction hash in the execute preimage required by QuorumWire.
contract ZeroDkgSafeTxSigner is SafeQuorumErc1271Signer {
    constructor(IQuorumVerifier verifier_, bytes32 rosterRoot_, uint256 policy_)
        SafeQuorumErc1271Signer(verifier_, rosterRoot_, policy_)
    {}

    function actionDigest(bytes32 hash) public view override returns (bytes32) {
        // The signer occupies both address fields. Safe's transaction hash already commits to its nonce.
        Controller.Action memory action = Controller.Action(0, address(this), 0, 0, hash, 0, 0);
        return keccak256(
            abi.encode(Wire.ACTION_TAG, block.chainid, address(this), Runtime.PROGRAM_ID, rosterRoot, policy, action)
        );
    }
}
