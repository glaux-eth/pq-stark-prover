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
/// @dev Use ZeroDkgSafeTxSigner for Safe transactions or ZeroDkgErc1271DigestSigner for application hashes.
contract SafeQuorumErc1271Signer is IERC1271 {
    address public immutable SELF;
    IQuorumVerifier public immutable verifier;
    bytes32 public immutable verifierCodeHash;
    bytes32 public immutable rosterRoot;
    uint256 public immutable policy;

    constructor(IQuorumVerifier verifier_, bytes32 rosterRoot_, uint256 policy_) {
        SELF = address(this);
        verifierCodeHash = VerifierCall.pin(address(verifier_));
        verifier = verifier_;
        rosterRoot = rosterRoot_;
        policy = policy_;
    }

    function actionDigest(bytes32 hash) public view virtual returns (bytes32) {
        return hash;
    }

    function isValidSignature(bytes32 hash, bytes calldata signature) external view override returns (bytes4) {
        if (address(this) != SELF) return 0xffffffff;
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

    function actionDigest(bytes32 hash) public view virtual override returns (bytes32) {
        // The signer occupies both address fields. Safe's transaction hash already commits to its nonce.
        Controller.Action memory action = Controller.Action(0, address(this), 0, 0, hash, 0, 0);
        return keccak256(
            abi.encode(Wire.ACTION_TAG, block.chainid, address(this), Runtime.PROGRAM_ID, rosterRoot, policy, action)
        );
    }
}

/// @notice Binds an application hash to this ERC-1271 signer and chain in a standard execute preimage.
/// @dev The application must bind its own account, purpose and nonce in hash and enforce replay protection.
contract ZeroDkgErc1271DigestSigner is ZeroDkgSafeTxSigner {
    bytes32 public constant ERC1271_DIGEST_TAG = keccak256("glaux.quorum.erc1271.digest.v1");

    constructor(IQuorumVerifier verifier_, bytes32 rosterRoot_, uint256 policy_)
        ZeroDkgSafeTxSigner(verifier_, rosterRoot_, policy_)
    {}

    function actionDigest(bytes32 hash) public view override returns (bytes32) {
        // Domain-separate the calldataHash slot while preserving the wire's outer ACTION_TAG.
        return super.actionDigest(keccak256(abi.encode(ERC1271_DIGEST_TAG, hash)));
    }
}
