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

/// @notice WARNING: This raw signer ignores validity windows. A valid proof keeps returning the ERC-1271 magic value
///         after the `validUntil` in its preimage has passed. The consumer must supply a domain-separated digest,
///         enforce `validAfter` and `validUntil`, and prevent replay.
/// @dev The derived signers below check the window.
///      Use ZeroDkgSafeTxSigner for Safe transactions or ZeroDkgErc1271DigestSigner for application hashes.
contract SafeQuorumErc1271Signer is IERC1271 {
    error InvalidRoster();
    error InvalidPolicy();
    address public immutable SELF;
    IQuorumVerifier public immutable verifier;
    bytes32 public immutable verifierCodeHash;
    bytes32 public immutable ROSTER_ROOT;
    bytes32 public immutable rosterRootHi;
    bytes16 public immutable rosterRootLo;
    uint256 public immutable policy;

    constructor(IQuorumVerifier verifier_, bytes32 rosterRootHi_, bytes16 rosterRootLo_, uint256 policy_) {
        SELF = address(this);
        verifierCodeHash = VerifierCall.pin(address(verifier_));
        verifier = verifier_;
        if (!Wire.isCanonicalDigest48(rosterRootHi_, rosterRootLo_)) revert InvalidRoster();
        if (Wire.capacity(policy_) == 0) revert InvalidPolicy();
        rosterRootHi = rosterRootHi_;
        rosterRootLo = rosterRootLo_;
        ROSTER_ROOT = keccak256(abi.encodePacked(rosterRootHi_, rosterRootLo_));
        policy = policy_;
    }

    function actionDigest(bytes32 hash) public view virtual returns (bytes32) {
        return hash;
    }

    function _prepare(bytes32 hash, bytes calldata signature)
        internal
        view
        virtual
        returns (bool ok, bytes32 digest, bytes calldata proof)
    {
        return (true, actionDigest(hash), signature);
    }

    function isValidSignature(bytes32 hash, bytes calldata signature) external view override returns (bytes4) {
        if (address(this) != SELF) return 0xffffffff;
        (bool ok, bytes32 digest, bytes calldata proof) = _prepare(hash, signature);
        if (!ok || proof.length < Wire.PREFIX_BYTES || uint8(proof[Wire.STATEMENT_BYTES]) > Wire.TAG_CANCEL) {
            return 0xffffffff;
        }
        bytes memory input = abi.encodeCall(IQuorumVerifier.verifyQuorum, (ROSTER_ROOT, digest, policy, proof));
        if (!VerifierCall.check(address(verifier), verifierCodeHash, input)) return 0xffffffff;
        return IERC1271.isValidSignature.selector;
    }
}

/// @notice Encodes a Safe transaction hash and validity window in the execute preimage required by QuorumWire.
/// @dev Signatures carry a 16-byte big-endian `(validAfter, validUntil)` prefix before the raw wire proof.
///      Set `validUntil = type(uint64).max` for explicit non-expiring approvals; `validUntil == 0` is rejected.
contract ZeroDkgSafeTxSigner is SafeQuorumErc1271Signer {
    error WindowRequired();
    error InvalidWindow();

    constructor(IQuorumVerifier verifier_, bytes32 rosterRootHi_, bytes16 rosterRootLo_, uint256 policy_)
        SafeQuorumErc1271Signer(verifier_, rosterRootHi_, rosterRootLo_, policy_)
    {}

    function actionDigest(bytes32) public pure virtual override returns (bytes32) {
        revert WindowRequired();
    }

    function actionDigest(bytes32 hash, uint64 validAfter, uint64 validUntil) public view virtual returns (bytes32) {
        if (validUntil == 0 || validAfter > validUntil) revert InvalidWindow();
        // The signer occupies both address fields. Safe's transaction hash already commits to its nonce.
        Controller.Action memory action = Controller.Action(0, address(this), 0, 0, hash, validAfter, validUntil);
        return keccak256(
            abi.encode(
                Wire.ACTION_TAG,
                block.chainid,
                address(this),
                Runtime.PROGRAM_ID,
                rosterRootHi,
                rosterRootLo,
                policy,
                action
            )
        );
    }

    function _prepare(bytes32 hash, bytes calldata signature)
        internal
        view
        override
        returns (bool ok, bytes32 digest, bytes calldata proof)
    {
        if (signature.length < 16) return (false, bytes32(0), signature);
        uint64 validAfter = uint64(bytes8(signature[0:8]));
        uint64 validUntil = uint64(bytes8(signature[8:16]));
        if (validUntil == 0 || block.timestamp < validAfter || block.timestamp > validUntil) {
            return (false, bytes32(0), signature);
        }
        return (true, actionDigest(hash, validAfter, validUntil), signature[16:]);
    }
}

/// @notice Binds an application hash and validity window to this ERC-1271 signer and chain in a standard execute preimage.
/// @dev The application must bind its own account, purpose and nonce in hash and enforce replay protection.
contract ZeroDkgErc1271DigestSigner is ZeroDkgSafeTxSigner {
    bytes32 public constant ERC1271_DIGEST_TAG = keccak256("glaux.quorum.erc1271.digest.v1");

    constructor(IQuorumVerifier verifier_, bytes32 rosterRootHi_, bytes16 rosterRootLo_, uint256 policy_)
        ZeroDkgSafeTxSigner(verifier_, rosterRootHi_, rosterRootLo_, policy_)
    {}

    function actionDigest(bytes32 hash, uint64 validAfter, uint64 validUntil) public view override returns (bytes32) {
        // Domain-separate the calldataHash slot while preserving the wire's outer ACTION_TAG.
        return super.actionDigest(keccak256(abi.encode(ERC1271_DIGEST_TAG, hash)), validAfter, validUntil);
    }
}
