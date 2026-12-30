// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {IQuorumVerifier} from "../IQuorumVerifier.sol";
import {QuorumWire as Wire} from "../../contracts/src/QuorumWire.sol";
import {QuorumRuntime as Runtime} from "../../contracts/src/generated/QuorumRuntime.sol";

/// @dev Safe 1.5.0 calls this overload for contract owners (signature type v = 0).
interface IERC1271 {
    function isValidSignature(bytes32 hash, bytes calldata signature) external view returns (bytes4);
}

/// @notice Version 1 count-mode policy word for a 9-of-12 council at capacity 16.
/// @dev Layout follows PROFILE.md "Statement and policy": version 1, mode 0 (count), depth 7,
///      capacity 16, four zero bytes, uint32 threshold 9, uint64 epoch, twelve zero bytes.
///      Epoch 0 yields a word that QuorumWire.capacity rejects.
function safe9of12Policy(uint64 epoch) pure returns (uint256) {
    return (uint256(0x01000710) << 224) | (uint256(9) << 160) | (uint256(epoch) << 96);
}

/// @notice Shared ERC-1271 path. Pins one ERC-8569 verifier adapter.
/// @dev Unaudited research example. Mirrors ZeroDkgQuorumController's verifier pinning. Any verifier failure, malformed proof or code-hash drift yields 0xffffffff.
abstract contract QuorumErc1271Core is IERC1271 {
    error InvalidVerifier();
    error InvalidRoster();
    error InvalidPolicy();

    bytes4 internal constant MAGIC_VALUE = 0x1626ba7e;
    bytes4 internal constant INVALID_SIGNATURE = 0xffffffff;

    address public immutable SELF;
    address public immutable QUORUM_VERIFIER;
    bytes32 public immutable QUORUM_VERIFIER_CODE_HASH;
    bytes32 public immutable ROSTER_ROOT;
    bytes32 public immutable ROSTER_ROOT_HI;
    bytes16 public immutable ROSTER_ROOT_LO;
    uint256 public immutable POLICY_WORD;

    constructor(address verifier, bytes32 rosterRootHi, bytes16 rosterRootLo, uint256 policyWord) {
        bool invalidCode;
        assembly ("memory-safe") {
            extcodecopy(verifier, 0, 0, 1)
            invalidCode := or(iszero(extcodesize(verifier)), eq(byte(0, mload(0)), 0xef))
        }
        if (invalidCode) revert InvalidVerifier();
        if (!Wire.isCanonicalDigest48(rosterRootHi, rosterRootLo)) revert InvalidRoster();
        if (Wire.capacity(policyWord) == 0) revert InvalidPolicy();
        SELF = address(this);
        QUORUM_VERIFIER = verifier;
        QUORUM_VERIFIER_CODE_HASH = verifier.codehash;
        ROSTER_ROOT_HI = rosterRootHi;
        ROSTER_ROOT_LO = rosterRootLo;
        ROSTER_ROOT = keccak256(abi.encodePacked(rosterRootHi, rosterRootLo));
        POLICY_WORD = policyWord;
    }

    /// @notice Extracts and validates the signed action digest and wire proof from `(hash, signature)`.
    function _prepare(bytes32 hash, bytes calldata signature)
        internal
        view
        virtual
        returns (bool ok, bytes32 digest, bytes calldata proof);

    /// @notice Returns 0x1626ba7e for a valid quorum proof within any enforced constraints and 0xffffffff otherwise.
    /// @dev Invalid proof bytes or failed constraint checks return 0xffffffff instead of reverting.
    ///      0xffffffff can also mean the verifier `staticcall` ran out of forwarded gas: do NOT treat it as
    ///      cryptographic proof of invalidity, and do not persist permanent penalty or slashing state based on it.
    function isValidSignature(bytes32 hash, bytes calldata signature) external view override returns (bytes4) {
        if (address(this) != SELF) return INVALID_SIGNATURE;
        (bool ok, bytes32 digest, bytes calldata proof) = _prepare(hash, signature);
        if (!ok || proof.length < Wire.PREFIX_BYTES || uint8(proof[Wire.STATEMENT_BYTES]) != Wire.TAG_EXECUTE) {
            return INVALID_SIGNATURE;
        }
        return _verify(digest, proof) ? MAGIC_VALUE : INVALID_SIGNATURE;
    }

    function _verify(bytes32 digest, bytes calldata proof) internal view returns (bool valid) {
        address verifier = QUORUM_VERIFIER;
        if (verifier.codehash != QUORUM_VERIFIER_CODE_HASH) return false;
        uint256 policy = POLICY_WORD;
        bytes memory input = abi.encodeCall(IQuorumVerifier.verifyQuorum, (ROSTER_ROOT, digest, policy, proof));
        // Copy at most one word and accept only a successful, canonical ABI true.
        assembly ("memory-safe") {
            let success := staticcall(gas(), verifier, add(input, 32), mload(input), 0, 32)
            valid := and(and(success, eq(returndatasize(), 32)), eq(mload(0), 1))
        }
    }
}

/// @notice One Safe contract owner that accepts a 9-of-12 post-quantum SLH-DSA quorum proof.
/// @dev Use as the sole owner of a threshold-1 Safe 1.5.0, which calls isValidSignature(bytes32,bytes).
///      Safe 1.4.1 calls the legacy isValidSignature(bytes,bytes) overload, which this contract
///      does not implement. Roster size 12 is committed in ROSTER_ROOT and not checked here.
contract Safe9of12QuorumSigner is QuorumErc1271Core {
    error InvalidWindow();

    uint256 public constant THRESHOLD = 9;
    uint256 public constant CAPACITY = 16;
    uint256 public constant COUNCIL_SIZE = 12;

    constructor(address verifier, bytes32 rosterRootHi, bytes16 rosterRootLo, uint64 epoch)
        QuorumErc1271Core(verifier, rosterRootHi, rosterRootLo, safe9of12Policy(epoch))
    {}

    /// @notice The 448-byte execute preimage (wire discriminant 0) for a Safe transaction hash and validity window.
    /// @dev This signer fills both address fields. The Safe hash fills calldataHash and already
    ///      commits to the chain, Safe address and Safe nonce.
    function actionPreimage(bytes32 safeTxHash, uint64 validAfter, uint64 validUntil)
        public
        view
        returns (bytes memory)
    {
        if (validUntil == 0 || validAfter > validUntil) revert InvalidWindow();
        bytes memory domain = abi.encode(
            Wire.ACTION_TAG,
            block.chainid,
            address(this),
            Runtime.PROGRAM_ID,
            ROSTER_ROOT_HI,
            ROSTER_ROOT_LO,
            POLICY_WORD
        );
        bytes memory action =
            abi.encode(uint64(0), address(this), uint256(0), uint64(0), safeTxHash, validAfter, validUntil);
        return bytes.concat(domain, action);
    }

    /// @notice The digest each council member signs with SLH-DSA-SHA2-128s for `(safeTxHash, validAfter, validUntil)`.
    function actionDigest(bytes32 safeTxHash, uint64 validAfter, uint64 validUntil) public view returns (bytes32) {
        return keccak256(actionPreimage(safeTxHash, validAfter, validUntil));
    }

    /// @dev Signatures carry a 16-byte big-endian `(validAfter, validUntil)` prefix before the raw wire proof.
    ///      `validUntil == 0` is rejected; set `validUntil = type(uint64).max` for explicit no-expiry approvals.
    function _prepare(bytes32 safeTxHash, bytes calldata signature)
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
        return (true, actionDigest(safeTxHash, validAfter, validUntil), signature[16:]);
    }
}
