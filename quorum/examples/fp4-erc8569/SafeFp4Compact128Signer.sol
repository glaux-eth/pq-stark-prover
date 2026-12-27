// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {IERC165, IQuorumVerifier} from "../IQuorumVerifier.sol";
import {Fp4VerifierCall} from "./Fp4Compact128Erc8569Adapter.sol";
import {QuorumCompact128Wire as Wire} from "../../contracts/src/QuorumCompact128Wire.sol";
import {QuorumFp4Wire as BaseWire} from "../../contracts/src/QuorumFp4Wire.sol";

/// @dev Safe 1.5.0 calls this ERC-1271 overload for contract owners (signature type v = 0).
interface IERC1271 {
    function isValidSignature(bytes32 hash, bytes calldata signature) external view returns (bytes4);
}

/// @notice Version 1 count-mode policy word for a 9-of-12 council at capacity 16.
/// @dev Layout: version 1, mode 0 (count), depth 7, capacity 16, four zero bytes, uint32 threshold 9,
///      uint64 epoch, twelve zero bytes. Epoch 0 is rejected by QuorumFp4Wire.capacity.
function safe9of12Policy(uint64 epoch) pure returns (uint256) {
    return (uint256(0x01000710) << 224) | (uint256(9) << 160) | (uint256(epoch) << 96);
}

/// @notice Shared ERC-1271 path pinning one ERC-8569 Fp4Compact128 adapter by EXTCODEHASH.
/// @dev Unaudited research example. Any verifier failure, malformed proof, or code-hash drift yields 0xffffffff.
abstract contract Fp4Compact128Erc1271Core is IERC1271 {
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
        bytes32 codeHash = Fp4VerifierCall.pin(verifier);
        // Require ERC-165 advertisement of IQuorumVerifier and reject always-true stubs.
        if (
            !Fp4VerifierCall.check(
                    verifier, codeHash, abi.encodeCall(IERC165.supportsInterface, (type(IQuorumVerifier).interfaceId))
                )
                || !Fp4VerifierCall.checkWord(
                    verifier, codeHash, abi.encodeCall(IERC165.supportsInterface, (bytes4(0xffffffff))), bytes32(0)
                )
        ) {
            revert Fp4VerifierCall.InvalidVerifier();
        }
        if (!BaseWire.isCanonicalDigest48(rosterRootHi, rosterRootLo)) revert InvalidRoster();
        if (BaseWire.capacity(policyWord) == 0) revert InvalidPolicy();

        SELF = address(this);
        QUORUM_VERIFIER = verifier;
        QUORUM_VERIFIER_CODE_HASH = codeHash;
        ROSTER_ROOT_HI = rosterRootHi;
        ROSTER_ROOT_LO = rosterRootLo;
        ROSTER_ROOT = keccak256(abi.encodePacked(rosterRootHi, rosterRootLo));
        POLICY_WORD = policyWord;
    }

    function PROGRAM_ID() external pure returns (bytes32) {
        return Wire.PROGRAM_ID;
    }

    function capacity() external view returns (uint256) {
        return BaseWire.capacity(POLICY_WORD);
    }

    function threshold() external view returns (uint32) {
        return uint32(POLICY_WORD >> 160);
    }

    function epoch() external view returns (uint64) {
        return uint64(BaseWire.epoch(POLICY_WORD));
    }

    /// @notice Extracts and validates the signed action digest and compact wire proof from `(hash, signature)`.
    function _prepare(bytes32 hash, bytes calldata signature)
        internal
        view
        virtual
        returns (bool ok, bytes32 digest, bytes calldata proof);

    /// @notice Returns 0x1626ba7e for a valid execute proof inside the enforced constraints, 0xffffffff otherwise.
    function isValidSignature(bytes32 hash, bytes calldata signature) external view override returns (bytes4) {
        if (address(this) != SELF) return INVALID_SIGNATURE;
        (bool ok, bytes32 digest, bytes calldata proof) = _prepare(hash, signature);
        if (!ok || proof.length < Wire.PREFIX_BYTES || uint8(proof[Wire.STATEMENT_BYTES]) != Wire.TAG_EXECUTE) {
            return INVALID_SIGNATURE;
        }
        return _verify(digest, proof) ? MAGIC_VALUE : INVALID_SIGNATURE;
    }

    function _verify(bytes32 digest, bytes calldata proof) internal view returns (bool) {
        bytes memory input = abi.encodeCall(IQuorumVerifier.verifyQuorum, (ROSTER_ROOT, digest, POLICY_WORD, proof));
        return Fp4VerifierCall.check(QUORUM_VERIFIER, QUORUM_VERIFIER_CODE_HASH, input);
    }
}

/// @notice Safe 1.5.0 ERC-1271 contract owner backed by an Fp4Compact128 quorum proof.
/// @dev WARNING: do NOT deploy as the sole owner of a Safe 1.5.0 on a chain that enforces the EIP-7825 transaction
///      gas limit cap (16,777,216, as on Osaka). In the pre-v1.2.0 C16 benchmark, `execTransaction` exceeded the cap
///      with four nested EIP-150 63/64 gas forwards, which can lock the Safe's funds. Standalone `isValidSignature`
///      and ERC-8569 adapter calls fit in that baseline. These paths still need gas measurements with the current
///      verifier. For Safe 1.5.0 execution on capped chains, use the Single-Statement L2 signer
///      (`quorum/examples/single-l2-erc8569`, 9.38M-9.42M gas) or keep an independent backup owner as a recovery path.
///      In a threshold-1 Safe, that backup owner can act without the quorum.
///      On chains without the cap, use with a threshold-1 Safe 1.5.0 with no enabled modules.
///      Supports any valid QuorumFp4Wire policy word, including `safe9of12Policy(epoch)`.
///      Signatures carry a 16-byte big-endian `(validAfter, validUntil)` prefix before the raw wire proof.
///      Safe 1.4.1 uses the legacy `isValidSignature(bytes,bytes)` overload, which is intentionally omitted.
contract SafeFp4Compact128Signer is Fp4Compact128Erc1271Core {
    error InvalidWindow();

    constructor(address verifier, bytes32 rosterRootHi, bytes16 rosterRootLo, uint256 policyWord)
        Fp4Compact128Erc1271Core(verifier, rosterRootHi, rosterRootLo, policyWord)
    {}

    /// @notice The 448-byte execute preimage (wire discriminant 0x90) for a Safe transaction hash and window.
    /// @dev This signer occupies both address fields; `safeTxHash` occupies `calldataHash` and commits to the
    ///      chain, Safe address, and Safe nonce.
    function actionPreimage(bytes32 safeTxHash, uint64 validAfter, uint64 validUntil)
        public
        view
        returns (bytes memory)
    {
        if (validUntil == 0 || validAfter > validUntil) revert InvalidWindow();
        bytes memory domain = abi.encode(
            Wire.ACTION_TAG, block.chainid, address(this), Wire.PROGRAM_ID, ROSTER_ROOT_HI, ROSTER_ROOT_LO, POLICY_WORD
        );
        bytes memory action =
            abi.encode(uint64(0), address(this), uint256(0), uint64(0), safeTxHash, validAfter, validUntil);
        return bytes.concat(domain, action);
    }

    /// @notice The digest each council member signs with SLH-DSA-SHA2-128s for `(safeTxHash, validAfter, validUntil)`.
    function actionDigest(bytes32 safeTxHash, uint64 validAfter, uint64 validUntil) public view returns (bytes32) {
        return keccak256(actionPreimage(safeTxHash, validAfter, validUntil));
    }

    function _prepare(bytes32 safeTxHash, bytes calldata signature)
        internal
        view
        virtual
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
