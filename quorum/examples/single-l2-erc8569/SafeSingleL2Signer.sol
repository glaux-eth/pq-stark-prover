// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {IERC165, IQuorumVerifier} from "../IQuorumVerifier.sol";
import {IERC1271} from "../SafeQuorumErc1271Signer.sol";
import {VerifierCall} from "../ZeroDkgQuorumVerifierAdapter.sol";
import {probeWord} from "./SingleL2Erc8569Adapter.sol";
import {QuorumSingleL2Wire as Wire} from "../../contracts/src/QuorumSingleL2Wire.sol";
import {QuorumFp4Wire as BaseWire} from "../../contracts/src/QuorumFp4Wire.sol";

/// @notice Unaudited Safe 1.5.0 ERC-1271 owner for Single-Statement L2 execute proofs.
contract SafeSingleL2Signer is IERC1271 {
    error InvalidRoster();
    error InvalidPolicy();
    error InvalidWindow();

    address public immutable SELF;
    address public immutable QUORUM_VERIFIER;
    bytes32 public immutable QUORUM_VERIFIER_CODE_HASH;
    bytes32 public immutable ROSTER_ROOT;
    bytes32 public immutable ROSTER_ROOT_HI;
    bytes16 public immutable ROSTER_ROOT_LO;
    uint256 public immutable POLICY_WORD;

    constructor(address adapter, bytes32 rosterRootHi, bytes16 rosterRootLo, uint256 policyWord) {
        QUORUM_VERIFIER_CODE_HASH = VerifierCall.pin(adapter);
        if (
            !probeWord(
                    adapter,
                    abi.encodeCall(IERC165.supportsInterface, (type(IQuorumVerifier).interfaceId)),
                    bytes32(uint256(1))
                ) || !probeWord(adapter, abi.encodeCall(IERC165.supportsInterface, (bytes4(0xffffffff))), bytes32(0))
        ) revert VerifierCall.InvalidVerifier();
        if (!BaseWire.isCanonicalDigest48(rosterRootHi, rosterRootLo)) revert InvalidRoster();
        if (BaseWire.capacity(policyWord) == 0) revert InvalidPolicy();

        SELF = address(this);
        QUORUM_VERIFIER = adapter;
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

    /// @dev Safe's hash commits to its address, nonce, chain and transaction. The signer fills both address fields.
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

    function actionDigest(bytes32 safeTxHash, uint64 validAfter, uint64 validUntil)
        public
        view
        virtual
        returns (bytes32)
    {
        return keccak256(actionPreimage(safeTxHash, validAfter, validUntil));
    }

    /// @notice Accepts big-endian uint64 validAfter || uint64 validUntil || raw execute proof.
    function isValidSignature(bytes32 hash, bytes calldata signature) external view override returns (bytes4) {
        if (address(this) != SELF || signature.length < 16 + Wire.PREFIX_BYTES) return 0xffffffff;
        bytes calldata proof = signature[16:];
        if (uint8(proof[Wire.STATEMENT_BYTES]) != Wire.TAG_EXECUTE) return 0xffffffff;
        uint64 validAfter = uint64(bytes8(signature[:8]));
        uint64 validUntil = uint64(bytes8(signature[8:16]));
        if (validUntil == 0 || block.timestamp < validAfter || block.timestamp > validUntil) return 0xffffffff;

        bytes32 digest = actionDigest(hash, validAfter, validUntil);
        bytes memory input = abi.encodeCall(IQuorumVerifier.verifyQuorum, (ROSTER_ROOT, digest, POLICY_WORD, proof));
        if (!VerifierCall.check(QUORUM_VERIFIER, QUORUM_VERIFIER_CODE_HASH, input)) return 0xffffffff;
        return IERC1271.isValidSignature.selector;
    }
}
