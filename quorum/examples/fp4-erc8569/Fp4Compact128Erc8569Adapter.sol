// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {IERC165, IQuorumVerifier} from "../IQuorumVerifier.sol";
import {QuorumCompact128Wire as Wire} from "../../contracts/src/QuorumCompact128Wire.sol";
import {QuorumFp4Wire as BaseWire} from "../../contracts/src/QuorumFp4Wire.sol";

/// @notice Minimal interface implemented by QuorumCompact128RecursiveVerifier.
interface IFp4Compact128ProofVerifier {
    function PROGRAM_ID() external pure returns (bytes32);

    function verifyQuorumProof(bytes32 statementHash, uint256 policyWord, bytes calldata proof)
        external
        view
        returns (bool);
}

/// @dev Pins an immediate contract dependency by EXTCODEHASH and performs non-reverting static calls.
library Fp4VerifierCall {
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

    function checkWord(address target, bytes32 codeHash, bytes memory input, bytes32 expected)
        internal
        view
        returns (bool valid)
    {
        if (target.codehash != codeHash) return false;
        // Copy at most one word and accept only a successful, canonical 32-byte match.
        assembly ("memory-safe") {
            let success := staticcall(gas(), target, add(input, 32), mload(input), 0, 32)
            valid := and(and(success, eq(returndatasize(), 32)), eq(mload(0), expected))
        }
    }

    function check(address target, bytes32 codeHash, bytes memory input) internal view returns (bool) {
        return checkWord(target, codeHash, input, bytes32(uint256(1)));
    }
}

/// @notice ERC-8569 IQuorumVerifier adapter for the Fp4Compact128 recursive STARK verifier.
/// @dev Unaudited research example. Pins the underlying verifier by EXTCODEHASH and PROGRAM_ID at deployment,
///      refuses delegated execution, binds the 112-byte statement prefix, and converts any verifier or helper
///      revert into `false`.
contract Fp4Compact128Erc8569Adapter is IQuorumVerifier {
    error InvalidProgramId();

    address public immutable SELF;
    address public immutable PROOF_VERIFIER;
    bytes32 public immutable VERIFIER_CODE_HASH;

    constructor(address verifier_) {
        SELF = address(this);
        bytes32 codeHash = Fp4VerifierCall.pin(verifier_);
        bytes memory probe = abi.encodeCall(IFp4Compact128ProofVerifier.PROGRAM_ID, ());
        if (!Fp4VerifierCall.checkWord(verifier_, codeHash, probe, Wire.PROGRAM_ID)) revert InvalidProgramId();
        PROOF_VERIFIER = verifier_;
        VERIFIER_CODE_HASH = codeHash;
    }

    function PROGRAM_ID() external pure returns (bytes32) {
        return Wire.PROGRAM_ID;
    }

    function supportsInterface(bytes4 interfaceId) external pure override returns (bool) {
        return interfaceId == type(IERC165).interfaceId || interfaceId == type(IQuorumVerifier).interfaceId;
    }

    /// @dev The caller must independently compute the intended ACTION_TAG, CANCEL_TAG, or ROTATE_TAG digest.
    ///      QuorumCompact128Wire validates the discriminant tag, typed preimage, and full statement hash.
    ///      `false` can also mean the `staticcall` ran out of forwarded gas: do NOT treat it as cryptographic proof of
    ///      invalidity, and do not persist permanent penalty or slashing state based on it.
    function verifyQuorum(bytes32 rosterRoot, bytes32 actionDigest, uint256 policy, bytes calldata proof)
        external
        view
        override
        returns (bool)
    {
        if (address(this) != SELF) return false;
        if (proof.length < Wire.PREFIX_BYTES) return false;
        uint8 tag = uint8(proof[Wire.STATEMENT_BYTES]);
        if (tag < Wire.TAG_EXECUTE || tag > Wire.TAG_ROTATE) return false;
        if (keccak256(proof[:48]) != rosterRoot) return false;
        if (!BaseWire.isCanonicalDigest48(bytes32(proof[:32]), bytes16(proof[32:48]))) return false;
        if (bytes32(proof[48:80]) != actionDigest || uint256(bytes32(proof[80:112])) != policy) return false;
        if (BaseWire.capacity(policy) == 0) return false;

        bytes32 statementHash = keccak256(abi.encodePacked(Wire.PROGRAM_ID, proof[:48], actionDigest, policy));
        bytes memory input =
            abi.encodeCall(IFp4Compact128ProofVerifier.verifyQuorumProof, (statementHash, policy, proof));
        return Fp4VerifierCall.check(PROOF_VERIFIER, VERIFIER_CODE_HASH, input);
    }
}
