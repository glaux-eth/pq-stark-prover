// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {IERC165, IQuorumVerifier} from "../IQuorumVerifier.sol";
import {Fp4VerifierCall, IFp4Compact128ProofVerifier} from "./Fp4Compact128Erc8569Adapter.sol";
import {QuorumCompact128V2Wire as Wire} from "../../contracts/src/QuorumCompact128V2Wire.sol";
import {QuorumFp4Wire as BaseWire} from "../../contracts/src/QuorumFp4Wire.sol";

/// @notice ERC-8569 IQuorumVerifier adapter for the Fp4Compact128 V2 recursive STARK verifier.
/// @dev Unaudited research example. Pins the underlying verifier by EXTCODEHASH and PROGRAM_ID at deployment,
///      refuses delegated execution, binds the 112-byte statement prefix for C64/C128 policies, and converts any
///      verifier or helper revert into `false`.
contract Fp4Compact128V2Erc8569Adapter is IQuorumVerifier {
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
    ///      QuorumCompact128V2Wire validates the discriminant tag, typed preimage, and full statement hash.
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
        uint256 c = BaseWire.capacity(policy);
        if (c != 64 && c != 128) return false;

        bytes32 statementHash = keccak256(abi.encodePacked(Wire.PROGRAM_ID, proof[:48], actionDigest, policy));
        bytes memory input =
            abi.encodeCall(IFp4Compact128ProofVerifier.verifyQuorumProof, (statementHash, policy, proof));
        return Fp4VerifierCall.check(PROOF_VERIFIER, VERIFIER_CODE_HASH, input);
    }
}
