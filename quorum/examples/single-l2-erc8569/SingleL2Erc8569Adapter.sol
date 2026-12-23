// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {IERC165, IQuorumVerifier} from "../IQuorumVerifier.sol";
import {VerifierCall} from "../ZeroDkgQuorumVerifierAdapter.sol";
import {QuorumSingleL2RecursiveVerifier as Verifier} from "../../contracts/src/QuorumSingleL2RecursiveVerifier.sol";
import {QuorumSingleL2Wire as Wire} from "../../contracts/src/QuorumSingleL2Wire.sol";
import {QuorumFp4Wire as BaseWire} from "../../contracts/src/QuorumFp4Wire.sol";

/// @dev Constructor probes must return exactly one ABI word, including for a negative ERC-165 response.
function probeWord(address target, bytes memory input, bytes32 expected) view returns (bool valid) {
    assembly ("memory-safe") {
        let success := staticcall(gas(), target, add(input, 32), mload(input), 0, 32)
        valid := and(and(success, eq(returndatasize(), 32)), eq(mload(0), expected))
    }
}

/// @notice Unaudited ERC-8569 adapter for Single-Statement L2 execute, cancel and rotate proofs.
/// @dev The consumer supplies the expected digest of the typed action.
contract SingleL2Erc8569Adapter is IQuorumVerifier {
    error InvalidProgramId();

    address public immutable SELF;
    address public immutable PROOF_VERIFIER;
    bytes32 public immutable VERIFIER_CODE_HASH;

    constructor(address verifier) {
        SELF = address(this);
        PROOF_VERIFIER = verifier;
        VERIFIER_CODE_HASH = VerifierCall.pin(verifier);
        if (!probeWord(verifier, abi.encodeCall(Verifier.PROGRAM_ID, ()), Wire.PROGRAM_ID)) {
            revert InvalidProgramId();
        }
    }

    function PROGRAM_ID() external pure returns (bytes32) {
        return Wire.PROGRAM_ID;
    }

    function supportsInterface(bytes4 interfaceId) external pure override returns (bool) {
        return interfaceId == type(IERC165).interfaceId || interfaceId == type(IQuorumVerifier).interfaceId;
    }

    function verifyQuorum(bytes32 rosterRoot, bytes32 actionDigest, uint256 policy, bytes calldata proof)
        external
        view
        override
        returns (bool)
    {
        if (address(this) != SELF || proof.length < Wire.PREFIX_BYTES) return false;
        uint8 tag = uint8(proof[Wire.STATEMENT_BYTES]);
        if (tag < Wire.TAG_EXECUTE || tag > Wire.TAG_ROTATE) return false;
        if (keccak256(proof[:48]) != rosterRoot) return false;
        if (!BaseWire.isCanonicalDigest48(bytes32(proof[:32]), bytes16(proof[32:48]))) return false;
        if (bytes32(proof[48:80]) != actionDigest || uint256(bytes32(proof[80:112])) != policy) return false;
        if (BaseWire.capacity(policy) == 0) return false;

        bytes32 statementHash = keccak256(abi.encodePacked(Wire.PROGRAM_ID, proof[:48], actionDigest, policy));
        bytes memory input = abi.encodeCall(Verifier.verifyQuorumProof, (statementHash, policy, proof));
        return VerifierCall.check(PROOF_VERIFIER, VERIFIER_CODE_HASH, input);
    }
}
