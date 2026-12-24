// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {IERC165, IQuorumVerifier} from "../IQuorumVerifier.sol";
import {VerifierCall} from "../ZeroDkgQuorumVerifierAdapter.sol";
import {LeanSphincsL2Verifier} from "./LeanSphincsL2Verifier.sol";

/// Research example. Deploy with a trusted, non-upgradeable verifier.
/// The application supplies the expected roster, signed digest and domain/count policy.
contract LeanSphincsStarkErc8569Adapter is IQuorumVerifier {
    error InvalidProgramId();

    bytes32 public constant PROGRAM_ID = keccak256("glaux.leansphincs.stark.l2.v1");
    address public immutable SELF;
    LeanSphincsL2Verifier public immutable verifier;
    bytes32 public immutable verifierCodeHash;

    constructor(LeanSphincsL2Verifier target) {
        SELF = address(this);
        verifierCodeHash = VerifierCall.pin(address(target));
        if (target.PROGRAM_ID() != PROGRAM_ID) revert InvalidProgramId();
        verifier = target;
    }

    function supportsInterface(bytes4 id) external pure override returns (bool) {
        return id == type(IERC165).interfaceId || id == type(IQuorumVerifier).interfaceId;
    }

    function verifyQuorum(bytes32 rosterRoot, bytes32 actionDigest, uint256 policy, bytes calldata proof)
        external
        view
        override
        returns (bool)
    {
        if (address(this) != SELF) return false;
        bytes memory input =
            abi.encodeCall(LeanSphincsL2Verifier.verifyProof, (rosterRoot, actionDigest, policy, proof));
        return VerifierCall.check(address(verifier), verifierCodeHash, input);
    }
}
