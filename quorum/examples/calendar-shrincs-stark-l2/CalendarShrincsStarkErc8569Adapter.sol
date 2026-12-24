// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {IERC165, IQuorumVerifier} from "../IQuorumVerifier.sol";
import {VerifierCall} from "../ZeroDkgQuorumVerifierAdapter.sol";
import {CalendarShrincsL2Verifier} from "./CalendarShrincsL2Verifier.sol";

/// @notice EXPERIMENTAL / PROTOTYPE / NON-NIST stateless Calendar-SHRINCS adapter.
/// @dev The host account must enforce fast-path replay protection and epoch tracking.
///      Authenticate the deployment key and domain before enrolling this verifier.
contract CalendarShrincsStarkErc8569Adapter is IQuorumVerifier {
    error InvalidProgramId();

    bytes32 public constant PROGRAM_ID = keccak256("glaux.quorum.calendar-shrincs.l2.v1");
    address public immutable SELF;
    CalendarShrincsL2Verifier public immutable verifier;
    bytes32 public immutable verifierCodeHash;
    bytes32 public immutable domainHash;

    constructor(CalendarShrincsL2Verifier target) {
        SELF = address(this);
        verifierCodeHash = VerifierCall.pin(address(target));
        if (target.PROGRAM_ID() != PROGRAM_ID) revert InvalidProgramId();
        domainHash = target.domainHash();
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
            abi.encodeCall(CalendarShrincsL2Verifier.verifyProof, (rosterRoot, actionDigest, policy, proof));
        return VerifierCall.check(address(verifier), verifierCodeHash, input);
    }
}
