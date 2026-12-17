// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

interface IERC165 {
    function supportsInterface(bytes4 interfaceId) external view returns (bool);
}

/// @notice Verifies quorum approval of an application-defined digest.
/// @dev The verifier defines the roster commitment, policy encoding and proof format.
interface IQuorumVerifier is IERC165 {
    function verifyQuorum(bytes32 rosterRoot, bytes32 actionDigest, uint256 policy, bytes calldata proof)
        external
        view
        returns (bool);
}
