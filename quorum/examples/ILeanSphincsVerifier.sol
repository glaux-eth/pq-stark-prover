// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

/// @notice Verifies one leanSPHINCS-160 signature.
/// @dev Matches the pure implementation in glaux-eth/leansphincs-verifier v0.1.0 (Solidity 0.8.28).
///      The return value is a Boolean, even though the selector matches ERC-7913.
interface ILeanSphincsVerifier {
    /// @param pk The 40-byte public key, public seed followed by hypertree root.
    /// @param digest The application digest. The signer signs "CALSHR01" || digest.
    /// @param sig The 6,772-byte signature.
    function verify(bytes calldata pk, bytes32 digest, bytes calldata sig) external pure returns (bool);
}
