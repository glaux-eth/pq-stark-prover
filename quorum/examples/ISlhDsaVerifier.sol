// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

/// @notice Verifies one pure FIPS 205 SLH-DSA-SHA2-128s signature with an empty context.
/// @dev A verifier with a different ABI needs a stateless shim that implements this interface.
interface ISlhDsaVerifier {
    /// @param publicKey The 32-byte encoded key, PK.seed || PK.root.
    /// @param message The raw 32-byte message. Implementations apply the FIPS 205 pure-mode prefix themselves.
    /// @param signature The 7,856-byte signature.
    function verify(bytes32 publicKey, bytes32 message, bytes calldata signature) external view returns (bool);
}
