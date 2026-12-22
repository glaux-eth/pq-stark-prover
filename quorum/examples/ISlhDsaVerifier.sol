// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

/// @notice Verifies one pure FIPS 205 SLH-DSA-SHA2-128s signature.
/// @dev This is the GlauxSlhVerifier.sol ABI. A verifier with a different ABI needs a stateless shim.
interface ISlhDsaVerifier {
    /// @param pk The 32-byte encoded key, PK.seed || PK.root.
    /// @param ctx The FIPS 205 context string. The quorum verifier always passes an empty context.
    /// @param m The raw message. Implementations apply the FIPS 205 pure-mode prefix themselves.
    /// @param sig The 7,856-byte signature.
    function verifyPure(bytes calldata pk, bytes calldata ctx, bytes calldata m, bytes calldata sig)
        external
        view
        returns (bool);
}
