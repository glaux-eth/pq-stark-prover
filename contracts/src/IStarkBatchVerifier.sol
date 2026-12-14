// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

interface IStarkBatchVerifier {
    function verifyProof(bytes32 publicInputsHash, bytes calldata proof) external view returns (bool);
}
