// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

struct L1Derived {
    uint256 z;
    uint256 rho;
    uint256 linear;
    uint256 eta;
    uint256[4] beta;
    uint256[28] draws;
}

/// All extension elements use three packed big-endian uint64 limbs.
struct QuorumTranscript {
    bool ok;
    uint256 gamma;
    uint256 beta;
    uint256 alpha;
    uint256 publicEval;
    L1Derived derived;
    uint256 z2;
    uint256 alpha2;
}

interface IQuorumTranscriptAndFri {
    function run(bytes32 sh, bytes calldata stmt112, uint256 m, bytes calldata ctx9032, bytes calldata l2)
        external
        pure
        returns (QuorumTranscript memory);
}

interface IQuorumRecAirEval {
    function evaluate(
        bytes calldata ctx9032,
        uint256 m,
        uint256 gamma,
        uint256 beta,
        uint256 alpha,
        uint256 z,
        uint256 publicEval
    ) external pure returns (uint256 base, uint256 rhs);
}

interface IQuorumFoldEval {
    function evaluate(
        bytes calldata ctx9032,
        uint256 m,
        uint256 gamma,
        uint256 beta,
        uint256 alpha,
        uint256 z,
        uint256 publicEval,
        uint256 base,
        uint256 rhs
    ) external pure returns (bool);
}

interface IQuorumWrapBinding {
    function evaluate(bytes calldata ctx9032, uint256 m, uint256 z2, L1Derived calldata derived)
        external
        pure
        returns (uint256[119] memory);
}

interface IQuorumWrapAirEval {
    function evaluate(uint256[119] calldata binding, bytes calldata l2Ood, uint256 z2, uint256 alpha2)
        external
        pure
        returns (bool);
}
