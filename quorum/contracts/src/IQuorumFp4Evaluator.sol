// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

struct Fp4Derived {
    uint256 z;
    uint256 rho;
    uint256 linear;
    uint256 eta;
    uint256[4] beta;
    uint256[49] draws;
}

/// All extension elements use four packed big-endian uint64 limbs.
struct QuorumFp4Transcript {
    bool ok;
    uint256 gamma;
    uint256 beta;
    uint256 alpha;
    uint256 publicEval;
    Fp4Derived derived;
    uint256 z2;
    uint256 alpha2;
}

interface IQuorumFp4TranscriptAndFri {
    function run(bytes32 sh, bytes calldata stmt112, uint256 m, bytes calldata ctx14296, bytes calldata l2)
        external
        pure
        returns (QuorumFp4Transcript memory);
}

interface IQuorumFp4RecAirEval {
    function evaluate(
        bytes calldata ctx14296,
        uint256 m,
        uint256 gamma,
        uint256 beta,
        uint256 alpha,
        uint256 z,
        uint256 publicEval
    ) external pure returns (uint256 base, uint256 rhs);
}

interface IQuorumFp4FoldEval {
    function evaluate(
        bytes calldata ctx14296,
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

interface IQuorumFp4WindowEval {
    function evaluate(bytes calldata ctx14296, uint256 m, uint256 z2, Fp4Derived calldata derived)
        external
        pure
        returns (bytes memory);
}

interface IQuorumFp4WrapBinding {
    function evaluate(bytes calldata ctx, uint256 m, uint256 rho, bytes calldata windows)
        external
        pure
        returns (uint256[86] memory);
}

interface IQuorumFp4WrapAirEval {
    function evaluate(uint256[86] calldata binding, bytes calldata l2Ood, uint256 z2, uint256 alpha2)
        external
        pure
        returns (bool);
}
