// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {GoldilocksExt3 as F} from "stark-lib/GoldilocksExt3.sol";
import {RecursiveAir as A} from "stark-lib/RecursiveAir.sol";
import {P2SpxRecursivePrecomputed as C} from "stark-generated/P2SpxRecursivePrecomputed.sol";
import {IQuorumWrapAirEval} from "./IQuorumEvaluator.sol";
import {QuorumWire as Wire} from "./QuorumWire.sol";

contract QuorumWrapAirEval is IQuorumWrapAirEval {
    /// The caller authenticates the L2 openings and recomputes the binding and challenges.
    function evaluate(uint256[116] calldata binding, bytes calldata l2Ood, uint256 z2, uint256 alpha2)
        external
        pure
        returns (bool)
    {
        uint256[] memory registers = new uint256[](C.WRAP_SIZE);
        if (
            l2Ood.length != Wire.L2_OOD_END - Wire.L2_OOD_START || !F.isCanonical(z2) || (z2 & type(uint64).max) == 0
                || !F.isCanonical(alpha2)
        ) return false;
        assembly ("memory-safe") {
            // The shared AIR starts its register file at 160, followed by 120 openings and the binding.
            if iszero(eq(registers, 128)) { revert(0, 0) }
            calldatacopy(add(registers, 3872), binding, 3712)
        }
        A.loadWide(registers, l2Ood);
        return C.evalWRAP(registers, alpha2) == A.quotient(l2Ood, 69, A.squareN(z2, 15));
    }
}
