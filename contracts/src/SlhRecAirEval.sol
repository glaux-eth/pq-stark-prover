// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;
import {RecursiveAir as A} from "./lib/RecursiveAir.sol";
import {SlhRecursivePrecomputed as C} from "./generated/SlhRecursivePrecomputed.sol";

contract SlhRecAirEval {
    /// The verifier validates context limbs and derives every challenge.
    function evaluate(
        bytes calldata p,
        uint256 m,
        uint256 gamma,
        uint256 beta,
        uint256 alpha,
        uint256 z,
        uint256 publicEval
    ) external pure returns (bool) {
        if (p.length != 8504 || (m != 4 && m != 16 && m != 32) || (z & type(uint64).max) == 0) return false;
        uint256[] memory r = new uint256[](C.SLH_REC_SIZE);
        bytes calldata ood = p[336:6960];
        A.loadWide(r, ood);
        r[276] = A.wide(z);
        r[277] = A.wide(gamma);
        r[278] = A.wide(beta);
        r[279] = A.wide(publicEval);
        uint256 bits = m == 4 ? 15 : m == 16 ? 17 : 18;
        r[280] = m << 170;
        r[281] = uint256(m == 4 ? 0x158ee068c8241329 : m == 16 ? 0xcc9e5a57b8343b3f : 0x22e1fbf03f8b95d6) << 170;
        uint256 rhs = A.quotient(ood, 239, A.squareN(z, bits));
        uint256 sum = C.evalSlhRec(r, alpha);
        return sum == rhs;
    }
}
