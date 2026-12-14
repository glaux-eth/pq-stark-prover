// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {GoldilocksExt2 as F} from "./lib/GoldilocksExt2.sol";
import {P2SpxPrecomputed as C} from "./generated/P2SpxPrecomputed.sol";

/// Straight-line arithmetic compiled from air::evaluate by xtask.
/// Registers 0..168 hold OOD values, 169..177 the round constants,
/// 178..189 the public columns, 190..255 literals and 256 onward temporaries.
contract P2SpxAirEval {
    function evaluate(uint128[169] calldata ood, uint64[12][4] calldata words, uint256 slots, uint128 z, uint128 alpha)
        external
        pure
        returns (uint128)
    {
        uint128[] memory r = new uint128[](C.REGISTERS);
        for (uint256 i; i < 169; ++i) {
            r[i] = ood[i];
        }
        _constants(r, F.pow(z, 2048 * slots));
        _public(r, words, slots, z);
        return _run(r, alpha);
    }

    function _constant(bytes memory data, uint256 offset) private pure returns (uint128 value) {
        assembly ("memory-safe") {
            value := shl(64, shr(192, mload(add(add(data, 32), offset))))
        }
    }

    function _constants(uint128[] memory r, uint128 y) private pure {
        bytes memory table = C.HORNER;
        for (uint256 i; i < 9; ++i) {
            uint128 v;
            uint256 end = i == 8 ? 688 : 64 * (i + 1);
            while (end > 64 * i) {
                end -= 8;
                v = F.add(F.mul(v, y), _constant(table, end));
            }
            r[169 + i] = v;
        }
        bytes memory literals = C.LITERALS;
        for (uint256 j; j < literals.length; j += 8) {
            r[190 + j / 8] = _constant(literals, j);
        }
    }

    function _public(uint128[] memory r, uint64[12][4] calldata words, uint256 slots, uint128 z) private pure {
        uint64 root = slots == 4 ? C.ROOT_4 : uint64(F.P - 1);
        // The bridge pads to 1, 2 or 4 slots.
        // forge-lint: disable-next-line(unsafe-typecast)
        uint128 factor = F.scale(F.sub(F.pow(z, slots), F.ONE), F.inverse(uint64(slots)));
        uint64 point = 1;
        for (uint256 i; i < slots; ++i) {
            uint128 weight = F.mul(F.scale(factor, point), F.inv(F.sub(z, F.lift(point))));
            for (uint256 j; j < 12; ++j) {
                r[178 + j] = F.add(r[178 + j], F.scale(weight, words[i][j]));
            }
            point = uint64(mulmod(point, root, F.P));
        }
    }

    function _run(uint128[] memory r, uint128 alpha) private pure returns (uint128 sum) {
        bytes memory code = C.CIRCUIT;
        uint128 weight = F.ONE;
        uint256 dest = 256;
        unchecked {
            for (uint256 i; i < code.length; i += 4) {
                uint256 ins;
                assembly ("memory-safe") { ins := shr(224, mload(add(add(code, 32), i))) }
                uint256 op = ins >> 30;
                uint128 b = r[ins & 32767];
                if (op == 3) {
                    sum = F.add(sum, F.mul(weight, b));
                    weight = F.mul(weight, alpha);
                } else {
                    uint128 a = r[(ins >> 15) & 32767];
                    r[dest++] = op == 0 ? F.add(a, b) : op == 1 ? F.sub(a, b) : F.mul(a, b);
                }
            }
        }
    }
}
