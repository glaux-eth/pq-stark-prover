// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;
import {P2SpxRecursivePrecomputed as C} from "../src/generated/P2SpxRecursivePrecomputed.sol";

import {RecursiveTranscript} from "../src/P2SpxRecursiveBatchVerifier.sol";
import {OuterFri} from "../src/lib/OuterFri.sol";
import {RecursiveAir as A} from "../src/lib/RecursiveAir.sol";
import {BatchBridgeV2 as Bridge} from "../src/lib/BatchBridgeV2.sol";
import {GoldilocksExt3 as F} from "../src/lib/GoldilocksExt3.sol";
import {Cubic as U} from "../src/lib/Cubic.sol";

abstract contract KernelExample {
    uint256 constant P = 0xffffffff00000001;
    uint256 constant ALPHA = (17 << 128) | (19 << 64) | 23;

    // Match the native AIR input in recursive_codegen. Nonzero residuals
    // distinguish omitted constraints from a correct zero on a valid trace.
    function example(uint256 size, uint256 count) internal pure returns (uint256[] memory r) {
        r = new uint256[](size);
        for (uint256 i; i < count; ++i) {
            uint256 v;
            for (uint256 j; j < 3; ++j) {
                uint256 x = 3 * i + j + 1;
                uint256 a = x;
                for (uint256 k; k < 4; ++k) {
                    a = mulmod(mulmod(a, a, P), x, P);
                }
                v = (v << 64) | (P - a);
            }
            r[i] = v;
        }
    }
}

contract RecKernelVectors is KernelExample {
    function testRecResiduals() public pure {
        uint256[] memory r = example(C.REC_SIZE, 280);
        r[280] = 32 << 128;
        r[281] = 0x22e1fbf03f8b95d6 << 128;
        for (uint256 i; i < 282; ++i) {
            r[i] = A.wide(r[i]);
        }
        require(C.evalREC(r, ALPHA) == C.REC_EXAMPLE);
    }
}

contract WrapKernelVectors is KernelExample {
    function testWrapResiduals() public pure {
        uint256[] memory r = example(C.WRAP_SIZE, 236);
        for (uint256 i; i < 236; ++i) {
            r[i] = A.wide(r[i]);
        }
        require(C.evalWRAP(r, ALPHA) == C.WRAP_EXAMPLE);
    }
}

contract FriKernelVectors is KernelExample {
    function binding(bytes calldata values, uint256 ratio, uint256 x)
        external
        pure
        returns (uint256 folded, uint256 evaluated)
    {
        uint256 at;
        assembly ("memory-safe") { at := values.offset }
        folded = OuterFri.fold(at, ratio);
        A.reservePoly();
        A.unpackPoly(values, 0);
        evaluated = A.horner(x);
    }

    // Direct inverse DFT, independent of the radix-eight factorization.
    function referenceFold(uint256[8] memory group, uint256 ratio) private pure returns (uint256 result) {
        uint256 step = 1;
        uint256 power = A.ONE;
        for (uint256 i; i < 8; ++i) {
            uint256 coefficient;
            uint256 twist = 1;
            for (uint256 j; j < 8; ++j) {
                coefficient = U.add(coefficient, U.mulBase(group[j], twist));
                twist = mulmod(twist, step, P);
            }
            result = U.add(result, F.mul(coefficient, power));
            power = F.mul(power, ratio);
            step = mulmod(step, 0xffffffff00, P);
        }
        return U.mulBase(result, 0xdfffffff20000001);
    }

    function testFuzzFoldAndHorner(uint64 a, uint64 b, uint64 c) public view {
        uint256 ratio = F.pack(a % P, b % P, c % P);
        uint256[8] memory group;
        bytes memory data = new bytes(1536);
        uint256 expected;
        for (uint256 i = 64; i > 0;) {
            --i;
            uint256 seed = uint256(keccak256(abi.encode(i, ratio)));
            uint256 v = F.pack(seed % P, (seed >> 64) % P, (seed >> 128) % P);
            if (i < 8) group[i] = v;
            expected = U.add(U.mulBase(expected, a % P), v);
            assembly ("memory-safe") { mstore(add(add(data, 24), mul(i, 24)), v) }
        }
        assembly ("memory-safe") { mstore(data, 1536) }
        (uint256 folded, uint256 evaluated) = this.binding(data, ratio, a % P);
        require(evaluated == expected && folded == referenceFold(group, ratio));
    }

    function testFoldAndHorner() public view {
        uint256[] memory v = example(65, 65);
        require(v[64] == C.RATIO_EXAMPLE);
        bytes memory data = new bytes(1536);
        for (uint256 i = 64; i > 0;) {
            --i;
            uint256 x = v[i];
            assembly ("memory-safe") { mstore(add(add(data, 24), mul(i, 24)), x) }
        }
        assembly ("memory-safe") { mstore(data, 1536) }
        (uint256 folded, uint256 evaluated) = this.binding(data, C.RATIO_EXAMPLE, P - 1);
        require(folded == C.FOLD_EXAMPLE && evaluated == C.HORNER_EXAMPLE);
    }
}

contract TranscriptKernelVectors is RecursiveTranscript {
    function testPublicRlc() public pure {
        A.reservePoly();
        bytes memory pairs = new bytes(1536 * 8);
        for (uint256 i = 1536; i > 0; --i) {
            uint256 x = i;
            for (uint256 j; j < 4; ++j) {
                x = mulmod(mulmod(x, x, P), i, P);
            }
            assembly ("memory-safe") { mstore(add(pairs, mul(i, 8)), sub(P, x)) }
        }
        assembly ("memory-safe") { mstore(pairs, 12288) }
        require(_publicRlc(pairs, C.RATIO_EXAMPLE) == C.PUBLIC_RLC_EXAMPLE);
    }

    function testFuzzRlc(uint64 a, uint64 b, uint64 c) public pure {
        uint256 beta = F.pack(a % P, b % P, c % P);
        A.reservePoly();
        bytes memory pairs = new bytes(384 * 4);
        uint256 expected;
        for (uint256 i; i < 192; ++i) {
            uint256 word = uint256(keccak256(abi.encode(i, beta))) % P;
            expected = U.add(F.mul(expected, beta), word << 128);
            assembly ("memory-safe") {
                let dest := add(add(pairs, 8), mul(i, 8))
                mstore(dest, or(and(mload(dest), not(MASK)), word))
            }
        }
        require(_publicRlc(pairs, beta) == expected);
    }

    function parse(bytes calldata ctx) external pure returns (bool) {
        Bridge.Statement memory s;
        s.slots = 16;
        bytes memory data = new bytes(32 + 1536);
        assembly ("memory-safe") {
            data := add(data, 32)
            mstore(data, 1536)
        }
        s.data = data;
        Inner memory inner;
        return _l1Transcript(ctx, s, inner);
    }

    // Isolate the transcript parser. This nonce satisfies 24 bits of PoW
    // for the zero context and zero pairs, and is larger than P.
    function testRawNonce() public view {
        bytes memory ctx = bytes.concat(new bytes(8496), hex"ffffffff00dac570");
        require(this.parse(ctx));
        ctx[8503] ^= 0x01;
        require(!this.parse(ctx));
        ctx[8503] ^= 0x01;
        ctx[335] = 0x01;
        require(!this.parse(ctx));
    }
}
