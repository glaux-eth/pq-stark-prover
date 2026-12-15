// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;
import {IStarkBatchVerifier} from "./IStarkBatchVerifier.sol";
import {WrapBindingAndAir} from "./WrapBindingAndAir.sol";
import {RecAirEval} from "./RecAirEval.sol";
import {K384} from "./lib/K384.sol";
import {K384Multiproof as Merkle} from "./lib/K384Multiproof.sol";
import {BatchBridgeV2 as Bridge} from "./lib/BatchBridgeV2.sol";
import {RecursiveAir as A} from "./lib/RecursiveAir.sol";
import {OuterFri as Fri} from "./lib/OuterFri.sol";
import {P2SpxRecursivePrecomputed as C} from "./generated/P2SpxRecursivePrecomputed.sol";
import {RecursiveRuntime as R} from "./generated/RecursiveRuntime.sol";

abstract contract RecursiveTranscript {
    uint256 constant P = 0xffffffff00000001;
    uint256 constant MASK = 0xffffffffffffffff;

    struct Inner {
        uint256 gamma;
        uint256 beta;
        uint256 alpha;
        WrapBindingAndAir.L1Derived derived;
        K384.State state;
    }

    function _l1Transcript(bytes calldata ctx, Bridge.Statement memory s, Inner memory inner)
        internal
        pure
        returns (bool)
    {
        if (ctx.length != 8504 || !Merkle.canonical(ctx[:8496])) return false;
        if (s.slots == 16 && (bytes32(ctx[288:320]) != 0 || bytes16(ctx[320:336]) != 0)) return false;
        K384.State memory state =
            K384.prefix(s.slots == 16 ? C.L1_PREFIX_4 : s.slots == 64 ? C.L1_PREFIX_16 : C.L1_PREFIX_32);
        K384.absorbStatement(state, s.data);
        K384.absorbCalldata(state, K384.ABSORB, ctx[:48]);
        inner.gamma = K384.squeezeFp3(state);
        inner.beta = K384.squeezeFp3(state);
        K384.absorbCalldata(state, K384.ABSORB, ctx[48:96]);
        inner.alpha = K384.squeezeFp3(state);
        K384.absorbCalldata(state, K384.ABSORB, ctx[96:144]);
        WrapBindingAndAir.L1Derived memory d = inner.derived;
        do {
            d.z = K384.squeezeFp3(state);
        } while (uint64(d.z) == 0);
        K384.absorbCalldata(state, K384.ABSORB_FP3_SLICE, ctx[336:6960]);
        d.rho = K384.squeezeFp3(state);
        d.linear = K384.squeezeFp3(state);
        uint256 rounds = s.slots == 16 ? 3 : 4;
        for (uint256 i; i < rounds; ++i) {
            K384.absorbCalldata(state, K384.ABSORB, ctx[144 + 48 * i:192 + 48 * i]);
            d.beta[i] = K384.squeezeFp3(state);
        }
        K384.absorbCalldata(state, K384.ABSORB_FP3_SLICE, ctx[6960:8496]);
        if (!K384.validNonce(state, uint64(bytes8(ctx[8496:])), 24)) return false;
        K384.absorbCalldata(state, K384.ABSORB, ctx[8496:]);
        inner.state = state;
        uint8 bits = s.slots == 16 ? 21 : s.slots == 64 ? 23 : 24;
        K384.queries(state, bits, d.draws);
        return true;
    }

    // All supported statement lengths are multiples of 32 base words.
    // Sum a block without reductions (< 32 P^2), then advance by beta^32.
    function _publicRlc(bytes memory pairs, uint256 beta) internal pure returns (uint256 value) {
        return C.publicRlc(pairs, beta);
    }
}

contract P2SpxRecursiveBatchVerifier is IStarkBatchVerifier, RecursiveTranscript {
    bytes32 public constant PROGRAM_ID = keccak256("glaux.p2spx.stark.v2.scheme3");
    uint256 public constant SCHEME_ID = 3;
    address public immutable WRAP;
    address public immutable REC;
    bytes32 public constant WRAP_HASH = R.WRAP_HASH;
    bytes32 public constant REC_HASH = R.REC_HASH;

    constructor(address wrap, address rec) {
        require(wrap.codehash == R.WRAP_HASH && rec.codehash == R.REC_HASH);
        WRAP = wrap;
        REC = rec;
    }

    function _draw(K384.State memory state) private pure returns (uint256[] memory ids) {
        ids = new uint256[](17);
        assembly ("memory-safe") {
            mstore(32, shl(112, mload(add(state, 32))))
            mstore(2, mload(state))
            mstore8(1, 6)
            let begin := add(ids, 32)
            let ptr := begin
            let seen := 0
            for {} lt(ptr, add(begin, 544)) {} {
                mstore8(0, 0x80)
                mstore8(50, 24)
                let hi := keccak256(0, 51)
                mstore8(0, 0x81)
                mstore(32, shr(16, keccak256(0, 51)))
                mstore(2, hi)
                let id := and(shr(192, hi), 0xffffff)
                let bit := shl(and(id, 255), 1)
                mstore(ptr, id)
                // A low-byte collision requires an exact duplicate check.
                if and(seen, bit) {
                    let i := begin
                    for {} iszero(eq(mload(i), id)) { i := add(i, 32) } {}
                    if lt(i, ptr) { continue }
                }
                seen := or(seen, bit)
                ptr := add(ptr, 32)
            }
        }
    }

    function _l2Transcript(bytes calldata p, bytes32 publicInputsHash, K384.State memory l1, Fri.Challenges memory c)
        internal
        pure
        returns (bool)
    {
        if (p.length < 4664 || !Merkle.canonical(p[96:2976]) || !Merkle.canonical(p[3120:4656])) return false;
        K384.State memory state = K384.prefix(C.L2_PREFIX);
        K384.absorb(state, abi.encodePacked(publicInputsHash));
        K384.absorbFpSlice(state, K384.stateToFp12(l1));
        K384.absorbCalldata(state, K384.ABSORB, p[:48]);
        c.alpha = K384.squeezeFp3(state);
        K384.absorbCalldata(state, K384.ABSORB, p[48:96]);
        do {
            c.z = K384.squeezeFp3(state);
        } while (uint64(c.z) == 0);
        K384.absorbCalldata(state, K384.ABSORB_FP3_SLICE, p[96:2976]);
        c.rho = K384.squeezeFp3(state);
        c.linear = K384.squeezeFp3(state);
        for (uint256 i; i < 3; ++i) {
            K384.absorbCalldata(state, K384.ABSORB, p[2976 + 48 * i:3024 + 48 * i]);
            c.beta[i] = K384.squeezeFp3(state);
        }
        K384.absorbCalldata(state, K384.ABSORB_FP3_SLICE, p[3120:4656]);
        if (!K384.validNonce(state, uint64(bytes8(p[4656:4664])), 29)) return false;
        K384.absorbCalldata(state, K384.ABSORB, p[4656:4664]);
        c.draws = _draw(state);
        return true;
    }

    function _air(
        bytes calldata ctx,
        bytes calldata p,
        Bridge.Statement memory s,
        Inner memory inner,
        Fri.Challenges memory c
    ) private view returns (bool) {
        uint256 m = s.slots / 4;
        uint256 expected = _publicRlc(s.data, inner.beta);
        if (!RecAirEval(REC).evaluate(ctx, m, inner.gamma, inner.beta, inner.alpha, inner.derived.z, expected)) {
            return false;
        }
        return WrapBindingAndAir(WRAP).evaluate(ctx, m, p[96:2976], c.z, c.alpha, inner.derived);
    }

    function verifyProof(bytes32 publicInputsHash, bytes calldata proof) external view returns (bool) {
        if (WRAP.codehash != WRAP_HASH || REC.codehash != REC_HASH) return false;
        A.reservePoly();
        // Allocate the three 76-word DEEP weight lanes after the coefficients.
        assembly ("memory-safe") { mstore(64, 13600) }
        Bridge.Statement memory s;
        if (!Bridge.parse(proof, PROGRAM_ID, publicInputsHash, s) || proof.length < s.end + 8504) return false;
        bytes calldata ctx = proof[s.end:s.end + 8504];
        bytes calldata p = proof[s.end + 8504:];
        Inner memory inner;
        Fri.Challenges memory c;
        if (!_l1Transcript(ctx, s, inner) || !_l2Transcript(p, publicInputsHash, inner.state, c) || !Fri.verify(p, c)) {
            return false;
        }
        return _air(ctx, p, s, inner, c);
    }
}
