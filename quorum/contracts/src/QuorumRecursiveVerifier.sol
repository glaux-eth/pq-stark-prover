// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {
    IQuorumTranscriptAndFri,
    IQuorumRecAirEval,
    IQuorumFoldEval,
    IQuorumWrapBinding,
    IQuorumWrapAirEval,
    QuorumTranscript
} from "./IQuorumEvaluator.sol";
import {QuorumWire as Wire} from "./QuorumWire.sol";
import {QuorumRuntime as Runtime} from "./generated/QuorumRuntime.sol";

contract QuorumRecursiveVerifier {
    error InvalidHelper();

    bytes32 public constant PROGRAM_ID = Runtime.PROGRAM_ID;
    address public immutable TRANSCRIPT;
    address public immutable WRAP_BINDING;
    address public immutable WRAP_AIR;
    address public immutable REC;
    address public immutable FOLD;

    constructor(address t, address wb, address wa, address rec, address fold) {
        if (!_pinned(t, wb, wa, rec, fold)) revert InvalidHelper();
        TRANSCRIPT = t;
        WRAP_BINDING = wb;
        WRAP_AIR = wa;
        REC = rec;
        FOLD = fold;
    }

    function _pinned(address t, address wb, address wa, address rec, address fold) private view returns (bool) {
        return t.codehash == Runtime.TRANSCRIPT_HASH && wb.codehash == Runtime.WRAP_BINDING_HASH
            && wa.codehash == Runtime.WRAP_AIR_HASH && rec.codehash == Runtime.REC_HASH
            && fold.codehash == Runtime.FOLD_HASH;
    }

    function verifyQuorumProof(bytes32 statementHash, uint256 policyWord, bytes calldata proof)
        external
        view
        returns (bool)
    {
        (uint256 m, uint256 start) = Wire.parse(statementHash, policyWord, proof);
        if (m == 0) return false;
        if (!_pinned(TRANSCRIPT, WRAP_BINDING, WRAP_AIR, REC, FOLD)) return false;

        bytes calldata ctx = proof[start:start + Wire.CONTEXT_BYTES];
        bytes calldata l2 = proof[start + Wire.CONTEXT_BYTES:];
        QuorumTranscript memory t =
            IQuorumTranscriptAndFri(TRANSCRIPT).run(statementHash, proof[:Wire.STATEMENT_BYTES], m, ctx, l2);
        if (!t.ok || !_l1Identity(ctx, m, t)) return false;
        uint256[116] memory binding = IQuorumWrapBinding(WRAP_BINDING).evaluate(ctx, m, t.z2, t.derived);
        return IQuorumWrapAirEval(WRAP_AIR).evaluate(binding, l2[Wire.L2_OOD_START:Wire.L2_OOD_END], t.z2, t.alpha2);
    }

    function _l1Identity(bytes calldata ctx, uint256 m, QuorumTranscript memory t) private view returns (bool) {
        (uint256 base, uint256 rhs) =
            IQuorumRecAirEval(REC).evaluate(ctx, m, t.gamma, t.beta, t.alpha, t.derived.z, t.publicEval);
        return IQuorumFoldEval(FOLD).evaluate(ctx, m, t.gamma, t.beta, t.alpha, t.derived.z, t.publicEval, base, rhs);
    }
}
