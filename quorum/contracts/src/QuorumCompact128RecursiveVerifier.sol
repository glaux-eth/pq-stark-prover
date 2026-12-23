// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {
    IQuorumFp4TranscriptAndFri,
    IQuorumFp4RecAirEval,
    IQuorumFp4FoldEval,
    IQuorumFp4WrapBinding,
    IQuorumFp4WindowEval,
    IQuorumFp4WrapAirEval,
    QuorumFp4Transcript
} from "./IQuorumFp4Evaluator.sol";
import {QuorumCompact128Wire as Wire} from "./QuorumCompact128Wire.sol";
import {QuorumFp4Runtime as Runtime} from "./generated/QuorumFp4Runtime.sol";

contract QuorumCompact128RecursiveVerifier {
    error InvalidHelper();

    address public immutable TRANSCRIPT;
    address public immutable WRAP_BINDING;
    address public immutable WRAP_AIR;
    address public immutable REC;
    address public immutable FOLD;
    address public immutable WINDOW_EVAL;

    constructor(address t, address wb, address wa, address rec, address fold, address windows) {
        if (!_pinned(t, wb, wa, rec, fold, windows)) revert InvalidHelper();
        TRANSCRIPT = t;
        WRAP_BINDING = wb;
        WRAP_AIR = wa;
        REC = rec;
        FOLD = fold;
        WINDOW_EVAL = windows;
    }

    function PROGRAM_ID() public pure returns (bytes32) {
        return Wire.PROGRAM_ID;
    }

    function _transcriptHash() internal pure returns (bytes32) {
        return 0xbe9737437783e36c28b31e493709210e936fdf625d1a012c44f0493e45081ad1;
    }

    function _pinned(address t, address wb, address wa, address rec, address fold, address windows)
        private
        view
        returns (bool)
    {
        return t.codehash == _transcriptHash() && wb.codehash == Runtime.WRAP_BINDING_HASH
            && wa.codehash == Runtime.WRAP_AIR_HASH && rec.codehash == Runtime.REC_HASH
            && fold.codehash == Runtime.FOLD_HASH && windows.codehash == Runtime.WINDOW_EVAL_HASH;
    }

    function verifyQuorumProof(bytes32 statementHash, uint256 policyWord, bytes calldata proof)
        external
        view
        returns (bool)
    {
        (uint256 m, uint256 start) = Wire.parse(statementHash, policyWord, proof);
        if (m == 0) return false;
        if (!_pinned(TRANSCRIPT, WRAP_BINDING, WRAP_AIR, REC, FOLD, WINDOW_EVAL)) return false;

        bytes calldata ctx = proof[start:start + Wire.CONTEXT_BYTES];
        bytes calldata l2 = proof[start + Wire.CONTEXT_BYTES:];
        QuorumFp4Transcript memory t =
            IQuorumFp4TranscriptAndFri(TRANSCRIPT).run(statementHash, proof[:Wire.STATEMENT_BYTES], m, ctx, l2);
        if (!t.ok || !_l1Identity(ctx, m, t)) return false;
        bytes memory windows = IQuorumFp4WindowEval(WINDOW_EVAL).evaluate(ctx, m, t.z2, t.derived);
        uint256[86] memory binding = IQuorumFp4WrapBinding(WRAP_BINDING).evaluate(ctx, m, t.derived.rho, windows);
        return IQuorumFp4WrapAirEval(WRAP_AIR).evaluate(binding, l2[Wire.L2_OOD_START:Wire.L2_OOD_END], t.z2, t.alpha2);
    }

    function _l1Identity(bytes calldata ctx, uint256 m, QuorumFp4Transcript memory t) private view returns (bool) {
        (uint256 base, uint256 rhs) =
            IQuorumFp4RecAirEval(REC).evaluate(ctx, m, t.gamma, t.beta, t.alpha, t.derived.z, t.publicEval);
        return IQuorumFp4FoldEval(FOLD).evaluate(ctx, m, t.gamma, t.beta, t.alpha, t.derived.z, t.publicEval, base, rhs);
    }
}
