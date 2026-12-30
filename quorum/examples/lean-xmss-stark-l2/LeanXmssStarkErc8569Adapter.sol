// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {IERC165, IQuorumVerifier} from "../IQuorumVerifier.sol";
import {LeanXmssL2Constants as C} from "./LeanXmssL2AirEval.sol";
import {ILeanXmssL2Verifier} from "./LeanXmssL2Verifier.sol";

/// @dev Pins an immediate contract dependency by EXTCODEHASH, rejects empty accounts and all
///      `0xef`-prefixed bytecode, and performs non-reverting static calls.
library LeanXmssVerifierCall {
    error InvalidVerifier();

    function pin(address target) internal view returns (bytes32) {
        bool invalidCode;
        assembly ("memory-safe") {
            extcodecopy(target, 0, 0, 1)
            invalidCode := or(iszero(extcodesize(target)), eq(byte(0, mload(0)), 0xef))
        }
        if (invalidCode) revert InvalidVerifier();
        return target.codehash;
    }

    function checkWord(address target, bytes32 codeHash, bytes memory input, bytes32 expected)
        internal
        view
        returns (bool valid)
    {
        if (target.codehash != codeHash) return false;
        assembly ("memory-safe") {
            let success := staticcall(gas(), target, add(input, 32), mload(input), 0, 32)
            valid := and(and(success, eq(returndatasize(), 32)), eq(mload(0), expected))
        }
    }

    function check(address target, bytes32 codeHash, bytes memory input) internal view returns (bool) {
        return checkWord(target, codeHash, input, bytes32(uint256(1)));
    }
}

/// @notice ERC-8569 `IQuorumVerifier` (`0xcf61b5e4`) adapter for `LeanXmssL2Verifier`.
/// @dev Unaudited research example for a STATEFUL signature scheme.
///      Pins `LeanXmssL2Verifier` by `EXTCODEHASH` and `PROGRAM_ID` at deployment, refuses delegated
///      execution (`address(this) != SELF`), rejects empty or `0xef`-prefixed code, and isolates
///      any downstream revert into `false`.
contract LeanXmssStarkErc8569Adapter is IQuorumVerifier {
    error InvalidProgramId();

    uint256 public constant CAPACITY = 16;
    uint256 public constant ROSTER_DEPTH = 7;
    uint256 public constant RECORD_BYTES = 285;
    uint256 public constant L2_HEADER_BYTES = 10520;

    address public immutable SELF;
    address public immutable PROOF_VERIFIER;
    bytes32 public immutable VERIFIER_CODE_HASH;

    constructor(address verifier_) {
        SELF = address(this);
        bytes32 codeHash = LeanXmssVerifierCall.pin(verifier_);
        bytes memory probe = abi.encodeCall(ILeanXmssL2Verifier.PROGRAM_ID, ());
        if (!LeanXmssVerifierCall.checkWord(verifier_, codeHash, probe, C.PROGRAM_ID)) {
            revert InvalidProgramId();
        }
        PROOF_VERIFIER = verifier_;
        VERIFIER_CODE_HASH = codeHash;
    }

    function PROGRAM_ID() external pure returns (bytes32) {
        return C.PROGRAM_ID;
    }

    function supportsInterface(bytes4 interfaceId) external pure override returns (bool) {
        return interfaceId == type(IERC165).interfaceId || interfaceId == type(IQuorumVerifier).interfaceId;
    }

    /// @dev The caller must derive `actionDigest` from the intended action, chain, account, nonce, and validity
    ///      window, and enforce replay protection itself. Because `leanXMSS` is STATEFUL, neither this adapter
    ///      nor the STARK proof can detect off-chain epoch reuse by a compromised or rolled-back signer.
    function verifyQuorum(bytes32 rosterRoot, bytes32 actionDigest, uint256 policy, bytes calldata proof)
        external
        view
        override
        returns (bool)
    {
        if (address(this) != SELF || rosterRoot == bytes32(0)) return false;
        uint256 k = _threshold(policy);
        if (k == 0 || proof.length < k * RECORD_BYTES + L2_HEADER_BYTES) return false;
        bytes memory input =
            abi.encodeCall(ILeanXmssL2Verifier.verifyQuorumProof, (rosterRoot, actionDigest, policy, proof));
        return LeanXmssVerifierCall.check(PROOF_VERIFIER, VERIFIER_CODE_HASH, input);
    }

    function _threshold(uint256 policy) private pure returns (uint256 k) {
        if (
            (policy >> 248) != 1 || ((policy >> 240) & 0xff) != 0 || ((policy >> 232) & 0xff) != ROSTER_DEPTH
                || ((policy >> 224) & 0xff) != CAPACITY || ((policy >> 192) & 0xffffffff) != 0
        ) {
            return 0;
        }
        k = (policy >> 160) & 0xffffffff;
        if (k == 0 || k > CAPACITY) return 0;
        uint256 policyEpoch = (policy >> 96) & 0xffffffffffffffff;
        if (policyEpoch == 0 || (policy & type(uint96).max) != 0) return 0;
    }
}
