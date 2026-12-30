// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {QuorumWire as Wire} from "./QuorumWire.sol";
import {QuorumRuntime as Runtime} from "./generated/QuorumRuntime.sol";

interface IQuorumProofVerifier {
    function verifyQuorumProof(bytes32 statementHash, uint256 policyWord, bytes calldata proof)
        external
        view
        returns (bool);
}

contract ZeroDkgQuorumController {
    error InvalidVerifier();
    error InvalidProof();
    error InvalidPolicy();
    error InvalidEpoch();
    error InvalidTarget();
    error TargetHasNoCode();
    error InvalidCalldata();
    error OutsideValidityWindow();
    error NonceUsed();
    error Reentrant();
    error InvalidRoster();
    error InvalidRotationNonce();
    error InsufficientGas();
    error TargetCallFailed();

    event Executed(uint64 indexed nonce, address indexed target, bytes32 indexed digest);
    event NonceCancelled(uint64 indexed nonce, bytes32 indexed digest);
    event RosterRotated(
        uint64 indexed rotationNonce,
        bytes32 indexed oldRosterRootHi,
        bytes32 indexed newRosterRootHi,
        bytes16 oldRosterRootLo,
        bytes16 newRosterRootLo,
        uint256 newPolicyWord
    );

    struct Rotation {
        uint64 rotationNonce;
        bytes32 newRosterRootHi;
        bytes16 newRosterRootLo;
        uint256 newPolicyWord;
        uint64 validAfter;
        uint64 validUntil;
    }

    struct Action {
        uint64 nonce;
        address target;
        uint256 value;
        uint64 gasLimit;
        bytes32 calldataHash;
        uint64 validAfter;
        uint64 validUntil;
    }

    uint256 private constant GAS_RESERVE = 50_000;
    // Conservative forwarding budget even for a cold value transfer to a new account.
    // Applying it uniformly keeps the EIP-150 check independent of the target's account state.
    uint256 private constant CALL_OVERHEAD = 250_000;

    address public immutable VERIFIER;
    bytes32 public immutable VERIFIER_CODE_HASH;

    bytes32 public rosterRootHi;
    bytes16 public rosterRootLo;
    uint64 public rotationNonce;
    bool private locked;
    uint256 public policyWord;
    mapping(uint64 nonce => bool used) public nonceUsed;

    constructor(address verifier, bytes32 initialRootHi, bytes16 initialRootLo, uint256 initialPolicy) {
        bool invalidCode;
        assembly ("memory-safe") {
            extcodecopy(verifier, 0, 0, 1)
            invalidCode := or(iszero(extcodesize(verifier)), eq(byte(0, mload(0)), 0xef))
        }
        if (invalidCode) revert InvalidVerifier();
        if (!Wire.isCanonicalDigest48(initialRootHi, initialRootLo)) revert InvalidRoster();
        if (Wire.capacity(initialPolicy) == 0) revert InvalidPolicy();
        VERIFIER = verifier;
        VERIFIER_CODE_HASH = verifier.codehash;
        rosterRootHi = initialRootHi;
        rosterRootLo = initialRootLo;
        policyWord = initialPolicy;
    }

    modifier nonReentrant() {
        if (locked) revert Reentrant();
        locked = true;
        _;
        locked = false;
    }

    receive() external payable {}

    function execute(Action calldata action, bytes calldata data, bytes calldata proof) external nonReentrant {
        if (action.target == address(this) || action.target == address(5)) revert InvalidTarget();
        if (block.timestamp < action.validAfter || block.timestamp > action.validUntil) revert OutsideValidityWindow();
        if (keccak256(data) != action.calldataHash) revert InvalidCalldata();
        // A CALL to an address without code succeeds and would consume the nonce without running the action.
        // Precompiles have no code either, so only plain value transfers can reach them.
        if (data.length != 0 && action.target.code.length == 0) revert TargetHasNoCode();
        bytes32 digest = keccak256(
            abi.encode(
                Wire.ACTION_TAG,
                block.chainid,
                address(this),
                Runtime.PROGRAM_ID,
                rosterRootHi,
                rosterRootLo,
                policyWord,
                action
            )
        );
        _authorize(action.nonce, digest, proof);
        _callTarget(action.target, action.value, action.gasLimit, data);
        emit Executed(action.nonce, action.target, digest);
    }

    function cancelNonce(uint64 nonce, uint64 validUntil, bytes calldata proof) external nonReentrant {
        if (block.timestamp > validUntil) revert OutsideValidityWindow();
        bytes32 digest = keccak256(
            abi.encode(
                Wire.CANCEL_TAG,
                block.chainid,
                address(this),
                Runtime.PROGRAM_ID,
                rosterRootHi,
                rosterRootLo,
                policyWord,
                nonce,
                validUntil
            )
        );
        _authorize(nonce, digest, proof);
        emit NonceCancelled(nonce, digest);
    }

    function rotateRoster(Rotation calldata rotation, bytes calldata proof) external nonReentrant {
        if (block.timestamp < rotation.validAfter || block.timestamp > rotation.validUntil) {
            revert OutsideValidityWindow();
        }
        if (rotation.rotationNonce != rotationNonce) revert InvalidRotationNonce();
        if (!Wire.isCanonicalDigest48(rotation.newRosterRootHi, rotation.newRosterRootLo)) revert InvalidRoster();
        if (Wire.capacity(rotation.newPolicyWord) == 0) revert InvalidPolicy();
        uint256 currentPolicy = policyWord;
        if (Wire.epoch(rotation.newPolicyWord) <= Wire.epoch(currentPolicy)) revert InvalidEpoch();
        bytes32 digest = keccak256(
            abi.encode(
                Wire.ROTATE_TAG,
                block.chainid,
                address(this),
                Runtime.PROGRAM_ID,
                rosterRootHi,
                rosterRootLo,
                currentPolicy,
                rotation
            )
        );
        _verifyProof(currentPolicy, digest, proof);
        emit RosterRotated(
            rotation.rotationNonce,
            rosterRootHi,
            rotation.newRosterRootHi,
            rosterRootLo,
            rotation.newRosterRootLo,
            rotation.newPolicyWord
        );
        // A nonzero, strictly increasing uint64 epoch bounds the number of rotations.
        unchecked {
            ++rotationNonce;
        }
        rosterRootHi = rotation.newRosterRootHi;
        rosterRootLo = rotation.newRosterRootLo;
        policyWord = rotation.newPolicyWord;
    }

    function _authorize(uint64 nonce, bytes32 digest, bytes calldata proof) private {
        if (nonceUsed[nonce]) revert NonceUsed();
        _verifyProof(policyWord, digest, proof);
        nonceUsed[nonce] = true;
    }

    function _verifyProof(uint256 policy, bytes32 digest, bytes calldata proof) private view {
        address verifier = VERIFIER;
        if (verifier.codehash != VERIFIER_CODE_HASH) revert InvalidVerifier();
        bytes32 statementHash =
            keccak256(abi.encodePacked(Runtime.PROGRAM_ID, rosterRootHi, rosterRootLo, digest, policy));
        bytes memory input = abi.encodeCall(IQuorumProofVerifier.verifyQuorumProof, (statementHash, policy, proof));
        bool valid;
        assembly ("memory-safe") {
            let success := staticcall(gas(), verifier, add(input, 32), mload(input), 0, 32)
            valid := and(and(success, eq(returndatasize(), 32)), eq(mload(0), 1))
        }
        if (!valid) revert InvalidProof();
    }

    function _callTarget(address target, uint256 value, uint64 requestedGas, bytes memory data) private {
        bool attempted;
        bool success;
        assembly ("memory-safe") {
            let remaining := gas()
            if gt(remaining, CALL_OVERHEAD) {
                let available := sub(remaining, CALL_OVERHEAD)
                if and(
                    iszero(lt(available, add(requestedGas, GAS_RESERVE))),
                    iszero(gt(requestedGas, sub(available, div(available, 64))))
                ) {
                    attempted := 1
                    success := call(requestedGas, target, value, add(data, 32), mload(data), 0, 0)
                }
            }
        }
        if (!attempted) revert InsufficientGas();
        if (!success) revert TargetCallFailed();
    }
}
