// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {rejectedCodeTargets} from "../CodePrefixFixtures.sol";
import {IQuorumVerifier, IERC165} from "../IQuorumVerifier.sol";
import {Fp4VerifierCall} from "../fp4-erc8569/Fp4Compact128Erc8569Adapter.sol";
import {Falcon512L2AirEval} from "./Falcon512L2AirEval.sol";
import {Falcon512L2Verifier as Verifier} from "./Falcon512L2Verifier.sol";
import {Falcon512StarkErc8569Adapter as Adapter} from "./Falcon512StarkErc8569Adapter.sol";

interface Vm {
    function readFileBinary(string calldata file) external view returns (bytes memory);
    function lastCallGas() external view returns (uint64, uint64, uint64, int64, uint64);
    function expectRevert(bytes4 selector) external;
    function etch(address account, bytes calldata code) external;
    function deployCode(string calldata artifact) external returns (address);
}

contract Falcon512L2VerifierTest {
    Vm private constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));
    bytes32 private constant PROGRAM = keccak256("glaux.quorum.falcon512.l2.v1");
    uint256 private constant POLICY = (uint256(0x01000710) << 224) | (1 << 160) | (1 << 96);
    bytes32 private constant ACTION = 0x9a94aee6153e8efd9fded1ed26f81d6ac1f9dfaa6a316bf10ce5b695ee8cff2e;
    address private evaluator;
    Verifier private verifier;
    Adapter private adapter;

    event log_named_uint(string name, uint256 value);

    function setUp() public {
        evaluator = vm.deployCode("Falcon512L2AirEval.sol:Falcon512L2AirEval");
        verifier = new Verifier(evaluator);
        adapter = new Adapter(address(verifier));
    }

    function _fixture() private view returns (bytes memory proof) {
        proof = vm.readFileBinary("quorum/vectors/quorum/falcon512-l2-c16.bin");
        require(proof.length > 131072, "wire");
    }

    function _root(bytes memory proof) private pure returns (bytes32 root) {
        assembly ("memory-safe") {
            root := keccak256(add(proof, 32), 48)
        }
    }

    function _hash(bytes memory proof) private pure returns (bytes32) {
        bytes memory input = new bytes(144);
        bytes32 program = PROGRAM;
        assembly ("memory-safe") {
            mstore(add(input, 32), program)
            mcopy(add(input, 64), add(proof, 32), 112)
        }
        return keccak256(input);
    }

    function testDirectGas() public {
        bytes memory proof = _fixture();
        bytes32 hash = _hash(proof);
        require(verifier.verifyQuorumProof(hash, POLICY, proof), "direct");
        (, uint64 used,,,) = vm.lastCallGas();
        _measure(used, abi.encodeCall(verifier.verifyQuorumProof, (hash, POLICY, proof)));
    }

    function testAdapterGas() public {
        bytes memory proof = _fixture();
        bytes32 root = _root(proof);
        require(adapter.verifyQuorum(root, ACTION, POLICY, proof), "adapter");
        (, uint64 used,,,) = vm.lastCallGas();
        _measure(used, abi.encodeCall(adapter.verifyQuorum, (root, ACTION, POLICY, proof)));
    }

    function _measure(uint256 used, bytes memory input) private {
        uint256 tokens = input.length;
        assembly ("memory-safe") {
            let end := add(add(input, 32), mload(input))
            for { let ptr := add(input, 32) } lt(ptr, end) { ptr := add(ptr, 1) } {
                if byte(0, mload(ptr)) { tokens := add(tokens, 3) }
            }
        }
        uint256 regular = used + 4 * tokens;
        uint256 floor = 10 * tokens;
        uint256 total = 21000 + (regular > floor ? regular : floor);
        emit log_named_uint("execution", used);
        emit log_named_uint("calldata bytes", input.length);
        emit log_named_uint("calldata tokens", tokens);
        emit log_named_uint("EIP-7623 total", total);
        require(total <= 1 << 24, "Osaka cap");
        emit log_named_uint("Osaka headroom", (1 << 24) - total);
    }

    function testDeployment() public {
        require(type(IQuorumVerifier).interfaceId == 0xcf61b5e4);
        require(adapter.supportsInterface(0xcf61b5e4) && adapter.supportsInterface(type(IERC165).interfaceId));
        require(!adapter.supportsInterface(0xffffffff));
        require(adapter.PROGRAM_ID() == PROGRAM && verifier.PROGRAM_ID() == PROGRAM);
        require(evaluator.codehash == verifier.AIR_CODE_HASH());
        require(keccak256(type(Falcon512L2AirEval).runtimeCode) == evaluator.codehash);
        require(address(verifier).codehash == adapter.VERIFIER_CODE_HASH());
        emit log_named_uint("evaluator", evaluator.code.length);
        emit log_named_uint("verifier", address(verifier).code.length);
        emit log_named_uint("adapter", address(adapter).code.length);
        require(
            evaluator.code.length <= 24576 && address(verifier).code.length <= 24576
                && address(adapter).code.length <= 24576
        );
    }

    function _reject(bytes memory proof) private view {
        require(!verifier.verifyQuorumProof(_hash(proof), POLICY, proof), "accepted direct");
        require(!adapter.verifyQuorum(_root(proof), ACTION, POLICY, proof), "accepted adapter");
    }

    function testStatementBinding() public view {
        bytes memory proof = _fixture();
        bytes32 root = _root(proof);
        require(!adapter.verifyQuorum(~root, ACTION, POLICY, proof));
        require(!adapter.verifyQuorum(root, ~ACTION, POLICY, proof));
        require(!adapter.verifyQuorum(root, ACTION, POLICY + (1 << 160), proof));
        require(!verifier.verifyQuorumProof(~_hash(proof), POLICY, proof));
        require(!verifier.verifyQuorumProof(_hash(proof), POLICY + 1, proof));
        // Recompute the caller's statement after each substitution.
        proof[7] ^= 0x01;
        _reject(proof);
        proof[7] ^= 0x01;
        proof[79] ^= 0x01;
        require(!adapter.verifyQuorum(root, ACTION ^ bytes32(uint256(1)), POLICY, proof));
        _reject(proof);
        proof[79] ^= 0x01;
        proof[83] = 0x40;
        uint256 other = POLICY ^ (uint256(16 ^ 64) << 224);
        require(!adapter.verifyQuorum(root, ACTION, other, proof));
        require(!verifier.verifyQuorumProof(_hash(proof), other, proof));
    }

    function testMutations() public view {
        bytes memory proof = _fixture();
        uint256[9] memory offsets = [uint256(112), 152, 192, 232, 10056, 10136, 12223, 12224, proof.length - 1];
        for (uint256 i; i < offsets.length; ++i) {
            proof[offsets[i]] ^= 0x01;
            _reject(proof);
            proof[offsets[i]] ^= 0x01;
        }
        _reject(bytes.concat(proof, hex"00"));
        assembly ("memory-safe") { mstore(proof, sub(mload(proof), 1)) }
        _reject(proof);
        require(!adapter.verifyQuorum(_root(proof), ACTION, POLICY, hex"00"));
        require(!verifier.verifyQuorumProof(_hash(proof), POLICY, hex"00"));
    }

    function testNoncanonical() public view {
        uint256[4] memory offsets = [uint256(40), 232, 10136, 12224];
        for (uint256 i; i < offsets.length; ++i) {
            bytes memory proof = _fixture();
            for (uint256 j; j < 8; ++j) {
                proof[offsets[i] + j] = bytes8(0xffffffff00000001)[j];
            }
            _reject(proof);
        }
    }

    function testCodeHashGuards() public {
        vm.expectRevert(Verifier.InvalidHelper.selector);
        new Verifier(address(adapter));
        bytes memory proof = _fixture();
        vm.etch(evaluator, hex"60015f5260205ff3");
        _reject(proof);
        vm.etch(address(verifier), hex"60015f5260205ff3");
        require(!adapter.verifyQuorum(_root(proof), ACTION, POLICY, proof));
    }

    function testRejectEmptyAndEfPrefixedCode() public {
        address[6] memory targets = rejectedCodeTargets(address(verifier));
        for (uint256 i; i < targets.length; ++i) {
            vm.expectRevert(Fp4VerifierCall.InvalidVerifier.selector);
            new Adapter(targets[i]);
        }
        vm.expectRevert(Verifier.InvalidHelper.selector);
        new Verifier(targets[1]);

        address target = targets[0];
        vm.etch(target, bytes.concat(address(verifier).code, hex"00ef01"));
        new Adapter(target);
    }

    function testDelegatecall() public {
        bytes memory proof = _fixture();
        (bool ok, bytes memory result) =
            address(adapter).delegatecall(abi.encodeCall(adapter.verifyQuorum, (_root(proof), ACTION, POLICY, proof)));
        require(ok && !abi.decode(result, (bool)));
        (ok, result) =
            address(verifier).delegatecall(abi.encodeCall(verifier.verifyQuorumProof, (_hash(proof), POLICY, proof)));
        require(ok && !abi.decode(result, (bool)));
    }
}
