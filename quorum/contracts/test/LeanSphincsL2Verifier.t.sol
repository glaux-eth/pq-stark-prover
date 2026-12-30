// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {rejectedCodeTargets} from "../../examples/CodePrefixFixtures.sol";
import {VerifierCall} from "../../examples/ZeroDkgQuorumVerifierAdapter.sol";
import {QuorumTestBase} from "./QuorumVerifierWire.t.sol";
import {LeanSphincsL2Verifier as Verifier} from "../../examples/leansphincs-stark-l2/LeanSphincsL2Verifier.sol";
import {
    LeanSphincsStarkErc8569Adapter as Adapter
} from "../../examples/leansphincs-stark-l2/LeanSphincsStarkErc8569Adapter.sol";

contract LeanSphincsL2VerifierTest is QuorumTestBase {
    string private constant FILE = "quorum/vectors/quorum/leansphincs-l2-c16.bin";
    bytes32 private constant ROSTER = 0x6e7504e9f72bc577d4e5910716235cee1cbf566695613c3329123b5cbbe7c09b;
    bytes32 private constant ACTION = 0x3f36178c3d9a6588904804df062e9ab44655cf14e2252d0eec4cbc7fcdb7a428;
    uint256 private constant COUNT_POLICY = (uint256(0xbb0bc657e29b1da9) << 192) | 1;
    uint256 private constant START = 203;
    address private evaluator;
    Verifier private verifier;
    Adapter private adapter;
    event log_named_uint(string key, uint256 value);

    function setUp() public {
        evaluator = _deploy("LeanSphincsL2AirEval");
        verifier = Verifier(_deploy("LeanSphincsL2Verifier", abi.encode(evaluator)));
        adapter = Adapter(_deploy("LeanSphincsStarkErc8569Adapter", abi.encode(verifier)));
    }

    function testInterfaces() public view {
        require(adapter.supportsInterface(0xcf61b5e4) && adapter.supportsInterface(0x01ffc9a7));
        require(!adapter.supportsInterface(0xffffffff));
        require(verifier.PROGRAM_ID() == keccak256("glaux.leansphincs.stark.l2.v1"));
        require(adapter.PROGRAM_ID() == verifier.PROGRAM_ID());
    }

    function _rejected(string memory name, address dependency) private {
        bytes memory init = bytes.concat(vm.getCode(string.concat(name, ".sol:", name)), abi.encode(dependency));
        address deployed;
        assembly ("memory-safe") { deployed := create(0, add(init, 32), mload(init)) }
        require(deployed == address(0));
    }

    function testConstructorPins() public {
        _rejected("LeanSphincsL2Verifier", address(adapter));
        address target = address(0xbeef);
        address[6] memory targets = rejectedCodeTargets(address(verifier));
        for (uint256 i; i < targets.length; ++i) {
            vm.expectRevert(VerifierCall.InvalidVerifier.selector);
            new Adapter(Verifier(targets[i]));
        }
        // ABI-sized response with the wrong program ID.
        vm.etch(target, hex"60015f5260205ff3");
        vm.expectRevert(Adapter.InvalidProgramId.selector);
        new Adapter(Verifier(target));
        vm.etch(target, bytes.concat(address(verifier).code, hex"00ef01"));
        new Adapter(Verifier(target));
    }

    function _log(string memory label, uint256 used, bytes memory input, uint256 size) private {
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
        emit log_named_uint("wire", size);
        emit log_named_uint(label, used);
        emit log_named_uint("calldata", input.length);
        emit log_named_uint("tokens", tokens);
        emit log_named_uint("EIP-7623 total", total);
        require(total <= 16777216);
        emit log_named_uint("Osaka headroom", 16777216 - total);
    }

    function testVerifyProofGas() public {
        bytes memory proof = vm.readFileBinary(FILE);
        require(proof.length == 138483);
        require(keccak256(proof) == 0x12f56578d49d2ddaa7359ddc4db2e3f11881dfb6feebe67af180a101413787fa, "fixture");
        require(verifier.verifyProof(ROSTER, ACTION, COUNT_POLICY, proof), "verifyProof");
        (, uint64 gasUsed,,,) = vm.lastCallGas();
        _log(
            "verifyProof",
            gasUsed,
            abi.encodeCall(verifier.verifyProof, (ROSTER, ACTION, COUNT_POLICY, proof)),
            proof.length
        );
    }

    function testVerifyQuorumGas() public {
        bytes memory proof = vm.readFileBinary(FILE);
        require(adapter.verifyQuorum(ROSTER, ACTION, COUNT_POLICY, proof), "verifyQuorum");
        (, uint64 gasUsed,,,) = vm.lastCallGas();
        _log(
            "verifyQuorum",
            gasUsed,
            abi.encodeCall(adapter.verifyQuorum, (ROSTER, ACTION, COUNT_POLICY, proof)),
            proof.length
        );
    }

    function testExpectedStatement() public view {
        bytes memory proof = vm.readFileBinary(FILE);
        require(!adapter.verifyQuorum(bytes32(uint256(1)), ACTION, COUNT_POLICY, proof));
        require(!adapter.verifyQuorum(ROSTER, bytes32(uint256(1)), COUNT_POLICY, proof));
        require(!adapter.verifyQuorum(ROSTER, ACTION, COUNT_POLICY + 1, proof));
        require(!adapter.verifyQuorum(ROSTER, ACTION, COUNT_POLICY, hex"0201"));
        require(!adapter.verifyQuorum(ROSTER, ACTION, COUNT_POLICY, bytes.concat(proof, hex"00")));
        assembly ("memory-safe") { mstore(proof, sub(mload(proof), 1)) }
        require(!adapter.verifyQuorum(ROSTER, ACTION, COUNT_POLICY, proof));
    }

    function testTampering() public view {
        bytes memory proof = vm.readFileBinary(FILE);
        uint256[16] memory offsets = [
            uint256(0),
            1,
            2,
            34,
            35,
            67,
            99,
            131,
            171,
            START,
            START + 48,
            START + 192,
            START + 6840,
            START + 7375,
            START + 7376,
            proof.length - 1
        ];
        for (uint256 i; i < offsets.length; ++i) {
            proof[offsets[i]] ^= 0x01;
            require(!verifier.verifyProof(ROSTER, ACTION, COUNT_POLICY, proof));
            proof[offsets[i]] ^= 0x01;
        }
        for (uint256 i; i < 8; ++i) {
            proof[START + 192 + i] = 0xff;
        }
        require(!verifier.verifyProof(ROSTER, ACTION, COUNT_POLICY, proof));
    }

    // Change the action and recompute the inner batch commitment as well.
    // The modified header is structurally valid but the proof still belongs
    // to the original message.
    function testReboundAction() public view {
        bytes memory proof = vm.readFileBinary(FILE);
        bytes32 changed = ACTION ^ bytes32(uint256(1));
        bytes32 pair;
        assembly ("memory-safe") {
            mstore(add(proof, 99), changed)
            let ptr := mload(0x40)
            mcopy(ptr, add(proof, 163), 40)
            mcopy(add(ptr, 40), add(proof, 131), 8)
            mstore(add(ptr, 48), changed)
            pair := keccak256(ptr, 80)
        }
        bytes32 batch = keccak256(abi.encodePacked("glaux.lean_sphincs.scheme2.batch.v1", hex"0201", uint64(1), pair));
        assembly ("memory-safe") { mstore(add(proof, 203), batch) }
        require(!adapter.verifyQuorum(ROSTER, changed, COUNT_POLICY, proof));
    }

    function testCodehashDrift() public {
        bytes memory proof = vm.readFileBinary(FILE);
        vm.etch(evaluator, hex"60015f5260205ff3");
        require(!verifier.verifyProof(ROSTER, ACTION, COUNT_POLICY, proof));
        vm.etch(address(verifier), hex"60015f5260205ff3");
        require(!adapter.verifyQuorum(ROSTER, ACTION, COUNT_POLICY, proof));
    }
}
