// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {rejectedCodeTargets} from "../CodePrefixFixtures.sol";
import {IQuorumVerifier, IERC165} from "../IQuorumVerifier.sol";
import {VerifierCall} from "../ZeroDkgQuorumVerifierAdapter.sol";
import {CalendarShrincsL2Verifier as Verifier} from "./CalendarShrincsL2Verifier.sol";
import {CalendarShrincsStarkErc8569Adapter as Adapter} from "./CalendarShrincsStarkErc8569Adapter.sol";

interface Vm {
    function readFileBinary(string calldata file) external view returns (bytes memory);
    function lastCallGas() external view returns (uint64, uint64, uint64, int64, uint64);
    function expectRevert(bytes4 selector) external;
    function etch(address account, bytes calldata code) external;
    function deployCode(string calldata artifact) external returns (address);
    function deployCode(string calldata artifact, bytes calldata constructorArgs) external returns (address);
    function getCode(string calldata artifact) external view returns (bytes memory);
}

/// @dev Exposes the roster rule on its own. Through verifyProof a roster that breaks it is
///      also rejected by the proof check, which would hide a missing rule.
contract RosterHarness is Verifier {
    constructor(address helper, bytes32 domain, bytes memory key) Verifier(helper, domain, key) {}

    function distinctMasters(bytes calldata proof, uint256 count) external pure returns (bool) {
        return _distinctMasters(proof, count);
    }
}

contract CalendarShrincsL2VerifierTest {
    Vm private constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));
    bytes32 private constant PROGRAM = keccak256("glaux.quorum.calendar-shrincs.l2.v1");
    uint256 private constant POLICY = 2;
    bytes32 private constant ACTION = keccak256("calendar-shrincs.c16.example.action");
    bytes32 private constant DOMAIN = keccak256("calendar-shrincs.c16.example.domain");
    address private evaluator;
    Verifier private verifier;
    Adapter private adapter;

    event log_named_uint(string name, uint256 value);

    function setUp() public {
        evaluator = vm.deployCode("CalendarShrincsL2AirEval.sol:CalendarShrincsL2AirEval");
        verifier = _deploy(evaluator, DOMAIN, _key());
        adapter = new Adapter(verifier);
    }

    function _deploy(address helper, bytes32 domain, bytes memory key) private returns (Verifier target) {
        bytes memory code = vm.getCode("CalendarShrincsL2Verifier.sol:CalendarShrincsL2Verifier");
        bytes memory init = bytes.concat(code, abi.encode(helper, domain, key));
        assembly ("memory-safe") { target := create(0, add(init, 32), mload(init)) }
    }

    function _key() private view returns (bytes memory) {
        return vm.readFileBinary("quorum/vectors/quorum/calendar-shrincs-l2-c16.vk");
    }

    function _fixture() private view returns (bytes memory proof) {
        proof = vm.readFileBinary("quorum/vectors/quorum/calendar-shrincs-l2-c16.bin");
        require(proof[241] == 0x01 && proof[242] == 0x02, "mixed batch");
    }

    function _root(bytes memory proof) private pure returns (bytes32 root) {
        bytes32 first;
        bytes32 second;
        assembly ("memory-safe") {
            first := mload(add(proof, 193))
            second := mload(add(proof, 233))
        }
        bytes8 tailA;
        bytes8 tailB;
        assembly ("memory-safe") {
            tailA := mload(add(proof, 225))
            tailB := mload(add(proof, 265))
        }
        bytes32 a = keccak256(abi.encodePacked("glaux.calendar-shrincs.key.v1", first, tailA));
        bytes32 b = keccak256(abi.encodePacked("glaux.calendar-shrincs.key.v1", second, tailB));
        root = keccak256(abi.encodePacked("glaux.calendar-shrincs.roster.v1", hex"0502", a, b));
    }

    function testDirectGas() public {
        bytes memory proof = _fixture();
        bytes32 root = _root(proof);
        require(verifier.verifyProof(root, ACTION, POLICY, proof), "direct");
        (, uint64 used,,,) = vm.lastCallGas();
        _measure(used, abi.encodeCall(verifier.verifyProof, (root, ACTION, POLICY, proof)));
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
        require(total < 16_770_000, "Osaka cap");
        emit log_named_uint("Osaka headroom", (1 << 24) - total);
    }

    function testDeployment() public {
        require(type(IQuorumVerifier).interfaceId == 0xcf61b5e4);
        require(adapter.supportsInterface(0xcf61b5e4) && adapter.supportsInterface(type(IERC165).interfaceId));
        require(!adapter.supportsInterface(0xffffffff));
        require(adapter.PROGRAM_ID() == PROGRAM && verifier.PROGRAM_ID() == PROGRAM);
        require(evaluator.codehash == verifier.AIR_CODE_HASH());
        require(verifier.SCHEME_ID() == 5 && verifier.keyHash() == keccak256(_key()));
        require(verifier.domainHash() == DOMAIN && adapter.domainHash() == DOMAIN);
        require(address(verifier).codehash == adapter.verifierCodeHash());
        emit log_named_uint("evaluator", evaluator.code.length);
        emit log_named_uint("verifier", address(verifier).code.length);
        emit log_named_uint("adapter", address(adapter).code.length);
        require(
            evaluator.code.length <= 24576 && address(verifier).code.length <= 24576
                && address(adapter).code.length <= 24576
        );
    }

    function testStatementBinding() public view {
        bytes memory proof = _fixture();
        bytes32 root = _root(proof);
        require(!adapter.verifyQuorum(~root, ACTION, POLICY, proof));
        require(!adapter.verifyQuorum(root, ~ACTION, POLICY, proof));
        require(!adapter.verifyQuorum(root, ACTION, POLICY + 1, proof));
        require(!adapter.verifyQuorum(root, ACTION, POLICY | (1 << 64), proof));
        require(!adapter.verifyQuorum(root, ACTION, POLICY, hex"05"));
    }

    function testMutations() public view {
        bytes memory proof = _fixture();
        bytes32 root = _root(proof);
        uint256[14] memory offsets =
            [uint256(0), 1, 33, 65, 97, 129, 161, 181, 241, 243, 275, 323, 467, proof.length - 1];
        for (uint256 i; i < offsets.length; ++i) {
            proof[offsets[i]] ^= 0x01;
            require(!adapter.verifyQuorum(root, ACTION, POLICY, proof));
            proof[offsets[i]] ^= 0x01;
        }
        require(!adapter.verifyQuorum(root, ACTION, POLICY, bytes.concat(proof, hex"00")));
        assembly ("memory-safe") { mstore(proof, sub(mload(proof), 1)) }
        require(!adapter.verifyQuorum(root, ACTION, POLICY, proof));
    }

    function testRehashedModeChange() public view {
        bytes memory proof = _fixture();
        proof[241] = 0x02;
        assembly ("memory-safe") { mstore(add(proof, 275), keccak256(add(proof, 32), 243)) }
        require(!adapter.verifyQuorum(_root(proof), ACTION, POLICY, proof));
    }

    function _harness() private returns (RosterHarness) {
        bytes memory args = abi.encode(evaluator, DOMAIN, _key());
        return RosterHarness(vm.deployCode("CalendarShrincsL2Verifier.t.sol:RosterHarness", args));
    }

    function testSharedMasterRootIsRejected() public {
        RosterHarness harness = _harness();
        bytes memory proof = _fixture();
        require(harness.distinctMasters(proof, POLICY), "fixture");
        // Copy the first key's master root (181..201) over the second key's (221..241).
        // The calendar seeds still differ, so these are two different 40-byte keys.
        for (uint256 i; i < 20; ++i) {
            proof[221 + i] = proof[181 + i];
        }
        require(!harness.distinctMasters(proof, POLICY), "shared master");
        assembly ("memory-safe") { mstore(add(proof, 275), keccak256(add(proof, 32), 243)) }
        require(!verifier.verifyProof(_root(proof), ACTION, POLICY, proof));
        require(!adapter.verifyQuorum(_root(proof), ACTION, POLICY, proof));
    }

    function testDistinctMastersAcrossSixteenKeys() public {
        RosterHarness harness = _harness();
        bytes memory header = new bytes(161 + 16 * 41);
        // Key i occupies 161 + 40 * i onward. Its master root ends at byte 39 of the key.
        for (uint256 i; i < 16; ++i) {
            header[161 + 40 * i + 39] = bytes1(uint8(i + 1));
        }
        for (uint256 count = 1; count <= 16; ++count) {
            require(harness.distinctMasters(header, count), "distinct");
        }
        for (uint256 i = 1; i < 16; ++i) {
            for (uint256 j; j < i; ++j) {
                bytes1 saved = header[161 + 40 * i + 39];
                header[161 + 40 * i + 39] = header[161 + 40 * j + 39];
                require(!harness.distinctMasters(header, 16), "repeated");
                // A repeat beyond the signer count is outside the roster.
                require(harness.distinctMasters(header, i), "outside");
                header[161 + 40 * i + 39] = saved;
            }
        }
        // The seed half of a key is not part of the rule.
        header[161] = 0x07;
        header[161 + 40] = 0x07;
        require(harness.distinctMasters(header, 16), "seed");
    }

    function testPinsChildKey() public {
        bytes memory proof = _fixture();
        bytes memory key = _key();
        key[191] ^= 0x01;
        Verifier other = _deploy(evaluator, DOMAIN, key);
        require(address(other) != address(0) && other.keyHash() != verifier.keyHash());
        require(!other.verifyProof(_root(proof), ACTION, POLICY, proof));
    }

    function testCodeHashGuards() public {
        bytes memory proof = _fixture();
        bytes32 root = _root(proof);
        require(address(_deploy(address(adapter), DOMAIN, _key())) == address(0));
        require(address(_deploy(evaluator, DOMAIN, hex"00")) == address(0));
        bytes memory badKey = _key();
        assembly ("memory-safe") { mstore(add(badKey, 128), not(0)) }
        require(address(_deploy(evaluator, DOMAIN, badKey)) == address(0));
        Verifier other = _deploy(evaluator, ~DOMAIN, _key());
        require(!other.verifyProof(root, ACTION, POLICY, proof));
        vm.etch(evaluator, hex"60015f5260205ff3");
        require(!verifier.verifyProof(root, ACTION, POLICY, proof));
        vm.etch(address(verifier), hex"60015f5260205ff3");
        require(!adapter.verifyQuorum(root, ACTION, POLICY, proof));
    }

    function testWrongProgramId() public {
        address target = address(0x1234);
        vm.etch(target, hex"5f5f5260205ff3");
        vm.expectRevert(Adapter.InvalidProgramId.selector);
        new Adapter(Verifier(target));
    }

    function testRejectEmptyAndEfPrefixedCode() public {
        address[6] memory targets = rejectedCodeTargets(address(verifier));
        for (uint256 i; i < targets.length; ++i) {
            vm.expectRevert(VerifierCall.InvalidVerifier.selector);
            new Adapter(Verifier(targets[i]));
        }
        require(address(_deploy(targets[1], DOMAIN, _key())) == address(0));

        address target = targets[0];
        vm.etch(target, bytes.concat(address(verifier).code, hex"00ef01"));
        new Adapter(Verifier(target));
    }

    function testDelegatecall() public {
        bytes memory proof = _fixture();
        bytes32 root = _root(proof);
        (bool ok, bytes memory result) =
            address(adapter).delegatecall(abi.encodeCall(adapter.verifyQuorum, (root, ACTION, POLICY, proof)));
        require(ok && !abi.decode(result, (bool)));
        (ok, result) =
            address(verifier).delegatecall(abi.encodeCall(verifier.verifyProof, (root, ACTION, POLICY, proof)));
        require(ok && !abi.decode(result, (bool)));
    }
}
