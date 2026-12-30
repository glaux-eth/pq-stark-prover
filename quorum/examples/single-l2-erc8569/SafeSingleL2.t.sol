// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {mockQuorumInterfaces, rejectedCodeTargets} from "../CodePrefixFixtures.sol";
import {IERC165, IQuorumVerifier} from "../IQuorumVerifier.sol";
import {VerifierCall} from "../ZeroDkgQuorumVerifierAdapter.sol";
import {IERC1271, SafeSingleL2Signer as Signer} from "./SafeSingleL2Signer.sol";
import {SingleL2Erc8569Adapter as Adapter} from "./SingleL2Erc8569Adapter.sol";
import {QuorumSingleL2RecursiveVerifier as Verifier} from "../../contracts/src/QuorumSingleL2RecursiveVerifier.sol";
import {QuorumSingleL2Wire as Wire} from "../../contracts/src/QuorumSingleL2Wire.sol";
import {QuorumTestBase, QuorumJsonVm} from "../../contracts/test/QuorumVerifierWire.t.sol";
import {QuorumActionTarget} from "../../contracts/test/QuorumFullE2E.t.sol";

interface ISafe {
    function VERSION() external view returns (string memory);
    function masterCopy() external view returns (address);
    function setup(address[] memory, uint256, address, bytes memory, address, address, uint256, address) external;
    function getOwners() external view returns (address[] memory);
    function getThreshold() external view returns (uint256);
    function getModulesPaginated(address, uint256) external view returns (address[] memory, address);
    function nonce() external view returns (uint256);
    function getTransactionHash(
        address,
        uint256,
        bytes memory,
        uint8,
        uint256,
        uint256,
        uint256,
        address,
        address,
        uint256
    ) external view returns (bytes32);
    function execTransaction(
        address,
        uint256,
        bytes memory,
        uint8,
        uint256,
        uint256,
        uint256,
        address,
        address,
        bytes memory
    ) external payable returns (bool);
}

/// @dev Deploys vendored Safe 1.5.0 / SafeProxy runtime bytecode with its constructor storage slots initialized.
contract SafeRuntime {
    address private proxySingleton; // slot 0
    uint256[3] private reserved;
    uint256 private safeThreshold; // slot 4

    constructor(bytes memory runtime, address singleton) {
        if (singleton == address(0)) safeThreshold = 1;
        else proxySingleton = singleton;
        assembly ("memory-safe") {
            return(add(runtime, 32), mload(runtime))
        }
    }
}

/// @dev The committed vectors sign a fixed action, with calldataHash = 0. For the gas test only,
/// translate exactly one computed Safe digest (including its window) to that fixture's digest.
contract SingleL2FixtureSigner is Signer {
    bytes32 private immutable expected;
    bytes32 private immutable fixture;

    constructor(address adapter, bytes32 hi, bytes16 lo, uint256 policy, bytes32 safeHash, bytes32 digest)
        Signer(adapter, hi, lo, policy)
    {
        expected = super.actionDigest(safeHash, 1, 3600);
        fixture = digest;
    }

    function actionDigest(bytes32 hash, uint64 start, uint64 end) public view override returns (bytes32) {
        bytes32 digest = super.actionDigest(hash, start, end);
        return digest == expected ? fixture : digest;
    }
}

/// @dev Complementary binding test with the unmodified signer and the real wire parser, without a STARK.
contract SingleL2WireProbe {
    function PROGRAM_ID() external pure returns (bytes32) {
        return Wire.PROGRAM_ID;
    }

    function verifyQuorumProof(bytes32 statement, uint256 policy, bytes calldata proof) external pure returns (bool) {
        (uint256 m,) = Wire.parse(statement, policy, proof);
        return m != 0;
    }
}

abstract contract SingleL2Base is QuorumTestBase {
    struct Fixture {
        bytes proof;
        bytes32 hi;
        bytes16 lo;
        bytes32 root;
        bytes32 digest;
        uint256 policy;
    }

    address internal air;
    address internal verifier;
    Adapter internal adapter;

    function setUp() public virtual {
        vm.chainId(1);
        vm.warp(1);
        air = _deploy("QuorumSingleL2AirEval");
        verifier = _deploy("QuorumSingleL2RecursiveVerifier", abi.encode(air));
        adapter = Adapter(_deploy("SingleL2Erc8569Adapter", abi.encode(verifier)));
    }

    function _fixture(uint256 capacity) internal view returns (Fixture memory f) {
        string memory suffix = capacity == 16 ? "16" : capacity == 64 ? "64" : "128";
        f.proof = vm.readFileBinary(string.concat("quorum/vectors/quorum/fp4-single-l2-c", suffix, "-test.bin"));
        (f.hi, f.lo, f.digest, f.policy) = _statement(f.proof);
        f.root = keccak256(abi.encodePacked(f.hi, f.lo));
        require(f.policy == (POLICY ^ ((16 ^ capacity) << 224)), "fixture policy");
    }
}

contract SafeSingleL2Test is SingleL2Base {
    uint256 private constant CAP = 16_777_216;
    uint256 private constant EXECUTION_LIMIT = 10_000_000;
    address private constant TARGET = address(0x1000);
    address private singleton;
    mapping(uint256 => ISafe) private safes;
    mapping(uint256 => Signer) private signers;
    event log_named_uint(string key, uint256 value);

    function setUp() public override {
        super.setUp();
        singleton = address(new SafeRuntime(vm.readFileBinary("quorum/vectors/quorum/safe-1.5.0/Safe.bin"), address(0)));
        require(singleton.codehash == 0xdda019cbd7c867a533a2a86e5c53434fdc50b13122b5a5ddb4a8df61b31c20f2, "Safe.bin");
        vm.etch(TARGET, type(QuorumActionTarget).runtimeCode);
        // Keep deployments, ERC-165 probes and state reads outside the measured transactions.
        _prepareSafe(16);
        _prepareSafe(64);
        _prepareSafe(128);
    }

    function _prepareSafe(uint256 capacity) private {
        Fixture memory f = _fixture(capacity);
        ISafe safe = _proxy();
        Signer signer = Signer(
            _deployArtifact(
                "SafeSingleL2.t.sol:SingleL2FixtureSigner",
                abi.encode(adapter, f.hi, f.lo, f.policy, _hash(safe), f.digest)
            )
        );
        _setup(safe, address(signer));
        require(signer.capacity() == capacity && signer.threshold() == 1 && signer.epoch() == 1, "policy");
        safes[capacity] = safe;
        signers[capacity] = signer;
    }

    function _proxy() private returns (ISafe safe) {
        bytes memory proxy = vm.readFileBinary("quorum/vectors/quorum/safe-1.5.0/SafeProxy.bin");
        safe = ISafe(address(new SafeRuntime(proxy, singleton)));
        require(address(safe).codehash == 0x4e381985ca68b3e5d27b4425fa581c19cf33146d3f887a3cfca96f55528ea46f, "proxy");
        require(safe.masterCopy() == singleton, "singleton");
    }

    function _setup(ISafe safe, address owner) private {
        address[] memory owners = new address[](1);
        owners[0] = owner;
        safe.setup(owners, 1, address(0), "", address(0), address(0), 0, address(0));
        vm.deal(address(safe), 1);
        require(keccak256(bytes(safe.VERSION())) == keccak256("1.5.0") && safe.nonce() == 0, "Safe version/nonce");
        owners = safe.getOwners();
        require(safe.getThreshold() == 1 && owners.length == 1 && owners[0] == owner, "owners");
        (address[] memory modules,) = safe.getModulesPaginated(address(1), 1);
        require(modules.length == 0, "modules");
    }

    function _hash(ISafe safe) private view returns (bytes32) {
        return safe.getTransactionHash(TARGET, 1, "quorum", 0, 0, 0, 0, address(0), address(0), safe.nonce());
    }

    function _execData(Signer signer, bytes memory proof) private pure returns (bytes memory) {
        bytes memory sig = abi.encodePacked(uint64(1), uint64(3600), proof);
        bytes memory signatures =
            abi.encodePacked(uint256(uint160(address(signer))), uint256(65), uint8(0), sig.length, sig);
        return
            abi.encodeCall(ISafe.execTransaction, (TARGET, 1, "quorum", 0, 0, 0, 0, address(0), address(0), signatures));
    }

    function _measure(bytes memory data, uint256 wire) private {
        (, uint64 used,, int64 refund,) = vm.lastCallGas();
        require(refund == 0, "unexpected refund");
        uint256 tokens = data.length;
        assembly ("memory-safe") {
            let end := add(add(data, 32), mload(data))
            for { let ptr := add(data, 32) } lt(ptr, end) { ptr := add(ptr, 1) } {
                if byte(0, mload(ptr)) { tokens := add(tokens, 3) }
            }
        }
        uint256 regular = used + 4 * tokens;
        uint256 floor = 10 * tokens;
        uint256 total = 21_000 + (regular > floor ? regular : floor);
        emit log_named_uint("wire bytes", wire);
        emit log_named_uint("execution gas", used);
        emit log_named_uint("calldata bytes", data.length);
        emit log_named_uint("EIP-7623 tokens", tokens);
        emit log_named_uint("EIP-7623 total tx gas", total);
        require(total < 10_000_000, "gas regression");
        require(21_000 + 4 * tokens + EXECUTION_LIMIT <= CAP, "Osaka gas limit");
        emit log_named_uint("Osaka headroom", CAP - total);
    }

    function _adapterGas(uint256 capacity) private {
        Fixture memory f = _fixture(capacity);
        bytes memory data = abi.encodeCall(IQuorumVerifier.verifyQuorum, (f.root, f.digest, f.policy, f.proof));
        require(adapter.verifyQuorum{gas: EXECUTION_LIMIT}(f.root, f.digest, f.policy, f.proof), "live proof");
        _measure(data, f.proof.length);
    }

    function _safeGas(uint256 capacity) private {
        ISafe safe = safes[capacity];
        bytes memory proof = _fixture(capacity).proof;
        bytes memory data = _execData(signers[capacity], proof);
        this.measureSafe(safe, data, proof.length);
        _checkExecutionAndReplay(safe, data);
    }

    // Keep the CALL nested even under --isolate, where top-level CALL gas includes intrinsic gas.
    function measureSafe(ISafe safe, bytes calldata data, uint256 wire) external {
        (bool ok, bytes memory result) = address(safe).call{gas: EXECUTION_LIMIT}(data);
        require(ok && abi.decode(result, (bool)), "Safe execution");
        _measure(data, wire);
    }

    function _checkExecutionAndReplay(ISafe safe, bytes memory data) private {
        require(safe.nonce() == 1 && address(safe).balance == 0, "Safe state");
        require(TARGET.balance == 1 && QuorumActionTarget(payable(TARGET)).calls() == 1, "target state");
        vm.deal(address(safe), 1);
        (bool ok,) = address(safe).call(data);
        require(!ok && safe.nonce() == 1 && TARGET.balance == 1, "replay");
    }

    function testAdapterGasC16() public {
        _adapterGas(16);
    }

    function testAdapterGasC64() public {
        _adapterGas(64);
    }

    function testAdapterGasC128() public {
        _adapterGas(128);
    }

    function testSafeExecTransactionGasC16() public {
        _safeGas(16);
    }

    function testSafeExecTransactionGasC64() public {
        _safeGas(64);
    }

    function testSafeExecTransactionGasC128() public {
        _safeGas(128);
    }

    function testProductionSignerRejectsUnrelatedFixtures() public {
        uint256[3] memory capacities = [uint256(16), 64, 128];
        for (uint256 i; i < capacities.length; ++i) {
            Fixture memory f = _fixture(capacities[i]);
            Signer signer = Signer(_deploy("SafeSingleL2Signer", abi.encode(adapter, f.hi, f.lo, f.policy)));
            ISafe safe = _proxy();
            _setup(safe, address(signer));
            bytes memory sig = abi.encodePacked(uint64(1), uint64(3600), f.proof);
            require(signer.isValidSignature(_hash(safe), sig) == 0xffffffff, "unrelated digest");
            (bool ok,) = address(safe).call(_execData(signer, f.proof));
            require(!ok && safe.nonce() == 0 && TARGET.balance == 0, "unrelated Safe action");
        }
    }

    function testSafeRejectsTamperingAndExpiry() public {
        ISafe safe = safes[16];
        Signer signer = signers[16];
        bytes memory proof = _fixture(16).proof;
        bytes memory sig = abi.encodePacked(uint64(1), uint64(3600), proof);
        bytes32 hash = _hash(safe);
        require(signer.isValidSignature(hash, sig) == 0x1626ba7e, "fixture");
        require(signer.isValidSignature(bytes32(uint256(hash) ^ 1), sig) == 0xffffffff, "other tx");
        proof[proof.length - 1] ^= 0x01;
        (bool ok,) = address(safe).call(_execData(signer, proof));
        require(!ok && safe.nonce() == 0 && TARGET.balance == 0, "tampered");
        proof[proof.length - 1] ^= 0x01;
        vm.warp(3601);
        (ok,) = address(safe).call(_execData(signer, proof));
        require(!ok && safe.nonce() == 0 && TARGET.balance == 0, "expired");
    }

    function testProductionSignerSafeBinding() public {
        Adapter probe = Adapter(_deploy("SingleL2Erc8569Adapter", abi.encode(new SingleL2WireProbe())));
        Signer signer = Signer(_deploy("SafeSingleL2Signer", abi.encode(probe, ROOT, LO, POLICY)));
        ISafe safe = _proxy();
        _setup(safe, address(signer));
        bytes32 hash = _hash(safe);
        bytes memory domain = abi.encode(Wire.ACTION_TAG, uint256(1), signer, Wire.PROGRAM_ID, ROOT, LO, POLICY);
        bytes memory action = abi.encode(uint64(0), signer, uint256(0), uint64(0), hash, uint64(1), uint64(3600));
        bytes memory preimage = bytes.concat(domain, action);
        bytes32 digest = keccak256(preimage);
        require(preimage.length == 448 && keccak256(signer.actionPreimage(hash, 1, 3600)) == digest, "preimage");
        require(signer.actionDigest(hash, 1, 3600) == digest, "digest");
        bytes memory proof =
            abi.encodePacked(ROOT, LO, digest, POLICY, Wire.TAG_EXECUTE, preimage, new bytes(Wire.L2_HEADER_BYTES));
        bytes memory sig = abi.encodePacked(uint64(1), uint64(3600), proof);
        require(signer.isValidSignature(hash, sig) == 0x1626ba7e, "start");
        require(signer.isValidSignature(bytes32(0), sig) == 0xffffffff, "hash");
        require(signer.isValidSignature(hash, abi.encodePacked(uint64(1), uint64(3601), proof)) == 0xffffffff, "window");
        vm.chainId(2);
        require(signer.isValidSignature(hash, sig) == 0xffffffff, "chain");
        vm.chainId(1);
        vm.warp(3600);
        bytes memory data = _execData(signer, proof);
        (bool ok, bytes memory result) = address(safe).call(data);
        require(ok && abi.decode(result, (bool)), "end");
        _checkExecutionAndReplay(safe, data);
    }
}

interface SingleL2Vm {
    function mockCall(address target, bytes calldata data, bytes calldata result) external;
    function mockCallRevert(address target, bytes calldata data, bytes calldata reason) external;
}

contract SingleL2GuardsTest is SingleL2Base {
    SingleL2Vm private constant mock = SingleL2Vm(address(vm));
    bytes private constant TRUE_CODE = hex"60015f5260205ff3";
    Signer private signer;

    function setUp() public override {
        super.setUp();
        signer = Signer(_deploy("SafeSingleL2Signer", abi.encode(adapter, ROOT, LO, POLICY)));
    }

    function testInterfacesAndPins() public view {
        require(type(IQuorumVerifier).interfaceId == 0xcf61b5e4 && type(IERC165).interfaceId == 0x01ffc9a7);
        require(adapter.supportsInterface(0xcf61b5e4) && adapter.supportsInterface(0x01ffc9a7));
        require(!adapter.supportsInterface(0xffffffff) && !adapter.supportsInterface(0x12345678));
        require(adapter.PROGRAM_ID() == Wire.PROGRAM_ID && signer.PROGRAM_ID() == Wire.PROGRAM_ID);
        require(adapter.SELF() == address(adapter) && adapter.PROOF_VERIFIER() == verifier);
        require(adapter.VERIFIER_CODE_HASH() == verifier.codehash);
        require(signer.SELF() == address(signer) && signer.QUORUM_VERIFIER() == address(adapter));
        require(signer.QUORUM_VERIFIER_CODE_HASH() == address(adapter).codehash);
        require(signer.ROSTER_ROOT() == COMMITMENT && signer.POLICY_WORD() == POLICY);
    }

    function testStatementRejections() public {
        Fixture memory f = _fixture(16);
        // Even a backend accepting every statement cannot bypass the adapter's own checks.
        mock.mockCall(verifier, _selector(), abi.encode(true));
        require(adapter.verifyQuorum(f.root, f.digest, f.policy, f.proof));
        require(!adapter.verifyQuorum(bytes32(0), f.digest, f.policy, f.proof));
        require(!adapter.verifyQuorum(f.root, bytes32(0), f.policy, f.proof));
        require(!adapter.verifyQuorum(f.root, f.digest, f.policy ^ (1 << 160), f.proof));
        require(!adapter.verifyQuorum(f.root, f.digest, f.policy, new bytes(112)));
        f.proof[112] = bytes1(Wire.TAG_EXECUTE - 1);
        require(!adapter.verifyQuorum(f.root, f.digest, f.policy, f.proof));
        f.proof[112] = bytes1(Wire.TAG_ROTATE + 1);
        require(!adapter.verifyQuorum(f.root, f.digest, f.policy, f.proof));
        f.proof[112] = bytes1(Wire.TAG_ROTATE);
        require(adapter.verifyQuorum(f.root, f.digest, f.policy, f.proof));
        uint256 bad = f.policy ^ (uint256(16 ^ 32) << 224);
        bytes memory prefix = abi.encodePacked(f.hi, f.lo, f.digest, bad, Wire.TAG_EXECUTE);
        require(!adapter.verifyQuorum(f.root, f.digest, bad, prefix));
        bytes32 hi = bytes32(type(uint256).max);
        prefix = abi.encodePacked(hi, f.lo, f.digest, f.policy, Wire.TAG_EXECUTE);
        require(!adapter.verifyQuorum(keccak256(abi.encodePacked(hi, f.lo)), f.digest, f.policy, prefix));
    }

    function testCapacitySwapsAndTruncation() public view {
        uint256[3] memory capacities = [uint256(16), 64, 128];
        for (uint256 i; i < 3; ++i) {
            bytes memory proof = _fixture(capacities[i]).proof;
            for (uint256 j; j < 3; ++j) {
                if (i == j) continue;
                Fixture memory f = _fixture(capacities[j]);
                bytes memory prefix = f.proof;
                uint256 count = Wire.PREFIX_BYTES + Wire.EXECUTE_BYTES;
                assembly ("memory-safe") {
                    mcopy(add(proof, 32), add(prefix, 32), count)
                }
                require(!adapter.verifyQuorum(f.root, f.digest, f.policy, proof), "capacity swap");
            }
        }
        Fixture memory original = _fixture(16);
        bytes memory truncated = original.proof;
        assembly ("memory-safe") {
            mstore(truncated, sub(mload(truncated), 1))
        }
        require(!adapter.verifyQuorum(original.root, original.digest, original.policy, truncated), "truncated");
    }

    function testWindowsAndExecuteOnly() public {
        mock.mockCall(address(adapter), abi.encodePacked(IQuorumVerifier.verifyQuorum.selector), abi.encode(true));
        bytes memory sig = abi.encodePacked(uint64(10), uint64(20), new bytes(112), Wire.TAG_EXECUTE);
        require(signer.isValidSignature(ROOT, sig) == 0xffffffff, "early");
        vm.warp(10);
        require(signer.isValidSignature(ROOT, sig) == 0x1626ba7e, "start");
        vm.warp(20);
        require(signer.isValidSignature(ROOT, sig) == 0x1626ba7e, "end");
        require(signer.isValidSignature(ROOT, "") == 0xffffffff, "empty");
        require(signer.isValidSignature(ROOT, new bytes(128)) == 0xffffffff, "short");
        sig[128] = bytes1(Wire.TAG_CANCEL);
        require(signer.isValidSignature(ROOT, sig) == 0xffffffff, "cancel");
        sig[128] = bytes1(Wire.TAG_ROTATE);
        require(signer.isValidSignature(ROOT, sig) == 0xffffffff, "rotate");
        sig[128] = bytes1(Wire.TAG_EXECUTE);
        vm.warp(21);
        require(signer.isValidSignature(ROOT, sig) == 0xffffffff, "expired");
        vm.warp(0);
        sig[7] = 0;
        sig[15] = 0;
        require(signer.isValidSignature(ROOT, sig) == 0xffffffff, "zero window");
        vm.expectRevert(Signer.InvalidWindow.selector);
        signer.actionPreimage(ROOT, 11, 10);
        vm.expectRevert(Signer.InvalidWindow.selector);
        signer.actionDigest(ROOT, 0, 0);
    }

    function testDelegateCalls() public {
        Fixture memory f = _fixture(16);
        (bool ok, bytes memory result) = address(adapter)
            .delegatecall(abi.encodeCall(IQuorumVerifier.verifyQuorum, (f.root, f.digest, f.policy, f.proof)));
        require(ok && !abi.decode(result, (bool)), "delegated adapter");
        mock.mockCall(address(adapter), abi.encodePacked(IQuorumVerifier.verifyQuorum.selector), abi.encode(true));
        bytes memory sig = abi.encodePacked(uint64(1), uint64(2), f.proof);
        require(signer.isValidSignature(ROOT, sig) == 0x1626ba7e);
        (ok, result) = address(signer).delegatecall(abi.encodeCall(IERC1271.isValidSignature, (ROOT, sig)));
        require(ok && abi.decode(result, (bytes4)) == 0xffffffff, "delegated signer");
    }

    function testCodeHashDrift() public {
        Fixture memory f = _fixture(16);
        vm.etch(air, TRUE_CODE);
        require(!adapter.verifyQuorum(f.root, f.digest, f.policy, f.proof), "air drift");
        vm.etch(verifier, TRUE_CODE);
        require(!adapter.verifyQuorum(f.root, f.digest, f.policy, f.proof), "verifier drift");
        vm.etch(address(adapter), TRUE_CODE);
        bytes memory sig = abi.encodePacked(uint64(1), uint64(2), f.proof);
        require(signer.isValidSignature(ROOT, sig) == 0xffffffff, "adapter drift");
    }

    function _selector() private pure returns (bytes memory) {
        return abi.encodePacked(Verifier.verifyQuorumProof.selector);
    }

    function testRevertAndMalformedResponses() public {
        Fixture memory f = _fixture(16);
        bytes memory sig = abi.encodePacked(uint64(1), uint64(2), f.proof);
        bytes memory selector = abi.encodePacked(IQuorumVerifier.verifyQuorum.selector);
        bytes[4] memory responses = [bytes(""), bytes(hex"01"), abi.encode(uint256(2)), abi.encode(true, false)];
        for (uint256 i; i < responses.length; ++i) {
            mock.mockCall(verifier, _selector(), responses[i]);
            require(!adapter.verifyQuorum(f.root, f.digest, f.policy, f.proof), "verifier returndata");
        }
        mock.mockCallRevert(verifier, _selector(), abi.encode(true));
        require(!adapter.verifyQuorum(f.root, f.digest, f.policy, f.proof), "verifier revert");
        for (uint256 i; i < responses.length; ++i) {
            mock.mockCall(address(adapter), selector, responses[i]);
            require(signer.isValidSignature(ROOT, sig) == 0xffffffff, "adapter returndata");
        }
        mock.mockCallRevert(address(adapter), selector, abi.encode(true));
        require(signer.isValidSignature(ROOT, sig) == 0xffffffff, "adapter revert");
    }
}

contract SingleL2DeploymentTest is SingleL2Base {
    function testConstructorGuards() public {
        address[6] memory targets = rejectedCodeTargets(address(adapter));
        for (uint256 i; i < targets.length; ++i) {
            mockQuorumInterfaces(targets[i]);
            vm.expectRevert(VerifierCall.InvalidVerifier.selector);
            new Adapter(targets[i]);
            vm.expectRevert(VerifierCall.InvalidVerifier.selector);
            new Signer(targets[i], ROOT, LO, POLICY);
        }

        address target = targets[0];
        vm.etch(target, bytes.concat(verifier.code, hex"00ef01"));
        new Adapter(target);
        vm.etch(target, bytes.concat(address(adapter).code, hex"00ef01"));
        new Signer(target, ROOT, LO, POLICY);

        vm.etch(target, hex"60015f5260205ff3");
        vm.expectRevert(Adapter.InvalidProgramId.selector);
        new Adapter(target);
        vm.expectRevert(VerifierCall.InvalidVerifier.selector);
        new Signer(target, ROOT, LO, POLICY);
        vm.etch(target, hex"5f5f5260205ff3");
        vm.expectRevert(VerifierCall.InvalidVerifier.selector);
        new Signer(target, ROOT, LO, POLICY);
        vm.expectRevert(Signer.InvalidRoster.selector);
        new Signer(address(adapter), bytes32(0), bytes16(0), POLICY);
        vm.expectRevert(Signer.InvalidPolicy.selector);
        new Signer(address(adapter), ROOT, LO, POLICY ^ (1 << 96));
    }

    function testPragueOsakaRuntimeParityAndSize() public {
        string[2] memory names = ["SingleL2Erc8569Adapter", "SafeSingleL2Signer"];
        QuorumJsonVm json = QuorumJsonVm(address(vm));
        for (uint256 i; i < names.length; ++i) {
            string memory path = string.concat("/", names[i], ".sol/", names[i], ".json");
            string memory prague = string.concat("quorum/out", path);
            string memory osaka = string.concat("quorum/out-osaka", path);
            vm.skip(!vm.exists(prague) || !vm.exists(osaka));
            bytes memory a = json.parseJsonBytes(vm.readFile(prague), ".deployedBytecode.object");
            bytes memory b = json.parseJsonBytes(vm.readFile(osaka), ".deployedBytecode.object");
            require(a.length > 0 && a.length <= 24_576 && keccak256(a) == keccak256(b), names[i]);
        }
    }
}
