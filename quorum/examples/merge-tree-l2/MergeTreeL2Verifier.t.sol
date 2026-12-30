// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {rejectedCodeTargets} from "../CodePrefixFixtures.sol";
import {MergeTreeL2Verifier as Verifier, MergeTreeL2VerifierCore as VerifierCore} from "./MergeTreeL2Verifier.sol";

contract MergeTreeL2SmokeHarness is VerifierCore {
    constructor(address evaluator, bytes memory vk) VerifierCore(evaluator, vk) {
        if (BITS != 16) revert InvalidKey();
    }
}

interface Vm {
    function getCode(string calldata artifact) external view returns (bytes memory);
    function readFileBinary(string calldata file) external view returns (bytes memory);
    function lastCallGas() external view returns (uint64, uint64, uint64, int64, uint64);
    function etch(address target, bytes calldata code) external;
    function expectRevert(bytes4 selector) external;
}

contract MergeTreeL2VerifierTest {
    Vm private constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));
    event log_named_uint(string key, uint256 value);
    event log_named_bytes32(string key, bytes32 value);
    string private constant K384 = "quorum/vectors/quorum/merge-smoke-c16-k384";
    string private constant K320 = "quorum/vectors/quorum/merge-smoke-c16-k320";
    string private constant COMPACT = "quorum/vectors/quorum/merge-compact-c16-k320";
    string private constant C64 = "quorum/vectors/quorum/merge-smoke-c64-k320";
    bytes32 private constant SMOKE_INPUT = 0x06442f7a75b227981d088bbf17fa23834025e30f94a8672a77c55ae82fd453a2;
    bytes32 private constant COMPACT_INPUT = 0x20f5c241d4d31db94371cb37aef4a4692d33ca05c35f253565592a6b43a081ee;
    address private air;
    VerifierCore private verifier;

    function deploy(string memory artifact, bytes memory args) private returns (address result) {
        bytes memory init = bytes.concat(vm.getCode(artifact), args);
        assembly ("memory-safe") { result := create(0, add(init, 32), mload(init)) }
        require(result != address(0), "deployment");
    }

    function key(string memory stem) private view returns (bytes memory) {
        return vm.readFileBinary(string.concat(stem, ".vk"));
    }

    function wire(string memory stem) private view returns (bytes memory) {
        return vm.readFileBinary(string.concat(stem, ".bin"));
    }

    function instance(bytes memory vk) private returns (Verifier) {
        return Verifier(deploy("MergeTreeL2Verifier.sol:MergeTreeL2Verifier", abi.encode(air, vk)));
    }

    function smokeInstance(bytes memory vk) private returns (VerifierCore) {
        return VerifierCore(deploy("MergeTreeL2Verifier.t.sol:MergeTreeL2SmokeHarness", abi.encode(air, vk)));
    }

    function setUp() public {
        air = deploy("MergeTreeL2AirEval.sol:MergeTreeL2AirEval", "");
        verifier = smokeInstance(key(K384));
    }

    function hash(bytes memory p, bytes memory vk) private pure returns (bytes32) {
        bytes memory node = new bytes(273);
        bytes memory child = new bytes(96);
        assembly ("memory-safe") {
            mcopy(add(node, 32), add(p, 32), 273)
            mcopy(add(child, 32), add(vk, sub(mload(vk), 64)), 96)
        }
        return keccak256(abi.encodePacked(keccak256("glaux.quorum.merge.l2.v1"), node, child));
    }

    function testSmoke384() public {
        measure(verifier, K384, SMOKE_INPUT, 0x01a69df4490acf91b0a5f3f78ab9d7068e38bc30480ef5f0b92e448bc5956d14);
    }

    function testSmoke320() public {
        measure(
            smokeInstance(key(K320)),
            K320,
            SMOKE_INPUT,
            0x1dba7e8bdb10998a25f7a0d2d650ccddcbc114873fe7a74fd2d979dcf171ea54
        );
    }

    function testSmoke320DepthThree() public {
        measure(
            smokeInstance(key(C64)),
            C64,
            0x6349d1e05f9598ec782b6bfd07fbe7c1faf2eca4821b3ffc2a5746fad624841b,
            0x66046899d5775b4521fe894777d761bed79604016e4b88fcbdb063649b0e5bda
        );
    }

    function testCompact320() public {
        measure(
            instance(key(COMPACT)),
            COMPACT,
            COMPACT_INPUT,
            0x0b14dc342d2835413d82730346024842708b226704ad76c056b62ffd58631956
        );
    }

    function measure(VerifierCore target, string memory stem, bytes32 h, bytes32 expectedWire) private {
        bytes memory p = wire(stem);
        require(keccak256(p) == expectedWire && hash(p, key(stem)) == h, "fixture");
        require(target.verifyMergeProof(h, p), "proof");
        (, uint64 used,,,) = vm.lastCallGas();
        bytes memory input = abi.encodeCall(target.verifyMergeProof, (h, p));
        uint256 units = input.length;
        assembly ("memory-safe") {
            let end := add(add(input, 32), mload(input))
            for { let ptr := add(input, 32) } lt(ptr, end) { ptr := add(ptr, 1) } {
                if byte(0, mload(ptr)) { units := add(units, 3) }
            }
        }
        uint256 regular = used + units * 4;
        uint256 floor = units * 10;
        uint256 total = 21000 + (regular > floor ? regular : floor);
        emit log_named_uint("wire", p.length);
        emit log_named_uint("verifyMergeProof", used);
        emit log_named_uint("calldata", input.length);
        emit log_named_uint("tokens", units);
        emit log_named_uint("EIP-7623 total", total);
        require(total <= 16777216, "Osaka cap");
        emit log_named_uint("Osaka headroom", 16777216 - total);
        emit log_named_uint("verifier bytes", address(target).code.length);
        emit log_named_uint("evaluator bytes", air.code.length);
        emit log_named_bytes32("deployed verifier", address(target).codehash);
        emit log_named_bytes32("deployed evaluator", air.codehash);
        require(address(target).code.length <= 24576 && air.code.length <= 24576, "EIP-170");
        string[6] memory labels = ["C16", "C64", "C256", "C1024", "C4096", "C16384"];
        for (uint256 i; i < 6; ++i) {
            uint256 capacity = 16 << (2 * i);
            emit log_named_uint(string.concat(labels[i], " implied gas/sig (ceil)"), (total + capacity - 1) / capacity);
        }
    }

    function testStatementRebinding() public view {
        bytes memory p = wire(K384);
        bytes memory vk = key(K384);
        bytes32 h = hash(p, vk);
        require(!verifier.verifyMergeProof(bytes32(uint256(h) ^ 1), p));
        // roster, action, policy, scheme, count, weight, depth, min, max, chain
        uint256[10] memory fields = [uint256(47), 79, 111, 115, 119, 127, 128, 176, 224, 272];
        for (uint256 i; i < fields.length; ++i) {
            p[fields[i]] ^= 0x01;
            require(!verifier.verifyMergeProof(h, p), "changed node");
            require(!verifier.verifyMergeProof(hash(p, vk), p), "rebound node");
            p[fields[i]] ^= 0x01;
        }
        p[115] = 0;
        require(!verifier.verifyMergeProof(hash(p, vk), p), "zero scheme");
    }

    function testWireSections() public view {
        bytes memory p = wire(K384);
        bytes32 h = hash(p, key(K384));
        uint256 ood = 273 + 4 * 48;
        uint256 fri = ood + 13184;
        uint256 trees = fri + 3 * 48 + 256 + 8;
        uint256[13] memory offsets = [
            uint256(273),
            321,
            369,
            417,
            ood + 31,
            fri,
            fri + 48,
            fri + 96,
            trees - 9,
            trees - 1,
            trees,
            trees + 8 * 2224 + 39,
            p.length - 1
        ];
        for (uint256 i; i < offsets.length; ++i) {
            p[offsets[i]] ^= 0x01;
            require(!verifier.verifyMergeProof(h, p), "mutation");
            p[offsets[i]] ^= 0x01;
        }
        require(!verifier.verifyMergeProof(h, bytes.concat(p, hex"00")), "suffix");
        uint256[6] memory sizes = [p.length - 1, trees + 1, trees, ood, 273, 0];
        for (uint256 i; i < sizes.length; ++i) {
            uint256 n = sizes[i];
            assembly ("memory-safe") { mstore(p, n) }
            require(!verifier.verifyMergeProof(h, p), "truncation");
        }
    }

    function testNoncanonical() public view {
        bytes memory p = wire(K384);
        bytes memory vk = key(K384);
        uint256[6] memory at = [uint256(0), 120, 225, 465, 465 + 13184 + 144, 465 + 13184 + 144 + 256 + 8];
        for (uint256 i; i < at.length; ++i) {
            for (uint256 j; j < 8; ++j) {
                p[at[i] + j] = 0xff;
            }
            require(!verifier.verifyMergeProof(hash(p, vk), p));
            p = wire(K384);
        }
    }

    function testTrustedKeys() public {
        bytes memory p = wire(K384);
        bytes memory vk = key(K384);
        uint256[5] memory offsets = [uint256(0), 3, 51, 99, 147];
        for (uint256 i; i < 5; ++i) {
            vk[offsets[i]] ^= 0x01;
            require(!smokeInstance(vk).verifyMergeProof(hash(p, vk), p), "key swap");
            vk[offsets[i]] ^= 0x01;
        }
        require(!verifier.verifyMergeProof(hash(p, vk), wire(K320)), "digest swap");
    }

    function testCompactKeyDepths() public {
        bytes memory p = wire(COMPACT);
        string[5] memory capacities = ["64", "256", "1024", "4096", "16384"];
        for (uint256 i; i < 5; ++i) {
            bytes memory vk = key(string.concat("quorum/vectors/quorum/merge-compact-c", capacities[i], "-k320"));
            Verifier target = instance(vk);
            require(target.DEPTH() == i + 3 && target.BITS() == 24 && target.DIGEST() == 40, "geometry");
            require(!target.verifyMergeProof(COMPACT_INPUT, p), "wrong depth");
            // Also substitute the depth, count, weight and pinned outer root.
            p[128] = vk[0];
            uint256 count = 64 << (2 * i);
            assembly ("memory-safe") {
                mstore(add(p, 148), or(shl(224, count), shr(32, shl(32, mload(add(p, 148))))))
                mstore(add(p, 152), or(shl(192, count), shr(64, shl(64, mload(add(p, 152))))))
                mcopy(add(p, 305), add(vk, 83), 40)
            }
            require(!target.verifyMergeProof(hash(p, vk), p), "rebound depth");
            p = wire(COMPACT);
        }
    }

    function testCompactRejections() public {
        Verifier target = instance(key(COMPACT));
        bytes memory p = wire(COMPACT);
        uint256[5] memory offsets =
            [uint256(273 + 39), 273 + 4 * 40 + 31, 273 + 7 * 40 + 13184 + 2048 + 7, p.length - 40, p.length - 1];
        for (uint256 i; i < offsets.length; ++i) {
            p[offsets[i]] ^= 0x01;
            require(!target.verifyMergeProof(COMPACT_INPUT, p), "compact mutation");
            p[offsets[i]] ^= 0x01;
        }
        require(!target.verifyMergeProof(SMOKE_INPUT, wire(K320)), "smoke swap");
        assembly ("memory-safe") { mstore(p, sub(mload(p), 1)) }
        require(!target.verifyMergeProof(COMPACT_INPUT, p), "compact truncation");
    }

    function testProductionRejectsSmokeKeys() public {
        bytes memory vk320 = key(K320);
        bytes memory vk384 = key(K384);
        vm.expectRevert(Verifier.InsufficientSecurityBits.selector);
        new Verifier(air, vk320);
        vm.expectRevert(Verifier.InsufficientSecurityBits.selector);
        new Verifier(air, vk384);
    }

    function testMalformedKey() public {
        bytes memory vk = key(COMPACT);
        for (uint256 i; i < 3; ++i) {
            bytes1 old = vk[i];
            vk[i] = 0;
            vm.expectRevert(VerifierCore.InvalidKey.selector);
            new Verifier(air, vk);
            vk[i] = old;
        }
        vm.expectRevert(VerifierCore.InvalidKey.selector);
        new Verifier(air, bytes.concat(vk, hex"00"));
    }

    function testNoncanonicalChildKeyLimbs() public {
        bytes8 modulus = 0xffffffff00000001;
        bytes memory vk = key(COMPACT);
        for (uint256 start = vk.length - 96; start < vk.length; start += 8) {
            for (uint256 j; j < 8; ++j) {
                vk[start + j] = modulus[j];
            }
            vm.expectRevert(VerifierCore.InvalidKey.selector);
            new Verifier(air, vk);
            vk = key(COMPACT);
        }
    }

    function testZeroKeyComponents() public {
        bytes memory vk = key(COMPACT);
        uint256[5] memory offsets = [uint256(3), 51, vk.length - 96, vk.length - 48, vk.length];
        for (uint256 i; i < 4; ++i) {
            for (uint256 j = offsets[i]; j < offsets[i + 1]; ++j) {
                vk[j] = 0;
            }
            vm.expectRevert(VerifierCore.InvalidKey.selector);
            new Verifier(air, vk);
            vk = key(COMPACT);
        }
    }

    function testOpaqueKeccakKeyComponents() public {
        bytes memory vk = key(COMPACT);
        for (uint256 i = 3; i < vk.length - 96; ++i) {
            vk[i] = 0xff;
        }
        instance(vk);
    }

    function testCodeReplacementAndDelegation() public {
        bytes memory p = wire(K384);
        bytes32 h = hash(p, key(K384));
        bytes memory vk = key(COMPACT);
        address other = address(0x1234);
        bytes memory evaluatorCode = air.code;
        vm.etch(other, evaluatorCode);
        vm.etch(air, hex"60015f5260205ff3");
        require(!verifier.verifyMergeProof(h, p));
        vm.expectRevert(VerifierCore.InvalidHelper.selector);
        new Verifier(air, vk);
        address[6] memory targets = rejectedCodeTargets(other);
        for (uint256 i; i < targets.length; ++i) {
            vm.expectRevert(VerifierCore.InvalidHelper.selector);
            new Verifier(targets[i], vk);
        }
        vm.etch(air, abi.encodePacked(hex"ef0100", other));
        require(!verifier.verifyMergeProof(h, p));
        vm.etch(air, evaluatorCode);
        require(verifier.verifyMergeProof(h, p), "restored evaluator accepted");
    }
}
