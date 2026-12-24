// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {V1Probe} from "./V1Benchmark.sol";
import {IQuorumVerifier} from "../../examples/IQuorumVerifier.sol";
import {ISlhDsaVerifier} from "../../examples/ISlhDsaVerifier.sol";
import {ILeanSphincsVerifier} from "../../examples/ILeanSphincsVerifier.sol";
import {DirectSlhQuorumErc8569Verifier} from "../../examples/DirectSlhQuorumErc8569Verifier.sol";
import {DirectLeanSphincsQuorumErc8569Verifier} from "../../examples/DirectLeanSphincsQuorumErc8569Verifier.sol";
import {DirectFalcon512Verifier} from "../../examples/direct-falcon512/DirectFalcon512Verifier.sol";
import {
    DirectFalcon512QuorumErc8569Verifier
} from "../../examples/direct-falcon512/DirectFalcon512QuorumErc8569Verifier.sol";
import {DirectMlDsa65Verifier} from "../../examples/direct-mldsa65/DirectMlDsa65Verifier.sol";
import {DirectMlDsa65QuorumErc8569Verifier} from "../../examples/direct-mldsa65/DirectMlDsa65QuorumErc8569Verifier.sol";
import {DirectCalendarShrincsVerifier} from "../../examples/DirectCalendarShrincsVerifier.sol";
import {DirectCalendarShrincsQuorumErc8569Verifier} from "../../examples/DirectCalendarShrincsQuorumErc8569Verifier.sol";
import {DirectLeanXmssVerifier} from "../../examples/direct-lean-xmss/DirectLeanXmssVerifier.sol";
import {
    DirectLeanXmssQuorumErc8569Verifier
} from "../../examples/direct-lean-xmss/DirectLeanXmssQuorumErc8569Verifier.sol";

/// @notice One test per `(scheme, signers)` slot, so each call is measured from a fresh state.
abstract contract DirectProbe is V1Probe {
    bytes32 internal constant ACTION_HASH = keccak256("example action hash");
    /// @dev 128-leaf Keccak-256 roster shared by the direct ERC-8569 adapters.
    bytes32[256] internal tree;

    struct Case {
        string scheme;
        uint256 n;
        address inner;
        address adapter;
        bytes32 root;
        bytes32 digest;
        bytes proof;
        string dossierExtra;
    }

    function _enroll(uint256 index, bytes memory key) internal {
        tree[128 + index] = keccak256(abi.encodePacked(bytes1(0), key));
    }

    function _seal() internal {
        for (uint256 i = 127; i > 0; --i) {
            tree[i] = keccak256(abi.encode(tree[2 * i], tree[2 * i + 1]));
        }
    }

    function _path(uint256 index) internal view returns (bytes memory path) {
        for (uint256 at = 128 + index; at > 1; at >>= 1) {
            path = abi.encodePacked(path, tree[at ^ 1]);
        }
    }

    function _policy(uint256 k) internal pure returns (uint256) {
        return (uint256(0x01000710) << 224) | (k << 160) | (uint256(1) << 96);
    }

    function _digest(string memory tag, uint256 k, bytes32 actionHash) internal view returns (bytes32) {
        return keccak256(abi.encode(keccak256(bytes(tag)), tree[1], _policy(k), actionHash));
    }

    function _measure(Case memory c) internal {
        _measure(c, false);
    }

    function _measure(Case memory c, bool synthetic) internal {
        uint256 policy = _policy(c.n);
        bool valid = IQuorumVerifier(c.adapter).verifyQuorum(c.root, c.digest, policy, c.proof);
        uint256 used = _lastGas();
        require(valid, "V1 probe: the verifier rejected the signed fixture");
        Priced memory priced =
            _price(used, abi.encodeCall(IQuorumVerifier.verifyQuorum, (c.root, c.digest, policy, c.proof)));
        if (!_fits(priced, c.scheme)) return;
        uint256 runtimeBytes = c.inner.code.length + c.adapter.code.length;
        string memory row = _rowFields(c.scheme, c.n, priced, c.adapter);
        if (synthetic) row = string.concat(row, ',"synthetic":true');
        _emitRow(row, string.concat('"runtime_bytes":', vm.toString(runtimeBytes), c.dossierExtra));
    }
}

/// @notice FIPS 205 `SLH-DSA-SHA2-128s` through the frozen `GlauxSlhVerifier` runtime and OpenSSL signatures.
contract DirectSlhGasProbe is DirectProbe {
    string private constant FIXTURES = "quorum/examples/direct-slh/fixtures/";
    address private constant INNER = address(0x5000);
    uint256 private constant SIGNATURE_BYTES = 7856;
    /// @dev actionHash and four public keys precede the signature groups for k = 1, 2, 3, 4.
    uint256 private constant SIGNATURES_OFFSET = 160;

    function testDirectSlhOne() public {
        _run(1);
    }

    function testDirectSlhTwo() public {
        _run(2);
    }

    function _run(uint256 k) private {
        vm.etch(INNER, vm.readFileBinary(string.concat(FIXTURES, "glaux-slh-verifier-runtime.bin")));
        require(INNER.code.length == 2058, "V1 probe: unexpected SLH verifier runtime");
        address adapter = address(new DirectSlhQuorumErc8569Verifier(ISlhDsaVerifier(INNER)));
        bytes memory fixture = vm.readFileBinary(string.concat(FIXTURES, "real-fips205-k4.bin"));
        require(fixture.length == SIGNATURES_OFFSET + 10 * SIGNATURE_BYTES, "V1 probe: unexpected SLH fixture");
        for (uint256 i; i < 4; ++i) {
            _enroll(i, _slice(fixture, 32 + i * 32, 32));
        }
        _seal();
        bytes32 actionHash = _word(fixture, 0);
        bytes memory proof = abi.encodePacked(actionHash);
        uint256 first = k * (k - 1) / 2;
        for (uint256 i; i < k; ++i) {
            bytes memory key = _slice(fixture, 32 + i * 32, 32);
            bytes memory signature =
                _slice(fixture, SIGNATURES_OFFSET + (first + i) * SIGNATURE_BYTES, SIGNATURE_BYTES);
            proof = abi.encodePacked(proof, uint8(i), key, _path(i), signature);
        }
        bytes32 digest = _digest("glaux.quorum.direct.action.v1", k, actionHash);
        _measure(Case("slh-dsa-sha2-128s", k, INNER, adapter, tree[1], digest, proof, ""));
    }
}

/// @notice `leanSPHINCS-160` through the pinned upstream verifier runtime and its real signatures.
contract DirectLeanSphincsGasProbe is DirectProbe {
    string private constant FIXTURES = "quorum/examples/direct-leansphincs/fixtures/";
    address private constant INNER = address(0x5000);
    bytes32 private constant RUNTIME_HASH = 0x12b26bd2b0a00635023513b0f2cabd403404ab5e955d99f9b0770e4ecd79d816;
    uint256 private constant SIGNATURE_BYTES = 6772;
    uint256 private constant MEMBERS = 12;
    uint256 private constant SIGNATURES_OFFSET = 32 + MEMBERS * 40;

    function testDirectLeanSphincsOne() public {
        _run(1);
    }

    function testDirectLeanSphincsTwo() public {
        _run(2);
    }

    function _run(uint256 k) private {
        bytes memory runtime = vm.readFileBinary(string.concat(FIXTURES, "leansphincs-verifier-runtime.bin"));
        require(keccak256(runtime) == RUNTIME_HASH, "V1 probe: unexpected leanSPHINCS verifier runtime");
        vm.etch(INNER, runtime);
        address adapter = address(new DirectLeanSphincsQuorumErc8569Verifier(ILeanSphincsVerifier(INNER)));
        bytes memory fixture = vm.readFileBinary(string.concat(FIXTURES, "real-leansphincs-k9.bin"));
        require(fixture.length == SIGNATURES_OFFSET + 16 * SIGNATURE_BYTES, "V1 probe: unexpected lean fixture");
        require(_word(fixture, 0) == ACTION_HASH, "V1 probe: unexpected lean action hash");
        for (uint256 i; i < MEMBERS; ++i) {
            _enroll(i, _slice(fixture, 32 + i * 40, 40));
        }
        _seal();
        bytes memory proof = abi.encodePacked(ACTION_HASH);
        // Signature groups are stored for k = 1, 2, 4, 9. The groups measured here, 1 and 2, start at k - 1.
        for (uint256 i; i < k; ++i) {
            bytes memory key = _slice(fixture, 32 + i * 40, 40);
            bytes memory signature =
                _slice(fixture, SIGNATURES_OFFSET + (k - 1 + i) * SIGNATURE_BYTES, SIGNATURE_BYTES);
            proof = abi.encodePacked(proof, uint8(i), key, _path(i), signature);
        }
        bytes32 digest = _digest("glaux.quorum.direct.leansphincs.action.v1", k, ACTION_HASH);
        _measure(Case("leansphincs-160", k, INNER, adapter, tree[1], digest, proof, ""));
    }
}

/// @notice `Falcon-512` with the committed Round-3 reference vectors. Needs `bench stage` first, see README.md.
contract DirectFalconGasProbe is DirectProbe {
    string private constant STAGED = "quorum/out-osaka/v1-bench-fixtures/falcon-512-real-quorum-vectors.txt";
    uint256 private constant MEMBERS = 3;
    uint256 private constant QUORUM_SIGNATURES = 9;
    uint256 private constant PK_BYTES = 897;
    uint256 private constant SIG_BYTES = 666;

    function testDirectFalconOne() public {
        _run(1);
    }

    function testDirectFalconTwo() public {
        _run(2);
    }

    function _run(uint256 k) private {
        require(vm.exists(STAGED), "V1 probe: missing Falcon-512 vectors, run quorum/benchmarks/v1/bench stage");
        DirectFalcon512Verifier inner = new DirectFalcon512Verifier();
        address adapter = address(new DirectFalcon512QuorumErc8569Verifier(inner));
        string[] memory vectors = vm.split(vm.readFile(STAGED), "\n");
        require(vectors.length >= MEMBERS + QUORUM_SIGNATURES, "V1 probe: unexpected Falcon-512 vectors");
        bytes[MEMBERS] memory keys;
        for (uint256 i; i < MEMBERS; ++i) {
            keys[i] = vm.parseBytes(string.concat("0x", vectors[i]));
            require(keys[i].length == PK_BYTES && keys[i][0] == 0x09, "V1 probe: unexpected Falcon-512 public key");
            for (uint256 j; j < i; ++j) {
                require(keccak256(keys[i]) != keccak256(keys[j]), "V1 probe: duplicate Falcon-512 key");
            }
            _enroll(i, keys[i]);
        }
        _seal();
        bytes32 digest = _digest("glaux.quorum.direct.falcon512.action.v1", k, ACTION_HASH);
        bytes memory proof = abi.encodePacked(ACTION_HASH);
        for (uint256 i; i < k; ++i) {
            bytes memory sig = _signature(vectors, digest, i);
            proof = bytes.concat(proof, abi.encodePacked(uint8(i), keys[i], _path(i), sig));
        }
        _measure(Case("falcon-512", k, address(inner), adapter, tree[1], digest, proof, ""));
    }

    function _signature(string[] memory vectors, bytes32 digest, uint256 member)
        private
        pure
        returns (bytes memory sig)
    {
        for (uint256 i; i < QUORUM_SIGNATURES; ++i) {
            string[] memory fields = vm.split(vectors[MEMBERS + i], " ");
            require(fields.length == 3, "V1 probe: unexpected Falcon-512 vector row");
            uint256 rowMember = vm.parseUint(fields[0]);
            bytes memory message = vm.parseBytes(fields[1]);
            bytes memory candidate = vm.parseBytes(fields[2]);
            require(
                rowMember < MEMBERS && message.length == 32 && candidate.length == SIG_BYTES,
                "V1 probe: invalid Falcon-512 vector"
            );
            if (rowMember == member && bytes32(message) == digest) {
                require(sig.length == 0, "V1 probe: duplicate Falcon-512 vector");
                sig = candidate;
            }
        }
        require(sig.length == SIG_BYTES, "V1 probe: missing Falcon-512 signature");
    }
}

/// @notice FIPS 204 `ML-DSA-65` with the committed OpenSSL signatures.
contract DirectMlDsaGasProbe is DirectProbe {
    uint256 private constant PK_BYTES = 1952;
    uint256 private constant SIG_BYTES = 3309;

    function testDirectMlDsaOne() public {
        _run(1);
    }

    function testDirectMlDsaTwo() public {
        _run(2);
    }

    function _run(uint256 k) private {
        DirectMlDsa65Verifier inner = new DirectMlDsa65Verifier();
        address adapter = address(new DirectMlDsa65QuorumErc8569Verifier(inner));
        // actionHash || pk[3] || sig(k=1, member 0) || sig(k=2, member 0) || sig(k=2, member 2)
        bytes memory fixture = vm.readFileBinary("quorum/examples/direct-mldsa65/fixtures/quorum-2of3.bin");
        require(fixture.length == 32 + 3 * PK_BYTES + 3 * SIG_BYTES, "V1 probe: unexpected ML-DSA fixture");
        require(_word(fixture, 0) == ACTION_HASH, "V1 probe: unexpected ML-DSA action hash");
        for (uint256 i; i < 3; ++i) {
            _enroll(i, _slice(fixture, 32 + i * PK_BYTES, PK_BYTES));
        }
        _seal();
        bytes memory records =
            k == 1 ? _record(fixture, 0, 0) : bytes.concat(_record(fixture, 0, 1), _record(fixture, 2, 2));
        bytes32 digest = _digest("glaux.quorum.direct.mldsa65.action.v1", k, ACTION_HASH);
        bytes memory proof = abi.encodePacked(ACTION_HASH, records);
        _measure(Case("ml-dsa-65", k, address(inner), adapter, tree[1], digest, proof, ""));
    }

    function _record(bytes memory fixture, uint256 member, uint256 signature) private view returns (bytes memory) {
        return abi.encodePacked(
            uint8(member),
            _slice(fixture, 32 + member * PK_BYTES, PK_BYTES),
            _path(member),
            _slice(fixture, 32 + 3 * PK_BYTES + signature * SIG_BYTES, SIG_BYTES)
        );
    }
}

/// @notice Calendar-SHRINCS fast path. Needs `bench stage` first, see README.md.
contract DirectCalendarGasProbe is DirectProbe {
    string private constant STAGED = "quorum/out-osaka/v1-bench-fixtures/calendar-shrincs-fixtures.json";

    function testDirectCalendarOne() public {
        _run(1, ".singleFast");
    }

    function testDirectCalendarTwo() public {
        _run(2, ".twoFast");
    }

    function _run(uint256 k, string memory vector) private {
        require(vm.exists(STAGED), "V1 probe: missing Calendar fixtures, run quorum/benchmarks/v1/bench stage");
        DirectCalendarShrincsVerifier inner = new DirectCalendarShrincsVerifier();
        address adapter = address(new DirectCalendarShrincsQuorumErc8569Verifier(inner));
        string memory json = vm.readFile(STAGED);
        bytes32 root = vm.parseJsonBytes32(json, string.concat(vector, ".root"));
        bytes32 digest = vm.parseJsonBytes32(json, string.concat(vector, ".digest"));
        bytes memory proof = vm.parseJsonBytes(json, string.concat(vector, ".proof"));
        _measure(Case("calendar-shrincs", k, address(inner), adapter, root, digest, proof, ',"signing_path":"fast"'));
    }
}

/// @notice leanXMSS `H = 32` with the committed 2-of-3 signatures. Needs `bench stage` first, see README.md.
contract DirectLeanXmssGasProbe is DirectProbe {
    string private constant STAGED = "quorum/out-osaka/v1-bench-fixtures/lean-xmss-quorum-2of3.bin";
    bytes32 private constant FIXTURE_HASH = 0x259af9ed70c4d094510fbc6bd30ddbac9051f29396ef479046cca350a54e26c6;
    uint256 private constant PK_BYTES = 56;
    uint256 private constant SIG_BYTES = 2524;

    function testDirectLeanXmssOne() public {
        _run(1);
    }

    function testDirectLeanXmssTwo() public {
        _run(2);
    }

    function _run(uint256 k) private {
        require(vm.exists(STAGED), "V1 probe: missing leanXMSS fixture, run quorum/benchmarks/v1/bench stage");
        DirectLeanXmssVerifier inner = new DirectLeanXmssVerifier();
        address adapter = address(new DirectLeanXmssQuorumErc8569Verifier(inner));
        bytes memory fixture = vm.readFileBinary(STAGED);
        require(keccak256(fixture) == FIXTURE_HASH, "V1 probe: unexpected leanXMSS fixture");
        require(_word(fixture, 0) == ACTION_HASH, "V1 probe: unexpected leanXMSS action hash");
        for (uint256 i; i < 3; ++i) {
            _enroll(i, _slice(fixture, 64 + i * PK_BYTES, PK_BYTES));
        }
        _seal();
        require(tree[1] == _word(fixture, 32), "V1 probe: leanXMSS roster root mismatch");
        bytes memory records = k == 1
            ? _record(fixture, 0, 232)
            : bytes.concat(_record(fixture, 0, 2756), _record(fixture, 2, 5280));
        bytes32 digest = _digest("glaux.quorum.direct.leanxmss.action.v1", k, ACTION_HASH);
        bytes memory proof = abi.encodePacked(ACTION_HASH, records);
        _measure(Case("lean-xmss-poseidon2", k, address(inner), adapter, tree[1], digest, proof, ""));
    }

    function _record(bytes memory fixture, uint256 member, uint256 signatureAt) private view returns (bytes memory) {
        return abi.encodePacked(
            uint8(member),
            _slice(fixture, 64 + member * PK_BYTES, PK_BYTES),
            _path(member),
            _slice(fixture, signatureAt, SIG_BYTES)
        );
    }
}
