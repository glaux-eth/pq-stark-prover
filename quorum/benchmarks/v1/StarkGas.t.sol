// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {V1Probe} from "./V1Benchmark.sol";
import {IQuorumVerifier} from "../../examples/IQuorumVerifier.sol";
import {QuorumSingleL2AirEval} from "../../contracts/src/generated/QuorumSingleL2AirEval.sol";
import {QuorumSingleL2RecursiveVerifier} from "../../contracts/src/QuorumSingleL2RecursiveVerifier.sol";
import {SingleL2Erc8569Adapter} from "../../examples/single-l2-erc8569/SingleL2Erc8569Adapter.sol";
import {LeanSphincsL2AirEval} from "../../examples/leansphincs-stark-l2/LeanSphincsL2AirEval.sol";
import {LeanSphincsL2Verifier} from "../../examples/leansphincs-stark-l2/LeanSphincsL2Verifier.sol";
import {LeanSphincsStarkErc8569Adapter} from "../../examples/leansphincs-stark-l2/LeanSphincsStarkErc8569Adapter.sol";
import {Falcon512L2AirEval} from "../../examples/falcon512-stark-l2/Falcon512L2AirEval.sol";
import {Falcon512L2Verifier} from "../../examples/falcon512-stark-l2/Falcon512L2Verifier.sol";
import {Falcon512StarkErc8569Adapter} from "../../examples/falcon512-stark-l2/Falcon512StarkErc8569Adapter.sol";
import {MlDsa65L2AirEval} from "../../examples/mldsa65-stark-l2/MlDsa65L2AirEval.sol";
import {MlDsa65L2Verifier} from "../../examples/mldsa65-stark-l2/MlDsa65L2Verifier.sol";
import {MlDsa65StarkErc8569Adapter} from "../../examples/mldsa65-stark-l2/MlDsa65StarkErc8569Adapter.sol";
import {CalendarShrincsL2AirEval} from "../../examples/calendar-shrincs-stark-l2/CalendarShrincsL2AirEval.sol";
import {CalendarShrincsL2Verifier} from "../../examples/calendar-shrincs-stark-l2/CalendarShrincsL2Verifier.sol";
import {
    CalendarShrincsStarkErc8569Adapter
} from "../../examples/calendar-shrincs-stark-l2/CalendarShrincsStarkErc8569Adapter.sol";
import {LeanXmssL2AirEval} from "../../examples/lean-xmss-stark-l2/LeanXmssL2AirEval.sol";
import {LeanXmssL2Verifier} from "../../examples/lean-xmss-stark-l2/LeanXmssL2Verifier.sol";
import {LeanXmssStarkErc8569Adapter} from "../../examples/lean-xmss-stark-l2/LeanXmssStarkErc8569Adapter.sol";
import {MergeTreeL2AirEval} from "../../examples/merge-tree-l2/MergeTreeL2AirEval.sol";
import {MergeTreeL2Verifier} from "../../examples/merge-tree-l2/MergeTreeL2Verifier.sol";

/// @notice Rows and exact-point capacity models for the committed L2 proofs.
/// @dev A row exists only for the signer count a committed proof really holds. Nothing is extrapolated: every model
///      covers exactly the measured count. The capacity schema has two verifier labels, so every single-statement
///      verifier is filed under `fp4-single-statement-l2`. The `model_id` names the real field (`fp4` or `ext3`).
abstract contract StarkProbe is V1Probe {
    string internal constant VECTORS = "quorum/vectors/quorum/";
    string internal constant SINGLE_L2 = "fp4-single-statement-l2";

    struct Case {
        string scheme;
        uint256 n;
        string modelId;
        /// @dev Documented classical Johnson figure for the verifier, or empty where the repository states none.
        string soundnessField;
        string signingPathField;
        address evaluator;
        address verifier;
        address adapter;
        bytes32 root;
        bytes32 digest;
        uint256 policy;
        bytes proof;
    }

    function _proofFile(string memory name) internal view returns (bytes memory) {
        return vm.readFileBinary(string.concat(VECTORS, name));
    }

    function _measure(Case memory c) internal {
        Priced memory priced = _call(c);
        if (!_fits(priced, c.scheme)) return;
        _emitStarkRow(c, priced);
        _emitModel(c, priced);
    }

    /// @dev For a proof whose signer count is not a campaign sweep count.
    function _measureModelOnly(Case memory c) internal {
        Priced memory priced = _call(c);
        if (!_fits(priced, c.scheme)) return;
        _emitModel(c, priced);
    }

    function _call(Case memory c) private view returns (Priced memory) {
        bool valid = IQuorumVerifier(c.adapter).verifyQuorum(c.root, c.digest, c.policy, c.proof);
        uint256 used = _lastGas();
        require(valid, "V1 probe: the verifier rejected the committed proof");
        return _price(used, abi.encodeCall(IQuorumVerifier.verifyQuorum, (c.root, c.digest, c.policy, c.proof)));
    }

    function _emitStarkRow(Case memory c, Priced memory priced) private {
        string memory row = string.concat(
            _rowFields(c.scheme, c.n, priced, c.adapter), ',"verifier":"', SINGLE_L2, '","model_id":"', c.modelId, '"'
        );
        uint256 runtimeBytes = c.evaluator.code.length + c.verifier.code.length + c.adapter.code.length;
        string memory sizes = string.concat(
            '"runtime_bytes":', vm.toString(runtimeBytes), ',"proof_bytes":', vm.toString(c.proof.length)
        );
        _emitRow(
            row,
            string.concat(sizes, c.soundnessField, ',"signature_verification":"in_proof"', c.signingPathField)
        );
    }

    function _emitModel(Case memory c, Priced memory priced) private {
        string memory count = vm.toString(c.n);
        string memory head = string.concat('{"id":"', c.modelId, '","scheme":"', c.scheme, '","verifier":"');
        string memory domain = string.concat(
            SINGLE_L2, '","payload_mode":"root_commitment","min_n":', count, ',"max_n":', count, ',"supported_n":['
        );
        string memory proof = string.concat(count, '],"fixed_proof_bytes":', vm.toString(c.proof.length));
        string memory overhead = string.concat(
            ',"fixed_calldata_overhead_bytes":', vm.toString(priced.calldataBytes - c.proof.length)
        );
        string memory zeros = string.concat(',"fixed_zero_bytes":', vm.toString(priced.zeroBytes));
        string memory gas = string.concat(
            ',"per_tx_header_bytes":0,"per_tx_zero_bytes":0,"fixed_exec_gas":',
            vm.toString(priced.execGas),
            ',"per_tx_exec_gas":0}'
        );
        string memory front = string.concat(head, domain, proof);
        string memory back = string.concat(overhead, zeros, gas);
        emit log_string(string.concat('V1_BENCHMARK {"model":', front, back, "}"));
    }
}

/// @notice One real `SLH-DSA` approval with repeated inactive padding, 129.20 bits.
contract StarkSlhGasProbe is StarkProbe {
    function testStarkSlh() public {
        address evaluator = _deploy("QuorumSingleL2AirEval", "");
        address verifier = _deploy("QuorumSingleL2RecursiveVerifier", abi.encode(evaluator));
        address adapter = address(new SingleL2Erc8569Adapter(verifier));
        bytes memory proof = _proofFile("fp4-single-l2-c16-test.bin");
        bytes32 root = keccak256(abi.encodePacked(_word(proof, 0), bytes16(_word(proof, 32))));
        uint256 policy = uint256(_word(proof, 80));
        require(((policy >> 160) & type(uint32).max) == 1, "V1 probe: unexpected SLH threshold");
        _measure(
            Case({
                scheme: "slh-dsa-sha2-128s",
                n: 1,
                modelId: "slh-fp4-c16",
                soundnessField: ',"soundness_bits":129.20',
                signingPathField: "",
                evaluator: evaluator,
                verifier: verifier,
                adapter: adapter,
                root: root,
                digest: _word(proof, 48),
                policy: policy,
                proof: proof
            })
        );
    }
}

/// @notice One active `leanSPHINCS-160` signature with repeated inactive witnesses, transparent `Fp3`.
contract StarkLeanSphincsGasProbe is StarkProbe {
    function testStarkLeanSphincs() public {
        address evaluator = _deploy("LeanSphincsL2AirEval", "");
        LeanSphincsL2Verifier verifier = LeanSphincsL2Verifier(_deploy("LeanSphincsL2Verifier", abi.encode(evaluator)));
        address adapter = address(new LeanSphincsStarkErc8569Adapter(verifier));
        bytes memory proof = _proofFile("leansphincs-l2-c16.bin");
        require(uint8(proof[34]) == 1, "V1 probe: unexpected leanSPHINCS signer count");
        _measure(
            Case({
                scheme: "leansphincs-160",
                n: 1,
                modelId: "leansphincs-ext3-c16",
                soundnessField: ',"soundness_bits":101.815091603348',
                signingPathField: "",
                evaluator: evaluator,
                verifier: address(verifier),
                adapter: adapter,
                root: _word(proof, 35),
                digest: _word(proof, 67),
                policy: uint256(_word(proof, 99)),
                proof: proof
            })
        );
    }
}

/// @notice One Round-3 KAT approval with inactive padding, 129.20 bits.
contract StarkFalconGasProbe is StarkProbe {
    function testStarkFalcon() public {
        address evaluator = _deploy("Falcon512L2AirEval", "");
        address verifier = _deploy("Falcon512L2Verifier", abi.encode(evaluator));
        address adapter = address(new Falcon512StarkErc8569Adapter(verifier));
        bytes memory proof = _proofFile("falcon512-l2-c16.bin");
        bytes32 root = keccak256(_slice(proof, 0, 48));
        _measure(
            Case({
                scheme: "falcon-512",
                n: 1,
                modelId: "falcon512-fp4-c16",
                soundnessField: ',"soundness_bits":129.20',
                signingPathField: "",
                evaluator: evaluator,
                verifier: verifier,
                adapter: adapter,
                root: root,
                digest: 0x9a94aee6153e8efd9fded1ed26f81d6ac1f9dfaa6a316bf10ce5b695ee8cff2e,
                policy: (uint256(0x01000710) << 224) | (uint256(1) << 160) | (uint256(1) << 96),
                proof: proof
            })
        );
    }
}

/// @notice The committed `ML-DSA-65` proof holds four signers. Four is not a campaign sweep count, so this emits a
///         model for that point only and never a row.
contract StarkMlDsaGasProbe is StarkProbe {
    function testStarkMlDsa() public {
        address evaluator = _deploy("MlDsa65L2AirEval", "");
        MlDsa65L2Verifier verifier = MlDsa65L2Verifier(_deploy("MlDsa65L2Verifier", abi.encode(evaluator)));
        address adapter = address(new MlDsa65StarkErc8569Adapter(verifier));
        bytes memory proof = _proofFile("mldsa65-l2-c16.bin");
        require(uint8(proof[34]) == 4, "V1 probe: unexpected ML-DSA signer count");
        bytes32 root = _word(proof, 35);
        uint256 policy = uint256(_word(proof, 131));
        bytes32 digest = verifier.actionDigestFor(root, policy, _word(proof, 67), _word(proof, 99));
        _measureModelOnly(
            Case({
                scheme: "ml-dsa-65",
                n: 4,
                modelId: "mldsa65-ext3-c16",
                soundnessField: "",
                signingPathField: "",
                evaluator: evaluator,
                verifier: address(verifier),
                adapter: adapter,
                root: root,
                digest: digest,
                policy: policy,
                proof: proof
            })
        );
    }
}

/// @notice Two Calendar-SHRINCS signers, one on each signing path, transparent `Fp3`.
contract StarkCalendarGasProbe is StarkProbe {
    function testStarkCalendar() public {
        address evaluator = _deploy("CalendarShrincsL2AirEval", "");
        CalendarShrincsL2Verifier verifier = CalendarShrincsL2Verifier(
            _deploy(
                "CalendarShrincsL2Verifier",
                abi.encode(
                    evaluator,
                    keccak256("calendar-shrincs.c16.example.domain"),
                    _proofFile("calendar-shrincs-l2-c16.vk")
                )
            )
        );
        address adapter = address(new CalendarShrincsStarkErc8569Adapter(verifier));
        bytes memory proof = _proofFile("calendar-shrincs-l2-c16.bin");
        require(uint8(proof[241]) == 1 && uint8(proof[242]) == 2, "V1 probe: unexpected Calendar signing paths");
        _measure(
            Case({
                scheme: "calendar-shrincs",
                n: 2,
                modelId: "calendar-shrincs-ext3-c16",
                soundnessField: "",
                signingPathField: ',"signing_path":"mixed"',
                evaluator: evaluator,
                verifier: address(verifier),
                adapter: adapter,
                root: _root(proof),
                digest: keccak256("calendar-shrincs.c16.example.action"),
                policy: 2,
                proof: proof
            })
        );
    }

    /// @dev The same roster commitment as CalendarShrincsL2Verifier.t.sol.
    function _root(bytes memory proof) private pure returns (bytes32) {
        bytes32 a = keccak256(
            abi.encodePacked("glaux.calendar-shrincs.key.v1", _word(proof, 161), bytes8(_word(proof, 193)))
        );
        bytes32 b = keccak256(
            abi.encodePacked("glaux.calendar-shrincs.key.v1", _word(proof, 201), bytes8(_word(proof, 233)))
        );
        return keccak256(abi.encodePacked("glaux.calendar-shrincs.roster.v1", hex"0502", a, b));
    }
}

/// @notice Sixteen distinct leanXMSS signers, transparent `Fp4`, 129.82 bits.
contract StarkLeanXmssGasProbe is StarkProbe {
    function testStarkLeanXmss() public {
        address evaluator = _deploy("LeanXmssL2AirEval", "");
        address verifier = _deploy("LeanXmssL2Verifier", abi.encode(evaluator));
        address adapter = address(new LeanXmssStarkErc8569Adapter(verifier));
        bytes memory proof = _proofFile("lean-xmss-l2-c16.bin");
        _measure(
            Case({
                scheme: "lean-xmss-poseidon2",
                n: 16,
                modelId: "lean-xmss-fp4-c16",
                soundnessField: ',"soundness_bits":129.82',
                signingPathField: "",
                evaluator: evaluator,
                verifier: verifier,
                adapter: adapter,
                root: _rosterRoot(proof),
                digest: keccak256("glaux.quorum.leanxmss.l2.c16.action.v1"),
                policy: (uint256(0x01000710) << 224) | (uint256(16) << 160) | (uint256(1) << 96),
                proof: proof
            })
        );
    }

    /// @dev Walks the first record's seven siblings, as LeanXmssL2Verifier.t.sol does.
    function _rosterRoot(bytes memory wire) private pure returns (bytes32 node) {
        uint256 index = uint8(wire[0]);
        node = keccak256(abi.encodePacked(bytes1(0x00), _slice(wire, 1, 56)));
        for (uint256 height; height < 7; ++height) {
            bytes32 sibling = _word(wire, 57 + height * 32);
            node = (index & 1) == 0
                ? keccak256(abi.encodePacked(node, sibling))
                : keccak256(abi.encodePacked(sibling, node));
            index >>= 1;
        }
    }
}

/// @notice The committed merge-tree proof covers SYNTHETIC records and verifies NO signature.
/// @dev With `V1_BENCHMARK_SYNTHETIC=1` the probe verifies the fixture.
///      A synthetic row and model require a matching campaign scheme and an unused slot.
contract StarkMergeTreeGasProbe is V1Probe {
    function testStarkMergeTreeSynthetic() public {
        if (!_syntheticEnabled()) return;
        bytes memory vk = vm.readFileBinary("quorum/vectors/quorum/merge-compact-c16-k320.vk");
        bytes memory proof = vm.readFileBinary("quorum/vectors/quorum/merge-compact-c16-k320.bin");
        address evaluator = _deploy("MergeTreeL2AirEval", "");
        MergeTreeL2Verifier verifier = MergeTreeL2Verifier(_deploy("MergeTreeL2Verifier", abi.encode(evaluator, vk)));
        bytes32 h = keccak256(
            abi.encodePacked(
                keccak256("glaux.quorum.merge.l2.v1"), _slice(proof, 0, 273), _slice(vk, vk.length - 96, 96)
            )
        );
        bool valid = verifier.verifyMergeProof(h, proof);
        uint256 used = _lastGas();
        require(valid, "V1 probe: the verifier rejected the committed merge proof");
        uint256 scheme = uint32(bytes4(_word(proof, 112)));
        require(uint32(bytes4(_word(proof, 116))) == 16, "V1 probe: unexpected merge signer count");
        if (scheme < 1 || scheme > 6) {
            emit log_string("note: the synthetic merge-tree fixture has no campaign scheme");
            return;
        }
        // Scheme 6 already has a real row at sixteen signers.
        if (scheme == 6) {
            emit log_string("note: no free campaign slot for the synthetic merge-tree row");
            return;
        }
        Priced memory priced = _price(used, abi.encodeCall(verifier.verifyMergeProof, (h, proof)));
        if (!_fits(priced, "merge-tree")) return;
        _emitSynthetic(_schemeName(scheme), priced, address(verifier), evaluator, proof.length);
    }

    function _schemeName(uint256 id) private pure returns (string memory) {
        if (id == 1) return "slh-dsa-sha2-128s";
        if (id == 2) return "leansphincs-160";
        if (id == 3) return "falcon-512";
        if (id == 4) return "ml-dsa-65";
        return "calendar-shrincs";
    }

    function _emitSynthetic(
        string memory scheme,
        Priced memory priced,
        address verifier,
        address evaluator,
        uint256 proofBytes
    ) private {
        string memory row = string.concat(
            _rowFields(scheme, 16, priced, verifier),
            ',"verifier":"merge-tree-l2","model_id":"merge-compact-c16-k320","synthetic":true'
        );
        string memory sizes = string.concat(
            '"runtime_bytes":',
            vm.toString(verifier.code.length + evaluator.code.length),
            ',"proof_bytes":',
            vm.toString(proofBytes)
        );
        _emitRow(row, sizes);
        _emitSyntheticModel(scheme, priced, proofBytes);
    }

    function _emitSyntheticModel(string memory scheme, Priced memory priced, uint256 proofBytes) private {
        string memory head = string.concat('{"id":"merge-compact-c16-k320","scheme":"', scheme);
        string memory domain = '","verifier":"merge-tree-l2","payload_mode":"root_commitment","synthetic":true';
        string memory counts = ',"min_n":16,"max_n":16,"supported_n":[16]';
        string memory size = string.concat(',"fixed_proof_bytes":', vm.toString(proofBytes));
        string memory overhead =
            string.concat(',"fixed_calldata_overhead_bytes":', vm.toString(priced.calldataBytes - proofBytes));
        string memory zeros = string.concat(',"fixed_zero_bytes":', vm.toString(priced.zeroBytes));
        string memory gas = string.concat(
            ',"per_tx_header_bytes":0,"per_tx_zero_bytes":0,"fixed_exec_gas":',
            vm.toString(priced.execGas),
            ',"per_tx_exec_gas":0}'
        );
        string memory front = string.concat(head, domain, counts, size);
        string memory back = string.concat(overhead, zeros, gas);
        emit log_string(string.concat('V1_BENCHMARK {"model":', front, back, "}"));
    }
}
