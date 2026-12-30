// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {rejectedCodeTargets} from "examples/CodePrefixFixtures.sol";
import {DirectCalendarShrincsVerifier} from "examples/DirectCalendarShrincsVerifier.sol";
import {DirectCalendarShrincsQuorumErc8569Verifier} from "examples/DirectCalendarShrincsQuorumErc8569Verifier.sol";
import {IERC165, IQuorumVerifier} from "examples/IQuorumVerifier.sol";

interface CalendarVm {
    function etch(address target, bytes calldata code) external;
    function expectRevert(bytes4 selector) external;
    function getEvmVersion() external pure returns (string memory);
    function lastCallGas() external view returns (uint64, uint64, uint64, int64, uint64);
    function readFile(string calldata path) external view returns (string memory);
    function parseJsonBytes(string calldata json, string calldata key) external pure returns (bytes memory);
    function parseJsonBytes32(string calldata json, string calldata key) external pure returns (bytes32);
}

abstract contract CalendarFixtures {
    CalendarVm internal constant vm = CalendarVm(address(uint160(uint256(keccak256("hevm cheat code")))));
    string internal constant FIXTURES = "../../target/calendar-shrincs-fixtures.json";
    uint256 internal constant EIP7825_CAP = 16_777_216;

    event log_named_string(string key, string value);
    event log_named_uint(string key, uint256 val);

    struct DirectVector {
        bytes key;
        bytes32 digest;
        bytes envelope;
    }

    struct QuorumVector {
        bytes32 root;
        bytes32 digest;
        bytes proof;
    }

    function _direct(string memory name) internal view returns (DirectVector memory) {
        string memory json = vm.readFile(FIXTURES);
        return DirectVector({
            key: vm.parseJsonBytes(json, string.concat(name, ".key")),
            digest: vm.parseJsonBytes32(json, string.concat(name, ".digest")),
            envelope: vm.parseJsonBytes(json, string.concat(name, ".envelope"))
        });
    }

    function _quorum(string memory name) internal view returns (QuorumVector memory) {
        string memory json = vm.readFile(FIXTURES);
        return QuorumVector({
            root: vm.parseJsonBytes32(json, string.concat(name, ".root")),
            digest: vm.parseJsonBytes32(json, string.concat(name, ".digest")),
            proof: vm.parseJsonBytes(json, string.concat(name, ".proof"))
        });
    }

    /// @dev The preceding STATICCALL measures execution only. Price its full ABI input as a direct transaction.
    function _report(string memory name, bytes memory input) internal {
        (, uint64 execution,,,) = vm.lastCallGas();
        uint256 tokens = input.length;
        for (uint256 i; i < input.length; ++i) {
            if (input[i] != 0) tokens += 3;
        }
        uint256 standard = execution + 4 * tokens;
        uint256 floorGas = 10 * tokens;
        uint256 txGas = 21_000 + (standard > floorGas ? standard : floorGas);
        emit log_named_string("fork", vm.getEvmVersion());
        emit log_named_uint(string.concat(name, " execution gas"), execution);
        emit log_named_uint(string.concat(name, " calldata bytes"), input.length);
        emit log_named_uint(string.concat(name, " EIP-7623 tokens"), tokens);
        emit log_named_uint(string.concat(name, " EIP-7623 transaction gas"), txGas);
        require(txGas <= EIP7825_CAP, "EIP-7825 cap");
    }

    function _slice(bytes memory input, uint256 start, uint256 end) internal pure returns (bytes memory result) {
        require(start <= end && end <= input.length, "fixture slice");
        result = new bytes(end - start);
        assembly ("memory-safe") {
            mcopy(add(result, 32), add(add(input, 32), start), mload(result))
        }
    }

    function _flip(bytes memory data, uint256 at) internal pure {
        data[at] ^= bytes1(0x01);
    }
}

contract DirectCalendarShrincsVerifierTest is CalendarFixtures {
    DirectCalendarShrincsVerifier private verifier;

    function setUp() public {
        verifier = new DirectCalendarShrincsVerifier();
    }

    function testRawFastGas() public {
        _measure(_direct(".rawFast"), "standalone fast");
    }

    function testRawFallbackGas() public {
        _measure(_direct(".rawFallback"), "standalone fallback");
    }

    function testRejectsWrongDigitSumWithMatchingChains() public view {
        require(!_verify(_direct(".wrongSum")), "accepted wrong WOTS+C sum");
    }

    function testRejectsBitFlipsAndWrongMessage() public view {
        DirectVector memory fast = _direct(".rawFast");
        DirectVector memory fallbackSig = _direct(".rawFallback");
        require(!verifier.verify(fast.key, fast.digest ^ bytes32(uint256(1)), fast.envelope), "fast digest");
        require(
            !verifier.verify(fallbackSig.key, fallbackSig.digest ^ bytes32(uint256(1)), fallbackSig.envelope),
            "fallback digest"
        );
        _flip(fast.envelope, 17);
        _flip(fallbackSig.envelope, 82);
        require(!_verify(fast), "fast chain");
        require(!_verify(fallbackSig), "fallback FORS opening");
    }

    function testRejectsFastBoundsAndPadding() public view {
        DirectVector memory v = _direct(".rawFast");
        v.envelope[2] = 0x20;
        require(!_verify(v), "epoch");
        v.envelope[2] = 0x1f;
        v.envelope[4] = 0x08;
        require(!_verify(v), "replica");
        v.envelope[4] = 0x07;
        v.envelope[5] = 0x80;
        require(!_verify(v), "leaf");
        v.envelope[5] = 0x7f;
        _flip(v.envelope, 12);
        require(!_verify(v), "padding");
    }

    function testRejectsTagsModesAndLengths() public view {
        DirectVector memory v = _direct(".rawFast");
        _flip(v.envelope, 1);
        require(!_verify(v), "fast inner tag");
        v = _direct(".rawFallback");
        _flip(v.envelope, 1);
        require(!_verify(v), "fallback inner tag");
        _flip(v.envelope, 1);
        v.envelope[0] = 0x03;
        require(!_verify(v), "outer mode");
        v.envelope[0] = 0x02;
        require(!verifier.verify(v.key, v.digest, ""), "empty envelope");
        require(!verifier.verify(v.key, v.digest, _slice(v.envelope, 0, v.envelope.length - 1)), "short envelope");
        require(!verifier.verify(v.key, v.digest, bytes.concat(v.envelope, hex"00")), "long envelope");
    }

    function testRejectsZeroKeyHalvesAndWrongMaster() public view {
        DirectVector memory v = _direct(".rawFast");
        bytes memory seed = _slice(v.key, 0, 20);
        bytes memory master = _slice(v.key, 20, 40);
        require(!verifier.verify(bytes.concat(new bytes(20), master), v.digest, v.envelope), "zero seed");
        require(!verifier.verify(bytes.concat(seed, new bytes(20)), v.digest, v.envelope), "zero master");
        _flip(v.key, 39);
        require(!_verify(v), "fast master binding");
        v = _direct(".rawFallback");
        _flip(v.key, 39);
        require(!_verify(v), "fallback master binding");
    }

    function testRejectsZeroFallbackCalendarRoot() public view {
        DirectVector memory v = _direct(".rawFallback");
        for (uint256 i = 42; i < 62; ++i) {
            v.envelope[i] = 0;
        }
        // Recompute the master so the zero calendar root reaches the root check.
        bytes20 keyHash = bytes20(keccak256(_slice(v.envelope, 2, 42)));
        bytes20 master = bytes20(keccak256(abi.encodePacked("CALSHRINCS:MASTER:v1", bytes20(0), keyHash)));
        v.key = bytes.concat(_slice(v.key, 0, 20), master);
        require(!_verify(v), "zero calendar root");
    }

    function testRejectsZeroFallbackPkHalves() public view {
        DirectVector memory v = _direct(".rawFallback");
        for (uint256 i = 2; i < 22; ++i) {
            v.envelope[i] = 0;
        }
        bytes20 keyHash = bytes20(keccak256(_slice(v.envelope, 2, 42)));
        bytes20 calRoot = bytes20(_slice(v.envelope, 42, 62));
        bytes20 master = bytes20(keccak256(abi.encodePacked("CALSHRINCS:MASTER:v1", calRoot, keyHash)));
        v.key = bytes.concat(_slice(v.key, 0, 20), master);
        require(!_verify(v), "zero fallback seed");

        v = _direct(".rawFallback");
        for (uint256 i = 22; i < 42; ++i) {
            v.envelope[i] = 0;
        }
        keyHash = bytes20(keccak256(_slice(v.envelope, 2, 42)));
        calRoot = bytes20(_slice(v.envelope, 42, 62));
        master = bytes20(keccak256(abi.encodePacked("CALSHRINCS:MASTER:v1", calRoot, keyHash)));
        v.key = bytes.concat(_slice(v.key, 0, 20), master);
        require(!_verify(v), "zero fallback root");
    }

    function _verify(DirectVector memory v) private view returns (bool) {
        return verifier.verify(v.key, v.digest, v.envelope);
    }

    function _measure(DirectVector memory v, string memory label) private {
        require(_verify(v), "valid raw envelope rejected");
        _report(label, abi.encodeCall(DirectCalendarShrincsVerifier.verify, (v.key, v.digest, v.envelope)));
    }
}

contract DirectCalendarShrincsQuorumTest is CalendarFixtures {
    uint256 private constant HEADER_BYTES = 64;
    uint256 private constant SIGNATURE_OFFSET = 265;
    uint256 private constant FAST_RECORD_BYTES = SIGNATURE_OFFSET + 2261;

    DirectCalendarShrincsVerifier private verifier;
    DirectCalendarShrincsQuorumErc8569Verifier private quorum;

    function setUp() public {
        verifier = new DirectCalendarShrincsVerifier();
        quorum = new DirectCalendarShrincsQuorumErc8569Verifier(verifier);
    }

    function testSingleFastGas() public {
        _measure(".singleFast", 1, "1-of-1 fast");
    }

    function testTwoOfThreeFastGas() public {
        _measure(".twoFast", 2, "2-of-3 fast");
    }

    function testSingleFallbackGas() public {
        _measure(".singleFallback", 1, "1-of-1 fallback");
    }

    function testTwoOfThreeFallbackGas() public {
        _measure(".twoFallback", 2, "2-of-3 fallback");
    }

    function testMixedTwoOfThree() public {
        _measure(".mixed", 2, "2-of-3 mixed");
    }

    function testMixedFourOfFour() public view {
        require(_verify(_quorum(".fourMixed"), 4), "four approvals");
    }

    function testInterfaceAndRuntimeSizes() public view {
        require(IQuorumVerifier.verifyQuorum.selector == 0xcf61b5e4, "selector");
        require(quorum.supportsInterface(0xcf61b5e4), "ERC-8569");
        require(quorum.supportsInterface(type(IERC165).interfaceId), "ERC-165");
        require(!quorum.supportsInterface(0xffffffff), "ERC-165 sentinel");
        require(address(quorum.CALENDAR_VERIFIER()) == address(verifier), "verifier address");
        require(quorum.EXPECTED_VERIFIER_CODEHASH() == address(verifier).codehash, "verifier pin");
        require(address(quorum).code.length <= 24_576, "adapter runtime size");
        require(address(verifier).code.length <= 24_576, "verifier runtime size");
    }

    function testRejectsWrongActionDomainAndRoster() public view {
        QuorumVector memory v = _quorum(".singleFast");
        v.digest ^= bytes32(uint256(1));
        require(!_verify(v, 1), "wrong expected digest");
        v = _quorum(".singleFast");
        _flip(v.proof, 32);
        require(!_verify(v, 1), "wrong action hash");
        require(!_verifyWithHeaderDigest(v, 1), "signature bound to the action");
        _flip(v.proof, 32);
        _flip(v.proof, 0);
        require(!_verify(v, 1), "wrong domain hash");
        require(!_verifyWithHeaderDigest(v, 1), "signature bound to the domain");
        _flip(v.proof, 0);
        v.root ^= bytes32(uint256(1));
        require(!_verify(v, 1), "wrong roster root");
        require(!_verifyWithHeaderDigest(v, 1), "wrong membership root");
    }

    function testRejectsDuplicateAndUnsortedIndices() public view {
        QuorumVector memory v = _quorum(".twoFast");
        uint256 second = HEADER_BYTES + FAST_RECORD_BYTES;
        bytes memory header = _slice(v.proof, 0, HEADER_BYTES);
        bytes memory firstRecord = _slice(v.proof, HEADER_BYTES, second);
        bytes memory secondRecord = _slice(v.proof, second, v.proof.length);
        v.proof = bytes.concat(header, firstRecord, firstRecord);
        require(!_verify(v, 2), "duplicate index");
        v.proof = bytes.concat(header, secondRecord, firstRecord);
        require(!_verify(v, 2), "unsorted indices");
    }

    function testRejectsInsufficientApprovalsAndTrailingBytes() public view {
        QuorumVector memory v = _quorum(".twoFast");
        bytes memory full = v.proof;
        v.proof = _slice(full, 0, HEADER_BYTES + FAST_RECORD_BYTES);
        require(!_verify(v, 2), "one approval for threshold two");
        v.proof = _slice(full, 0, full.length - 1);
        require(!_verify(v, 2), "truncated second record");
        v.proof = bytes.concat(full, hex"00");
        require(!_verify(v, 2), "trailing byte");
    }

    function testRejectsInvalidModeAndUnprovenMember() public view {
        QuorumVector memory v = _quorum(".mixed");
        uint256 fallbackMode = HEADER_BYTES + FAST_RECORD_BYTES + SIGNATURE_OFFSET;
        v.proof[fallbackMode] = 0x00;
        require(!_verify(v, 2), "invalid second mode");
        v.proof[fallbackMode] = 0x02;
        _flip(v.proof, HEADER_BYTES + 41);
        require(!_verify(v, 2), "invalid roster path");
    }

    function testRejectsWrongVerifierCodehash() public {
        QuorumVector memory v = _quorum(".singleFast");
        // This replacement runtime would always return canonical ABI true.
        vm.etch(address(verifier), hex"60015f5260205ff3");
        require(!_verify(v, 1), "changed verifier runtime");
    }

    function testConstructorRejectsEmptyAndEfPrefixedCode() public {
        vm.expectRevert(DirectCalendarShrincsQuorumErc8569Verifier.InvalidVerifier.selector);
        new DirectCalendarShrincsQuorumErc8569Verifier(DirectCalendarShrincsVerifier(address(0)));
        address[6] memory targets = rejectedCodeTargets(address(verifier));
        for (uint256 i; i < targets.length; ++i) {
            vm.expectRevert(DirectCalendarShrincsQuorumErc8569Verifier.InvalidVerifier.selector);
            new DirectCalendarShrincsQuorumErc8569Verifier(DirectCalendarShrincsVerifier(targets[i]));
        }
        address target = targets[0];
        vm.etch(target, abi.encodePacked(hex"00ef01", address(verifier)));
        new DirectCalendarShrincsQuorumErc8569Verifier(DirectCalendarShrincsVerifier(target));
    }

    function testRejectsZeroRosterRootAndUnsupportedPolicies() public view {
        QuorumVector memory v = _quorum(".singleFast");
        require(!quorum.verifyQuorum(bytes32(0), v.digest, _policy(1), v.proof), "zero roster root");
        uint256 base = _policy(1);
        uint256[7] memory invalid = [
            base | (uint256(1) << 240),
            base ^ (uint256(3) << 248),
            base ^ (uint256(1) << 96),
            base | 1,
            base | (uint256(1) << 192),
            _policy(0),
            _policy(5)
        ];
        bytes32 domainHash = bytes32(_slice(v.proof, 0, 32));
        bytes32 actionHash = bytes32(_slice(v.proof, 32, 64));
        for (uint256 i; i < invalid.length; ++i) {
            uint256 policy = invalid[i];
            bytes32 digest = quorum.actionDigestFor(domainHash, v.root, policy, actionHash);
            require(!quorum.verifyQuorum(v.root, digest, policy, v.proof), "unsupported policy");
        }
    }

    function testRejectsOutOfRangeIndex() public view {
        QuorumVector memory v = _quorum(".singleFast");
        v.proof[HEADER_BYTES] = 0x80;
        require(!_verify(v, 1), "index >= 128");
    }

    function testRejectsDelegatedExecution() public {
        QuorumVector memory v = _quorum(".singleFast");
        address eoa = address(0x4001);
        vm.etch(eoa, abi.encodePacked(hex"ef0100", address(quorum)));
        DirectCalendarShrincsQuorumErc8569Verifier delegated = DirectCalendarShrincsQuorumErc8569Verifier(eoa);
        require(delegated.SELF() == address(quorum), "delegation reaches adapter");
        require(!delegated.verifyQuorum(v.root, v.digest, _policy(1), v.proof), "delegated execution");
    }

    function testRejectsVerifierFailureModes() public {
        QuorumVector memory v = _quorum(".singleFast");
        require(_verifyWithCode(v, hex"600160005260206000f3"), "always-true control");
        require(!_verifyWithCode(v, hex"60006000fd"), "revert");
        require(!_verifyWithCode(v, hex"600160005260206000fd"), "revert carrying true");
        require(!_verifyWithCode(v, hex"00"), "empty return data");
        require(!_verifyWithCode(v, hex"60016000526001601ff3"), "one byte");
        require(!_verifyWithCode(v, hex"600260005260206000f3"), "noncanonical bool");
        require(!_verifyWithCode(v, hex"600160005260406000f3"), "extra word");
    }

    function testRejectsDuplicateMasterAcrossIndices() public {
        QuorumVector memory v = _quorum(".singleFast");
        bytes memory key0 = _slice(v.proof, HEADER_BYTES + 1, HEADER_BYTES + 41);
        bytes memory key1 = bytes.concat(bytes20(keccak256("alt-seed")), _slice(key0, 20, 40));
        bytes memory envelope = _slice(v.proof, HEADER_BYTES + SIGNATURE_OFFSET, v.proof.length);
        bytes memory header = _slice(v.proof, 0, HEADER_BYTES);
        address stub = address(0x3001);
        vm.etch(stub, hex"600160005260206000f3");
        DirectCalendarShrincsQuorumErc8569Verifier direct =
            new DirectCalendarShrincsQuorumErc8569Verifier(DirectCalendarShrincsVerifier(stub));
        require(!_verifyTwoMemberStub(direct, header, key0, key1, envelope), "duplicate master commitment");
        _flip(key1, 39);
        require(_verifyTwoMemberStub(direct, header, key0, key1, envelope), "distinct master control");
    }

    function _verifyTwoMemberStub(
        DirectCalendarShrincsQuorumErc8569Verifier direct,
        bytes memory header,
        bytes memory key0,
        bytes memory key1,
        bytes memory envelope
    ) private view returns (bool) {
        bytes32[256] memory tree;
        tree[128] = keccak256(abi.encodePacked(bytes1(0), key0));
        tree[129] = keccak256(abi.encodePacked(bytes1(0), key1));
        for (uint256 i = 127; i > 0; --i) {
            tree[i] = keccak256(abi.encode(tree[2 * i], tree[2 * i + 1]));
        }
        bytes memory proof = bytes.concat(
            header,
            abi.encodePacked(uint8(0), key0, _treePath(tree, 0), envelope),
            abi.encodePacked(uint8(1), key1, _treePath(tree, 1), envelope)
        );
        uint256 policy = _policy(2);
        bytes32 domainHash = bytes32(_slice(header, 0, 32));
        bytes32 actionHash = bytes32(_slice(header, 32, 64));
        bytes32 digest = direct.actionDigestFor(domainHash, tree[1], policy, actionHash);
        return direct.verifyQuorum(tree[1], digest, policy, proof);
    }

    function _verifyWithCode(QuorumVector memory v, bytes memory code) private returns (bool) {
        address target = address(0x3000);
        vm.etch(target, code);
        DirectCalendarShrincsQuorumErc8569Verifier direct =
            new DirectCalendarShrincsQuorumErc8569Verifier(DirectCalendarShrincsVerifier(target));
        return direct.verifyQuorum(v.root, v.digest, _policy(1), v.proof);
    }

    function _treePath(bytes32[256] memory tree, uint256 index) private pure returns (bytes memory path) {
        for (uint256 at = 128 + index; at > 1; at >>= 1) {
            path = abi.encodePacked(path, tree[at ^ 1]);
        }
    }

    function _measure(string memory name, uint256 threshold, string memory label) private {
        QuorumVector memory v = _quorum(name);
        uint256 policy = _policy(threshold);
        require(quorum.verifyQuorum(v.root, v.digest, policy, v.proof), "valid quorum rejected");
        _report(label, abi.encodeCall(IQuorumVerifier.verifyQuorum, (v.root, v.digest, policy, v.proof)));
    }

    function _verify(QuorumVector memory v, uint256 threshold) private view returns (bool) {
        return quorum.verifyQuorum(v.root, v.digest, _policy(threshold), v.proof);
    }

    function _verifyWithHeaderDigest(QuorumVector memory v, uint256 threshold) private view returns (bool) {
        bytes32 domainHash = bytes32(_slice(v.proof, 0, 32));
        bytes32 actionHash = bytes32(_slice(v.proof, 32, 64));
        uint256 policy = _policy(threshold);
        bytes32 digest = quorum.actionDigestFor(domainHash, v.root, policy, actionHash);
        return quorum.verifyQuorum(v.root, digest, policy, v.proof);
    }

    function _policy(uint256 threshold) private pure returns (uint256) {
        return (uint256(0x01000710) << 224) | (threshold << 160) | (uint256(1) << 96);
    }
}
