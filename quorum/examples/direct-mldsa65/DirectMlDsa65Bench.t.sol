// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {rejectedCodeTargets} from "../CodePrefixFixtures.sol";
import {DirectMlDsa65Verifier, IMlDsa65Verifier} from "./DirectMlDsa65Verifier.sol";
import {DirectMlDsa65QuorumErc8569Verifier} from "./DirectMlDsa65QuorumErc8569Verifier.sol";
import {IERC165, IQuorumVerifier} from "../IQuorumVerifier.sol";
import {VerifierCall} from "../ZeroDkgQuorumVerifierAdapter.sol";

interface MlDsaVm {
    function etch(address target, bytes calldata code) external;
    function expectRevert(bytes4 selector) external;
    function expectCall(address callee, bytes calldata data, uint64 count) external;
    function readFileBinary(string calldata path) external view returns (bytes memory);
}

/// @dev Times one STATICCALL from inside a contract, so the result is execution gas with or without --isolate.
///      The target is warmed first, as a transaction's recipient would be. Accounts it calls stay cold under
///      --isolate. The result includes the 100 gas warm call and a few stack operations.
contract GasMeter {
    function measure(address target, bytes calldata input) external view returns (bool valid, uint256 used) {
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            calldatacopy(ptr, input.offset, input.length)
            mstore(0x40, and(add(add(ptr, input.length), 31), not(31)))
            pop(extcodesize(target))
            let start := gas()
            let ok := staticcall(gas(), target, ptr, input.length, 0, 32)
            used := sub(start, gas())
            // Rejection must be a clean ABI false, never a revert.
            if iszero(and(ok, eq(returndatasize(), 32))) { revert(0, 0) }
            valid := mload(0)
        }
    }
}

/// @dev Plain Solidity SHAKE256 for checking fixture fingerprints. Shares no code or tables with the verifier.
library Shake256Reference {
    function hash32(bytes memory data) internal pure returns (bytes32) {
        bytes memory padded = new bytes((data.length / 136 + 1) * 136);
        for (uint256 i; i < data.length; ++i) {
            padded[i] = data[i];
        }
        padded[data.length] = 0x1f;
        padded[padded.length - 1] ^= 0x80;
        uint64[25] memory a;
        for (uint256 at; at < padded.length; at += 136) {
            for (uint256 i; i < 136; ++i) {
                a[i / 8] ^= uint64(uint256(uint8(padded[at + i])) << (8 * (i % 8)));
            }
            _permute(a);
        }
        uint256 word;
        for (uint256 i; i < 32; ++i) {
            word = (word << 8) | ((uint256(a[i / 8]) >> (8 * (i % 8))) & 0xff);
        }
        return bytes32(word);
    }

    function _permute(uint64[25] memory a) private pure {
        uint256 lfsr = 1;
        for (uint256 round; round < 24; ++round) {
            _theta(a);
            _rhoPi(a);
            _chi(a);
            for (uint256 j; j < 7; ++j) {
                if (lfsr & 1 == 1) a[0] ^= uint64(uint256(1) << ((1 << j) - 1));
                lfsr = (lfsr & 0x80) == 0 ? lfsr << 1 : ((lfsr << 1) ^ 0x71) & 0xff;
            }
        }
    }

    function _theta(uint64[25] memory a) private pure {
        uint64[5] memory c;
        for (uint256 i; i < 25; ++i) {
            c[i % 5] ^= a[i];
        }
        for (uint256 i; i < 25; ++i) {
            a[i] ^= c[(i + 4) % 5] ^ _rotl(c[(i + 1) % 5], 1);
        }
    }

    function _rhoPi(uint64[25] memory a) private pure {
        uint256 x = 1;
        uint256 y;
        uint64 moved = a[1];
        for (uint256 t = 1; t < 25; ++t) {
            (x, y) = (y, (2 * x + 3 * y) % 5);
            uint64 next = a[x + 5 * y];
            a[x + 5 * y] = _rotl(moved, (t * (t + 1) / 2) % 64);
            moved = next;
        }
    }

    function _chi(uint64[25] memory a) private pure {
        uint64[5] memory b;
        for (uint256 y; y < 25; y += 5) {
            for (uint256 x; x < 5; ++x) {
                b[x] = a[y + x];
            }
            for (uint256 x; x < 5; ++x) {
                a[y + x] = b[x] ^ (~b[(x + 1) % 5] & b[(x + 2) % 5]);
            }
        }
    }

    function _rotl(uint64 x, uint256 n) private pure returns (uint64) {
        return uint64((uint256(x) << n) | (uint256(x) >> (64 - n)));
    }
}

abstract contract DirectMlDsa65Fixture {
    MlDsaVm internal constant vm = MlDsaVm(address(uint160(uint256(keccak256("hevm cheat code")))));
    string internal constant FIXTURES = "quorum/examples/direct-mldsa65/fixtures/";
    uint256 internal constant PK_BYTES = 1952;
    uint256 internal constant SIG_BYTES = 3309;
    uint256 internal constant HINTS = 48 + 3200;
    uint256 internal constant EIP170_LIMIT = 24_576;
    /// @dev Decoding failures return before any hashing. A full verification costs several times this.
    uint256 internal constant EARLY_GAS = 1_000_000;

    DirectMlDsa65Verifier internal verifier;
    GasMeter internal meter;

    function _deploy() internal {
        verifier = new DirectMlDsa65Verifier();
        meter = new GasMeter();
    }

    function _slice(bytes memory data, uint256 start, uint256 length) internal pure returns (bytes memory part) {
        require(start + length <= data.length, "slice bounds");
        part = new bytes(length);
        assembly ("memory-safe") {
            mcopy(add(part, 32), add(add(data, 32), start), length)
        }
    }

    function _repeat(uint8 value, uint256 length) internal pure returns (bytes memory data) {
        data = new bytes(length);
        for (uint256 i; i < length; ++i) {
            data[i] = bytes1(value);
        }
    }

    function _encode(bytes memory pk, bytes memory message, bytes memory context, bytes memory sig)
        internal
        pure
        returns (bytes memory)
    {
        return abi.encodeCall(IMlDsa65Verifier.verify, (pk, message, context, sig));
    }
}

contract DirectMlDsa65KatTest is DirectMlDsa65Fixture {
    // Fingerprints from crates/ml-dsa-65/tests/vectors.rs.
    bytes32 private constant ACVP_PK_SHAKE256 = 0xec39b00c9031e14e972d23b06640342d1a78fa5df0ef12aa3236a50ac6e7bd8f;
    bytes32 private constant OPENSSL_SIG_SHAKE256 = 0xd17bd740071fb80b0db284729c6c7a113b7687fff9578804bdb36a8efad26beb;
    bytes32 private constant EMPTY_SHAKE256 = 0x46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f;

    function setUp() public {
        _deploy();
    }

    /// @dev Signature 0 is over "abc" with context "quorum", 1 over "abc" with no context and 2 over 4,096 bytes
    ///      of 0x5a with 255 context bytes of 0xa5.
    function _kat(uint256 index) private view returns (bytes memory pk, bytes memory sig) {
        bytes memory data = vm.readFileBinary(string.concat(FIXTURES, "kat.bin"));
        require(data.length == PK_BYTES + 3 * SIG_BYTES, "KAT size");
        pk = _slice(data, 0, PK_BYTES);
        sig = _slice(data, PK_BYTES + index * SIG_BYTES, SIG_BYTES);
    }

    function _verify(bytes memory pk, bytes memory sig) private view returns (bool) {
        return verifier.verify(pk, bytes("abc"), bytes("quorum"), sig);
    }

    /// @dev Requires rejection and reports whether it happened before the hashing.
    function _rejectsEarly(bytes memory pk, bytes memory sig) private view returns (bool) {
        (bool valid, uint256 used) = meter.measure(address(verifier), _encode(pk, "abc", "quorum", sig));
        require(!valid, "accepted a bad signature");
        return used < EARLY_GAS;
    }

    // ---------------------------------------------------------------- known answers

    function testFixtureMatchesPublishedFingerprints() public view {
        require(Shake256Reference.hash32("") == EMPTY_SHAKE256, "reference SHAKE256");
        (bytes memory pk, bytes memory sig) = _kat(0);
        require(Shake256Reference.hash32(pk) == ACVP_PK_SHAKE256, "NIST ACVP public key");
        require(Shake256Reference.hash32(sig) == OPENSSL_SIG_SHAKE256, "OpenSSL signature");
    }

    function testAcceptsKatWithContext() public view {
        (bytes memory pk, bytes memory sig) = _kat(0);
        require(_verify(pk, sig), "valid KAT rejected");
        require(!verifier.verify(pk, bytes("abc"), sig), "context dropped");
    }

    function testAcceptsKatWithEmptyContext() public view {
        (bytes memory pk, bytes memory sig) = _kat(1);
        require(verifier.verify(pk, bytes("abc"), sig), "overload");
        require(verifier.verify(pk, bytes("abc"), bytes(""), sig), "explicit empty context");
        require(!_verify(pk, sig), "context added");
    }

    function testAcceptsLongMessageAndMaximumContext() public view {
        (bytes memory pk, bytes memory sig) = _kat(2);
        bytes memory message = _repeat(0x5a, 4096);
        require(verifier.verify(pk, message, _repeat(0xa5, 255), sig), "valid KAT rejected");
        require(!verifier.verify(pk, message, _repeat(0xa5, 256), sig), "oversize context");
    }

    // ---------------------------------------------------------------- binding

    function testRejectsFlippedSignature() public view {
        (bytes memory pk, bytes memory sig) = _kat(0);
        uint256[4] memory at = [uint256(0), 47, 48, HINTS - 1];
        for (uint256 i; i < at.length; ++i) {
            sig[at[i]] ^= 0x01;
            require(!_verify(pk, sig), "flipped signature");
            sig[at[i]] ^= 0x01;
        }
        require(_verify(pk, sig), "restored signature");
    }

    function testRejectsFlippedPublicKey() public view {
        (bytes memory pk, bytes memory sig) = _kat(0);
        uint256[4] memory at = [uint256(0), 31, 32, PK_BYTES - 1];
        for (uint256 i; i < at.length; ++i) {
            pk[at[i]] ^= 0x01;
            require(!_verify(pk, sig), "flipped public key");
            pk[at[i]] ^= 0x01;
        }
    }

    function testRejectsChangedMessageAndContext() public view {
        (bytes memory pk, bytes memory sig) = _kat(0);
        require(!verifier.verify(pk, bytes("abd"), bytes("quorum"), sig), "message");
        require(!verifier.verify(pk, bytes("abc"), bytes("quorUm"), sig), "context");
        // Moving a byte across the boundary changes len(ctx).
        require(!verifier.verify(pk, bytes("mabc"), bytes("quoru"), sig), "context boundary");
    }

    // ---------------------------------------------------------------- malformed encodings

    function testRejectsMalformedLengths() public view {
        (bytes memory pk, bytes memory sig) = _kat(0);
        require(!_verify("", sig) && !_verify(pk, ""), "empty");
        require(!_verify(_slice(pk, 0, PK_BYTES - 1), sig), "short key");
        require(!_verify(bytes.concat(pk, hex"00"), sig), "long key");
        require(!_verify(pk, _slice(sig, 0, SIG_BYTES - 1)), "short signature");
        require(!_verify(pk, bytes.concat(sig, hex"00")), "long signature");
    }

    /// @dev z = gamma1 - e. Both neighbours of each bound fail, but only the out-of-range one fails before hashing.
    function testResponseBounds() public view {
        (bytes memory pk, bytes memory sig) = _kat(0);
        uint256[6] memory encoded = [uint256(0), 196, 197, 1_048_379, 1_048_380, 1_048_575];
        for (uint256 i; i < encoded.length; ++i) {
            uint256 e = encoded[i];
            bool outside = e < 197 || e > 1_048_379;
            // First coefficient, in lane 0 of the first batch.
            bytes memory bad = bytes.concat(sig);
            bad[48] = bytes1(uint8(e));
            bad[49] = bytes1(uint8(e >> 8));
            bad[50] = (bad[50] & 0xf0) | bytes1(uint8(e >> 16));
            require(_rejectsEarly(pk, bad) == outside, "first response bound");
            // Last coefficient, in the second batch.
            bad = bytes.concat(sig);
            bad[HINTS - 3] = (bad[HINTS - 3] & 0x0f) | bytes1(uint8((e & 15) << 4));
            bad[HINTS - 2] = bytes1(uint8(e >> 4));
            bad[HINTS - 1] = bytes1(uint8(e >> 12));
            require(_rejectsEarly(pk, bad) == outside, "last response bound");
        }
    }

    function testRejectsDuplicateAndUnsortedHints() public view {
        (bytes memory pk, bytes memory sig) = _kat(0);
        uint256 start = _firstPair(sig);
        (bytes1 low, bytes1 high) = (sig[start], sig[start + 1]);
        (sig[start], sig[start + 1]) = (high, low);
        require(_rejectsEarly(pk, sig), "unsorted hints");
        sig[start + 1] = high;
        require(_rejectsEarly(pk, sig), "duplicate hint");
    }

    /// @dev Find a polynomial with at least two hints.
    function _firstPair(bytes memory sig) private pure returns (uint256 start) {
        start = HINTS;
        for (uint256 row; row < 6; ++row) {
            uint256 end = HINTS + uint8(sig[HINTS + 55 + row]);
            if (end >= start + 2) return start;
            start = end;
        }
        revert("no hint pair");
    }

    function testRejectsBadHintCounts() public view {
        (bytes memory pk, bytes memory sig) = _kat(0);
        bytes memory bad = bytes.concat(sig);
        bad[HINTS + 55] = bytes1(uint8(56));
        require(_rejectsEarly(pk, bad), "count above omega");
        bad[HINTS + 55] = bytes1(uint8(1));
        bad[HINTS + 56] = 0;
        require(_rejectsEarly(pk, bad), "decreasing count");
        bad = bytes.concat(sig);
        bad[SIG_BYTES - 1] = 0xff;
        require(_rejectsEarly(pk, bad), "last count above omega");
    }

    function testRejectsNonzeroHintPadding() public view {
        (bytes memory pk, bytes memory sig) = _kat(0);
        uint256 used = uint8(sig[SIG_BYTES - 1]);
        require(used < 55, "fixture has no padding");
        sig[HINTS + used] ^= 0x01;
        require(_rejectsEarly(pk, sig), "first padding byte");
        sig[HINTS + used] ^= 0x01;
        sig[HINTS + 54] ^= 0x01;
        require(_rejectsEarly(pk, sig), "last padding byte");
    }

    function testRejectsDroppedHint() public view {
        (bytes memory pk, bytes memory sig) = _kat(0);
        // Remove the last hint canonically, leaving a well-formed signature with a different w1.
        uint256 used = uint8(sig[SIG_BYTES - 1]);
        require(used > 0, "fixture has no hints");
        sig[HINTS + used - 1] = 0;
        for (uint256 row; row < 6; ++row) {
            if (uint8(sig[HINTS + 55 + row]) == used) sig[HINTS + 55 + row] = bytes1(uint8(used - 1));
        }
        require(!_rejectsEarly(pk, sig), "well-formed hints must reach the challenge check");
    }
}

contract DirectMlDsa65QuorumBenchTest is DirectMlDsa65Fixture {
    uint256 private constant SIGNATURE_OFFSET = 1 + PK_BYTES + 7 * 32;
    uint256 private constant RECORD_BYTES = SIGNATURE_OFFSET + SIG_BYTES;
    uint256 private constant EIP7825_CAP = 16_777_216;
    bytes32 private constant ACTION_HASH = keccak256("example action hash");

    DirectMlDsa65QuorumErc8569Verifier private quorum;
    bytes32[256] private tree;

    event log_named_uint(string key, uint256 value);

    function setUp() public {
        _deploy();
        quorum = new DirectMlDsa65QuorumErc8569Verifier(verifier);
        bytes memory data = _fixture();
        for (uint256 i; i < 3; ++i) {
            tree[128 + i] = keccak256(abi.encodePacked(bytes1(0), _key(data, i)));
        }
        _buildTree();
    }

    // ---------------------------------------------------------------- helpers

    function _buildTree() private {
        for (uint256 i = 127; i > 0; --i) {
            tree[i] = keccak256(abi.encode(tree[2 * i], tree[2 * i + 1]));
        }
    }

    /// @dev actionHash || pk[3] || sig(k=1, member 0) || sig(k=2, member 0) || sig(k=2, member 2)
    function _fixture() private view returns (bytes memory data) {
        data = vm.readFileBinary(string.concat(FIXTURES, "quorum-2of3.bin"));
        require(data.length == 32 + 3 * PK_BYTES + 3 * SIG_BYTES, "quorum fixture size");
        require(bytes32(data) == ACTION_HASH, "fixture action hash");
    }

    function _key(bytes memory data, uint256 member) private pure returns (bytes memory) {
        return _slice(data, 32 + member * PK_BYTES, PK_BYTES);
    }

    function _signature(bytes memory data, uint256 index) private pure returns (bytes memory) {
        return _slice(data, 32 + 3 * PK_BYTES + index * SIG_BYTES, SIG_BYTES);
    }

    function _policy(uint256 k) private pure returns (uint256) {
        return (uint256(0x01000710) << 224) | (k << 160) | (uint256(1) << 96);
    }

    function _digest(uint256 k) private view returns (bytes32) {
        return
            keccak256(abi.encode(keccak256("glaux.quorum.direct.mldsa65.action.v1"), tree[1], _policy(k), ACTION_HASH));
    }

    function _path(uint256 index) private view returns (bytes memory path) {
        for (uint256 at = 128 + index; at > 1; at >>= 1) {
            path = abi.encodePacked(path, tree[at ^ 1]);
        }
    }

    function _record(uint256 index, uint256 member, uint256 signature) private view returns (bytes memory) {
        bytes memory data = _fixture();
        return abi.encodePacked(uint8(index), _key(data, member), _path(index), _signature(data, signature));
    }

    function _records(uint256 k) private view returns (bytes memory) {
        return k == 1 ? _record(0, 0, 0) : bytes.concat(_record(0, 0, 1), _record(2, 2, 2));
    }

    function _verify(uint256 k, bytes memory records) private view returns (bool) {
        return quorum.verifyQuorum(tree[1], _digest(k), _policy(k), abi.encodePacked(ACTION_HASH, records));
    }

    // ---------------------------------------------------------------- benchmarks

    /// @dev EIP-7623: 21,000 + max(execution + 4 * tokens, 10 * tokens), where nonzero bytes count as four tokens.
    function _transactionGas(bytes memory input, uint256 execution) private pure returns (uint256) {
        uint256 tokens;
        for (uint256 i; i < input.length; ++i) {
            tokens += input[i] == 0 ? 1 : 4;
        }
        uint256 standard = execution + 4 * tokens;
        uint256 floor = 10 * tokens;
        return 21_000 + (standard > floor ? standard : floor);
    }

    function _bench(string memory name, address target, bytes memory input) private {
        (bool valid, uint256 used) = meter.measure(target, input);
        require(valid, "benchmark input rejected");
        uint256 total = _transactionGas(input, used);
        emit log_named_uint(string.concat(name, " execution gas"), used);
        emit log_named_uint(string.concat(name, " EIP-7623 transaction gas"), total);
        emit log_named_uint(string.concat(name, " calldata bytes"), input.length);
        require(total <= EIP7825_CAP, "above the Osaka transaction gas cap");
    }

    function testBenchDirectOneSignature() public {
        bytes memory data = _fixture();
        bytes memory input = _encode(_key(data, 0), abi.encodePacked(_digest(1)), "", _signature(data, 0));
        require(input.length == 5572, "calldata size");
        _bench("ML-DSA-65 verify, 1 signature", address(verifier), input);
    }

    function testBenchQuorumOneSignature() public {
        _benchQuorum(1, 5700, "ML-DSA-65 verifyQuorum, 1 signature");
    }

    function testBenchQuorumTwoOfThree() public {
        _benchQuorum(2, 11_172, "ML-DSA-65 verifyQuorum, 2-of-3");
    }

    function _benchQuorum(uint256 k, uint256 size, string memory name) private {
        bytes memory proof = abi.encodePacked(ACTION_HASH, _records(k));
        bytes memory input = abi.encodeCall(IQuorumVerifier.verifyQuorum, (tree[1], _digest(k), _policy(k), proof));
        require(input.length == size, "calldata size");
        _bench(name, address(quorum), input);
    }

    function testRuntimeSizeAndOpcodes() public {
        emit log_named_uint("DirectMlDsa65Verifier runtime bytes", address(verifier).code.length);
        emit log_named_uint("DirectMlDsa65QuorumErc8569Verifier runtime bytes", address(quorum).code.length);
        require(address(verifier).code.length <= EIP170_LIMIT, "verifier runtime size");
        require(address(quorum).code.length <= EIP170_LIMIT, "quorum runtime size");
        // No calls at all rules out MODEXP. The adapter makes its one pinned STATICCALL.
        require(_staticcalls(address(verifier).code) == 0, "verifier calls");
        require(_staticcalls(address(quorum).code) == 1, "adapter calls");
    }

    /// @dev Count STATICCALL and reject CLZ, storage, creation and every other call. The builds append no metadata.
    function _staticcalls(bytes memory code) private pure returns (uint256 count) {
        for (uint256 pc; pc < code.length; ++pc) {
            uint256 op = uint8(code[pc]);
            if (op >= 0x60 && op <= 0x7f) {
                pc += op - 0x5f;
                continue;
            }
            require(op != 0x1e, "CLZ");
            require(op != 0x54 && op != 0x55 && op != 0x5c && op != 0x5d, "storage");
            require(op != 0xf0 && op != 0xf1 && op != 0xf2 && op != 0xf4 && op != 0xf5 && op != 0xff, "call or create");
            if (op == 0xfa) ++count;
        }
    }

    // ---------------------------------------------------------------- interface and configuration

    function testInterfaceAndProofLayout() public view {
        require(type(IQuorumVerifier).interfaceId == bytes4(0xcf61b5e4), "interface ID");
        require(quorum.supportsInterface(0xcf61b5e4), "IQuorumVerifier");
        require(quorum.supportsInterface(type(IERC165).interfaceId), "IERC165");
        require(!quorum.supportsInterface(0xffffffff), "ERC-165 sentinel");
        require(quorum.SIGNATURE_OFFSET() == SIGNATURE_OFFSET && quorum.RECORD_BYTES() == RECORD_BYTES, "layout");
        require(quorum.verifierCodeHash() == address(verifier).codehash, "runtime pin");
        require(quorum.actionDigestFor(tree[1], _policy(2), ACTION_HASH) == _digest(2), "digest");
    }

    function testConstructorRejectsEmptyAndEfPrefixedCode() public {
        address[6] memory targets = rejectedCodeTargets(address(verifier));
        for (uint256 i; i < targets.length; ++i) {
            vm.expectRevert(VerifierCall.InvalidVerifier.selector);
            new DirectMlDsa65QuorumErc8569Verifier(IMlDsa65Verifier(targets[i]));
        }
        address target = targets[0];
        vm.etch(target, abi.encodePacked(hex"00ef01", address(verifier)));
        new DirectMlDsa65QuorumErc8569Verifier(IMlDsa65Verifier(target));
    }

    function testVerifierCodeChangeReturnsFalse() public {
        bytes memory records = _records(1);
        require(_verify(1, records), "control");
        vm.etch(address(verifier), hex"600160005260206000f3");
        require(!_verify(1, records), "code hash pin");
    }

    function testDelegatedExecutionReturnsFalse() public {
        address eoa = address(0x4001);
        vm.etch(eoa, abi.encodePacked(hex"ef0100", address(quorum)));
        DirectMlDsa65QuorumErc8569Verifier delegated = DirectMlDsa65QuorumErc8569Verifier(eoa);
        require(delegated.SELF() == address(quorum), "delegation reaches the verifier");
        bytes memory proof = abi.encodePacked(ACTION_HASH, _records(1));
        require(!delegated.verifyQuorum(tree[1], _digest(1), _policy(1), proof), "delegated execution");
    }

    // ---------------------------------------------------------------- roster and statement

    function testRejectsDuplicateAndUnorderedSigners() public view {
        require(!_verify(2, bytes.concat(_record(0, 0, 1), _record(0, 0, 1))), "duplicate signer");
        require(!_verify(2, bytes.concat(_record(2, 2, 2), _record(0, 0, 1))), "descending signers");
    }

    function testRejectsAliasedIndexAndOutsider() public view {
        bytes memory records = _records(1);
        records[0] = 0x80;
        require(!_verify(1, records), "aliased index");
        records[0] = 0x01;
        require(!_verify(1, records), "wrong index for path");
        require(!_verify(1, _record(3, 0, 0)), "empty leaf");
    }

    function testRejectsOneKeyEnrolledTwice() public {
        tree[128 + 5] = tree[128];
        _buildTree();
        // Return true for any signature so that only the roster check can reject.
        address target = address(0x3000);
        vm.etch(target, hex"600160005260206000f3");
        quorum = new DirectMlDsa65QuorumErc8569Verifier(IMlDsa65Verifier(target));
        require(_verify(1, _record(5, 0, 0)), "second enrollment is a roster member");
        require(!_verify(2, bytes.concat(_record(0, 0, 1), _record(5, 0, 1))), "one key counted twice");
        require(_verify(2, bytes.concat(_record(0, 0, 1), _record(2, 2, 2))), "distinct keys control");
    }

    function testRejectsBadLastPathBeforeCallingVerifier() public {
        bytes memory records = _records(2);
        records[RECORD_BYTES + 1 + PK_BYTES] ^= 0x01;
        vm.expectCall(address(verifier), abi.encodePacked(IMlDsa65Verifier.verify.selector), 0);
        require(!_verify(2, records), "invalid last path");
    }

    function testRejectsUnsupportedPolicyAndLength() public view {
        bytes memory records = _records(2);
        require(!_verify(0, ""), "zero threshold");
        require(!_verify(1, records) && !_verify(3, records), "record count");
        require(!_verify(4, bytes.concat(records, records)), "threshold above three");
        require(!_verify(2, bytes.concat(records, hex"00")), "trailing byte");
        require(!_verify(2, _slice(records, 0, records.length - 1)), "truncated");
        uint256 weighted = _policy(2) | (uint256(1) << 240);
        bytes32 digest = quorum.actionDigestFor(tree[1], weighted, ACTION_HASH);
        bytes memory proof = abi.encodePacked(ACTION_HASH, records);
        require(!quorum.verifyQuorum(tree[1], digest, weighted, proof), "weighted policy");
    }

    function testBindsRootDigestAndAction() public view {
        bytes memory proof = abi.encodePacked(ACTION_HASH, _records(1));
        bytes32 root = tree[1];
        require(quorum.verifyQuorum(root, _digest(1), _policy(1), proof), "control");
        require(!quorum.verifyQuorum(root ^ bytes32(uint256(1)), _digest(1), _policy(1), proof), "root");
        require(!quorum.verifyQuorum(root, _digest(1) ^ bytes32(uint256(1)), _policy(1), proof), "digest");
        proof[0] ^= 0x01;
        require(!quorum.verifyQuorum(root, _digest(1), _policy(1), proof), "action hash");
        // A consistent header and digest reach the signature check.
        bytes32 changed = quorum.actionDigestFor(root, _policy(1), bytes32(proof));
        require(!quorum.verifyQuorum(root, changed, _policy(1), proof), "unsigned digest");
    }

    function testRejectsInvalidSignatureInEitherRecord() public view {
        bytes memory records = _records(2);
        require(_verify(2, records), "control");
        for (uint256 i; i < 2; ++i) {
            uint256 at = i * RECORD_BYTES + SIGNATURE_OFFSET;
            records[at] ^= 0x01;
            require(!_verify(2, records), "flipped challenge byte");
            records[at] ^= 0x01;
        }
        // Member 0 signed the threshold-1 digest here.
        require(!_verify(2, bytes.concat(_record(0, 0, 0), _record(2, 2, 2))), "signature for another policy");
    }
}
