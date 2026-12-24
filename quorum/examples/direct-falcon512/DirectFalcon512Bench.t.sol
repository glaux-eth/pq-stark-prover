// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {IERC165, IQuorumVerifier} from "../IQuorumVerifier.sol";
import {VerifierCall} from "../ZeroDkgQuorumVerifierAdapter.sol";
import {DirectFalcon512QuorumErc8569Verifier} from "./DirectFalcon512QuorumErc8569Verifier.sol";
import {DirectFalcon512Verifier, IFalcon512Verifier} from "./DirectFalcon512Verifier.sol";

interface FalconVm {
    function etch(address target, bytes calldata code) external;
    function expectRevert(bytes4 selector) external;
    function expectCall(address callee, bytes calldata data, uint64 count) external;
    function getEvmVersion() external pure returns (string memory);
    function lastCallGas() external view returns (uint64, uint64, uint64, int64, uint64);
    function parseBytes(string calldata text) external pure returns (bytes memory);
    function parseUint(string calldata text) external pure returns (uint256);
    function readFile(string calldata path) external view returns (string memory);
    function split(string calldata text, string calldata delimiter) external pure returns (string[] memory);
}

/// @dev Slow scalar reference for hash-to-point, written independently of the verifier, and a signer for WEAK keys.
///      The public key h = 23 * X^shift has an obvious short basis: rounding each challenge coefficient to a multiple
///      of 23 gives |s1| <= 11 and |s2| <= 267. ANYONE CAN SIGN FOR THESE KEYS. They exist because the KAT secret keys
///      are unavailable, so no KAT can sign an action digest. Signatures are valid under the real verification
///      equation, and their expected payload length (about 4,900 bits) matches genuine Falcon-512 signatures.
library WeakFalcon512 {
    uint256 internal constant Q = 12289;
    uint256 internal constant G = 23;
    uint256 internal constant RATE = 136;

    function publicKey(uint256 shift) internal pure returns (bytes memory pk) {
        require(shift < 512, "shift");
        pk = new bytes(897);
        pk[0] = 0x09;
        for (uint256 i; i < 14; ++i) {
            if ((G >> (13 - i)) & 1 == 1) _setBit(pk, 8 + 14 * shift + i);
        }
    }

    function sign(uint256 shift, bytes memory message, uint256 salt)
        internal
        pure
        returns (bytes memory sig, uint256 permutations)
    {
        bytes memory nonce = abi.encodePacked(keccak256(abi.encode(shift, salt)), uint64(salt));
        uint256[512] memory c;
        permutations = hashToPoint(bytes.concat(nonce, message), c);
        bytes memory payload = new bytes(625);
        uint256 pos;
        for (uint256 i; i < 512; ++i) {
            pos = _encode(payload, pos, _coefficient(c, shift, i));
        }
        sig = bytes.concat(hex"39", nonce, payload);
    }

    /// @dev Coefficient i of X^-shift * round(c / 23) in the negacyclic ring.
    function _coefficient(uint256[512] memory c, uint256 shift, uint256 i) private pure returns (int256) {
        uint256 value = c[(i + shift) % 512];
        int256 centered = value > 6144 ? int256(value) - int256(Q) : int256(value);
        int256 rounded = (centered + (centered < 0 ? -int256(11) : int256(11))) / int256(G);
        return i + shift < 512 ? rounded : -rounded;
    }

    /// @dev Appends sign, seven low bits, then the high part in unary. Reverts if the payload overflows.
    function _encode(bytes memory payload, uint256 pos, int256 value) private pure returns (uint256) {
        uint256 magnitude = uint256(value < 0 ? -value : value);
        if (value < 0) _setBit(payload, pos);
        for (uint256 i; i < 7; ++i) {
            if ((magnitude >> (6 - i)) & 1 == 1) _setBit(payload, pos + 1 + i);
        }
        pos += 8 + magnitude / 128;
        _setBit(payload, pos);
        return pos + 1;
    }

    function _setBit(bytes memory data, uint256 pos) private pure {
        data[pos / 8] = bytes1(uint8(data[pos / 8]) | uint8(0x80 >> (pos % 8)));
    }

    /// @dev Fills c from SHAKE256(input) and returns the number of permutations used.
    function hashToPoint(bytes memory input, uint256[512] memory c) internal pure returns (uint256 permutations) {
        bytes memory padded = bytes.concat(input, new bytes(RATE - input.length % RATE));
        padded[input.length] = 0x1f;
        padded[padded.length - 1] |= 0x80;
        uint256[25] memory a;
        uint256[5] memory t;
        for (uint256 offset; offset < padded.length; offset += RATE) {
            for (uint256 i; i < RATE; ++i) {
                a[i / 8] ^= uint256(uint8(padded[offset + i])) << (8 * (i % 8));
            }
            _permute(a, t);
            ++permutations;
        }
        uint256 count;
        uint256 pos;
        while (count < 512) {
            if (pos == RATE) {
                _permute(a, t);
                ++permutations;
                pos = 0;
            }
            uint256 draw = (_byte(a, pos) << 8) | _byte(a, pos + 1);
            pos += 2;
            if (draw < 5 * Q) c[count++] = draw % Q;
        }
    }

    function _byte(uint256[25] memory a, uint256 pos) private pure returns (uint256) {
        return (a[pos / 8] >> (8 * (pos % 8))) & 0xff;
    }

    /// @dev Compact Keccak-f[1600] that derives its rotations and round constants instead of tabulating them.
    function _permute(uint256[25] memory a, uint256[5] memory t) private pure {
        uint256 lfsr = 1;
        for (uint256 round; round < 24; ++round) {
            _theta(a, t);
            _rhoPi(a);
            _chi(a, t);
            for (uint256 j; j < 7; ++j) {
                lfsr = ((lfsr << 1) ^ ((lfsr >> 7) * 0x71)) % 256;
                if (lfsr & 2 != 0) a[0] ^= uint256(1) << ((uint256(1) << j) - 1);
            }
        }
    }

    function _theta(uint256[25] memory a, uint256[5] memory t) private pure {
        for (uint256 x; x < 5; ++x) {
            t[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
        }
        for (uint256 x; x < 5; ++x) {
            uint256 d = t[(x + 4) % 5] ^ _rotate(t[(x + 1) % 5], 1);
            for (uint256 y; y < 25; y += 5) {
                a[x + y] ^= d;
            }
        }
    }

    function _rhoPi(uint256[25] memory a) private pure {
        uint256 x = 1;
        uint256 y;
        uint256 current = a[1];
        for (uint256 i; i < 24; ++i) {
            (x, y) = (y, (2 * x + 3 * y) % 5);
            uint256 saved = a[x + 5 * y];
            a[x + 5 * y] = _rotate(current, ((i + 1) * (i + 2) / 2) % 64);
            current = saved;
        }
    }

    function _chi(uint256[25] memory a, uint256[5] memory t) private pure {
        for (uint256 y; y < 25; y += 5) {
            for (uint256 x; x < 5; ++x) {
                t[x] = a[x + y];
            }
            for (uint256 x; x < 5; ++x) {
                a[x + y] = t[x] ^ (~t[(x + 1) % 5] & t[(x + 2) % 5]);
            }
        }
    }

    function _rotate(uint256 lane, uint256 by) private pure returns (uint256) {
        return ((lane << by) | (lane >> (64 - by))) & type(uint64).max;
    }
}

abstract contract Falcon512Fixture {
    FalconVm internal constant vm = FalconVm(address(uint160(uint256(keccak256("hevm cheat code")))));
    string internal constant VECTORS = "crates/falcon-512/tests/vectors/";
    uint256 internal constant EIP170_LIMIT = 24_576;
    uint256 internal constant EIP7825_CAP = 16_777_216;

    event log_named_uint(string key, uint256 value);
    event log_named_string(string key, string value);
    event log_named_bytes32(string key, bytes32 value);

    struct Kat {
        bytes pk;
        bytes message;
        bytes sig;
        uint256 draws;
        uint256 payloadBits;
    }

    DirectFalcon512Verifier internal verifier;

    function _kat(uint256 row) internal view returns (Kat memory kat) {
        string[] memory fields = _fields("round3.txt", row);
        kat.pk = _hex(vm.split(vm.readFile(string.concat(VECTORS, "pk.txt")), "\n")[vm.parseUint(fields[0])]);
        kat.message = _hex(fields[1]);
        kat.sig = _hex(fields[2]);
        kat.draws = vm.parseUint(fields[3]);
        kat.payloadBits = vm.parseUint(fields[4]);
        require(kat.pk.length == 897 && kat.message.length == 32 && kat.sig.length == 666, "KAT sizes");
    }

    function _fields(string memory file, uint256 row) internal view returns (string[] memory) {
        return vm.split(vm.split(vm.readFile(string.concat(VECTORS, file)), "\n")[row], " ");
    }

    function _hex(string memory digits) internal pure returns (bytes memory) {
        return vm.parseBytes(string.concat("0x", digits));
    }

    /// @dev Execution gas of the last call. The verifiers are view, so forge measures a STATICCALL, which carries no
    ///      intrinsic gas even under --isolate. Isolation does make nested account accesses cold.
    function _lastExecution() internal view returns (uint256) {
        (, uint64 used,,,) = vm.lastCallGas();
        return used;
    }

    /// @dev EIP-7623 total for a transaction that sends `input` straight to the measured contract.
    function _report(string memory name, uint256 execution, bytes memory input) internal returns (uint256 total) {
        uint256 tokens = input.length;
        for (uint256 i; i < input.length; ++i) {
            if (input[i] != 0) tokens += 3;
        }
        uint256 standard = execution + 4 * tokens;
        uint256 floor = 10 * tokens;
        total = 21_000 + (standard > floor ? standard : floor);
        emit log_named_string("fork", vm.getEvmVersion());
        emit log_named_uint(string.concat(name, " execution gas"), execution);
        emit log_named_uint(string.concat(name, " calldata bytes"), input.length);
        emit log_named_uint(string.concat(name, " EIP-7623 tokens"), tokens);
        emit log_named_uint(string.concat(name, " EIP-7623 transaction gas"), total);
        require(total <= EIP7825_CAP, "EIP-7825 cap");
    }

    /// @dev Counts CALL-family and CREATE-family opcodes and rejects storage access and CLZ.
    function _countCalls(bytes memory runtime) internal pure returns (uint256 calls) {
        for (uint256 pc; pc < runtime.length; ++pc) {
            uint256 op = uint8(runtime[pc]);
            if (op >= 0x60 && op <= 0x7f) {
                pc += op - 0x5f;
                continue;
            }
            require(op != 0x1e, "CLZ");
            require(op != 0x54 && op != 0x55 && op != 0x5c && op != 0x5d, "storage opcode");
            require(op != 0xff, "SELFDESTRUCT");
            if (op == 0xf0 || op == 0xf1 || op == 0xf2 || op == 0xf4 || op == 0xf5 || op == 0xfa) ++calls;
        }
    }
}

contract DirectFalcon512VerifierTest is Falcon512Fixture {
    function setUp() public {
        verifier = new DirectFalcon512Verifier();
    }

    // ---------------------------------------------------------------- known answers

    function testRound3KnownAnswers() public {
        uint256 minimum = type(uint256).max;
        uint256 maximum;
        for (uint256 row; row < 16; ++row) {
            Kat memory kat = _kat(row);
            bool valid = verifier.verify(kat.pk, kat.message, kat.sig);
            uint256 used = _lastExecution();
            require(valid, "KAT rejected");
            if (used < minimum) minimum = used;
            if (used > maximum) maximum = used;
        }
        emit log_named_uint("KAT verify execution gas, minimum of 16", minimum);
        emit log_named_uint("KAT verify execution gas, maximum of 16", maximum);
    }

    /// @dev Two genuine transcripts with squared norms 34,034,726 (accepted) and 34,034,727 (rejected).
    function testExactNormBoundary() public view {
        for (uint256 row; row < 2; ++row) {
            string[] memory fields = _fields("norm.txt", row);
            Kat memory kat = _kat(vm.parseUint(fields[0]));
            require(vm.parseUint(fields[2]) == 34_034_726 + row, "vector norm");
            require(verifier.verify(kat.pk, kat.message, _hex(fields[1])) == (row == 0), "norm boundary");
        }
    }

    // ---------------------------------------------------------------- rejection

    function testRejectsFlippedInputs() public view {
        Kat memory kat = _kat(0);
        kat.message[31] ^= 0x01;
        require(!_verify(kat), "message");
        kat.message[31] ^= 0x01;
        kat.sig[1] ^= 0x01;
        require(!_verify(kat), "first nonce byte");
        kat.sig[1] ^= 0x01;
        kat.sig[40] ^= 0x80;
        require(!_verify(kat), "last nonce byte");
        kat.sig[40] ^= 0x80;
        // Sign bit and most significant low bit of the first coefficient.
        kat.sig[41] ^= 0x80;
        require(!_verify(kat), "s2 sign");
        kat.sig[41] ^= 0x80;
        kat.pk[896] ^= 0x01;
        require(!_verify(kat), "public key");
        kat.pk[896] ^= 0x01;
        kat.pk = _kat(1).pk;
        require(!_verify(kat), "another public key");
        kat.pk = _kat(0).pk;
        require(_verify(kat), "restored KAT");
    }

    function testRejectsMessageLengthChange() public view {
        Kat memory kat = _kat(0);
        bytes memory message = kat.message;
        kat.message = bytes.concat(message, hex"00");
        require(!_verify(kat), "extended message");
        kat.message = "";
        require(!_verify(kat), "empty message");
    }

    function testRejectsLengths() public view {
        Kat memory kat = _kat(0);
        uint256[5] memory pkLengths = [uint256(0), 1, 896, 898, 1024];
        for (uint256 i; i < pkLengths.length; ++i) {
            require(!verifier.verify(_resize(kat.pk, pkLengths[i]), kat.message, kat.sig), "public key length");
        }
        uint256[7] memory sigLengths = [uint256(0), 1, 40, 41, 665, 667, 809];
        for (uint256 i; i < sigLengths.length; ++i) {
            require(!verifier.verify(kat.pk, kat.message, _resize(kat.sig, sigLengths[i])), "signature length");
        }
    }

    function testRejectsHeaders() public view {
        Kat memory kat = _kat(0);
        bytes1[4] memory pkHeaders = [bytes1(0x00), bytes1(0x08), bytes1(0x0a), bytes1(0x19)];
        for (uint256 i; i < pkHeaders.length; ++i) {
            kat.pk[0] = pkHeaders[i];
            require(!_verify(kat), "public key header");
        }
        kat.pk[0] = 0x09;
        // 0x29 is the compressed format, 0x59 the constant-time format and 0x3a selects n = 1024.
        bytes1[4] memory sigHeaders = [bytes1(0x00), bytes1(0x29), bytes1(0x59), bytes1(0x3a)];
        for (uint256 i; i < sigHeaders.length; ++i) {
            kat.sig[0] = sigHeaders[i];
            require(!_verify(kat), "signature header");
        }
    }

    /// @dev Adding q to a coefficient leaves the residue unchanged, so only the canonical check can reject it.
    function testRejectsNoncanonicalPublicCoefficients() public view {
        Kat memory kat = _kat(0);
        uint256 tested;
        for (uint256 i; i < 512; ++i) {
            uint256 value = _coefficient(kat.pk, i);
            if (value + 12289 > 16383) continue;
            // Cover every lane position while keeping the test short.
            if (i % 8 != tested % 8) continue;
            _setCoefficient(kat.pk, i, value + 12289);
            require(!_verify(kat), "aliased coefficient");
            _setCoefficient(kat.pk, i, value);
            if (++tested == 16) break;
        }
        require(tested >= 8, "lane coverage");
        uint256[2] memory positions = [uint256(0), 511];
        uint256[3] memory invalid = [uint256(12289), 12290, 16383];
        for (uint256 i; i < positions.length; ++i) {
            uint256 value = _coefficient(kat.pk, positions[i]);
            for (uint256 j; j < invalid.length; ++j) {
                _setCoefficient(kat.pk, positions[i], invalid[j]);
                require(!_verify(kat), "coefficient of at least q");
            }
            _setCoefficient(kat.pk, positions[i], value);
        }
        require(_verify(kat), "restored key");
    }

    function testRejectsEveryNonzeroPaddingBit() public view {
        Kat memory kat = _kat(0);
        require(kat.payloadBits < 5000, "KAT without padding");
        for (uint256 bit = kat.payloadBits; bit < 5000; ++bit) {
            _flipPayloadBit(kat.sig, bit);
            require(!_verify(kat), "padding bit");
            _flipPayloadBit(kat.sig, bit);
        }
        require(_verify(kat), "restored padding");
    }

    /// @dev Coefficient 199 of row 1 is zero. Flipping its sign keeps s2 unchanged but is not canonical.
    function testRejectsNegativeZero() public view {
        Kat memory kat = _kat(1);
        _flipPayloadBit(kat.sig, 1899);
        require(!_verify(kat), "negative zero");
        _flipPayloadBit(kat.sig, 1899);
        require(_verify(kat), "restored sign");
    }

    function testRejectsInvalidUnaryRuns() public view {
        Kat memory kat = _kat(0);
        bytes memory original = bytes.concat(kat.sig);
        // Sixteen zeros then a one encodes magnitude 2048. An all-zero run never terminates in range.
        kat.sig[41] = 0;
        kat.sig[42] = 0;
        kat.sig[43] = 0;
        kat.sig[44] = 0x80;
        require(!_verify(kat), "magnitude 2048");
        kat.sig[44] = 0;
        require(!_verify(kat), "unterminated run");
        // Legal ten-bit codewords exhaust the 5,000 bits before coefficient 512.
        kat.sig = original;
        for (uint256 i = 41; i < 666; ++i) {
            kat.sig[i] = 0;
        }
        for (uint256 bit = 9; bit < 5000; bit += 10) {
            _flipPayloadBit(kat.sig, bit);
        }
        require(!_verify(kat), "payload overrun");
        for (uint256 i = 41; i < 666; ++i) {
            kat.sig[i] = 0;
        }
        require(!_verify(kat), "all-zero payload");
    }

    // ---------------------------------------------------------------- differential checks

    /// @dev The 40-byte nonce plus 96 or 232 message bytes fills one or two 136-byte blocks exactly. One byte less puts
    ///      both padding bits in the same byte.
    function testMatchesReferenceAcrossSpongeBoundaries() public view {
        uint256[9] memory lengths = [uint256(0), 1, 32, 95, 96, 97, 231, 232, 500];
        for (uint256 i; i < lengths.length; ++i) {
            bytes memory message = new bytes(lengths[i]);
            for (uint256 j; j < message.length; ++j) {
                message[j] = bytes1(uint8(j * 151 + i + 1));
            }
            // Different shifts exercise the negacyclic sign and different key positions.
            uint256 shift = (i * 73) % 512;
            (bytes memory sig,) = WeakFalcon512.sign(shift, message, i);
            require(verifier.verify(WeakFalcon512.publicKey(shift), message, sig), "reference signature rejected");
            require(!verifier.verify(WeakFalcon512.publicKey((shift + 1) % 512), message, sig), "wrong weak key");
        }
    }

    function testReferencePermutationCountMatchesKats() public view {
        for (uint256 row; row < 2; ++row) {
            Kat memory kat = _kat(row);
            bytes memory input = new bytes(40);
            for (uint256 i; i < 40; ++i) {
                input[i] = kat.sig[1 + i];
            }
            uint256[512] memory c;
            uint256 permutations = WeakFalcon512.hashToPoint(bytes.concat(input, kat.message), c);
            require(permutations == (kat.draws + 67) / 68, "permutations");
        }
    }

    // ---------------------------------------------------------------- code and gas

    function testRuntimeProperties() public {
        bytes memory runtime = address(verifier).code;
        emit log_named_uint("DirectFalcon512Verifier runtime bytes", runtime.length);
        emit log_named_bytes32("DirectFalcon512Verifier runtime keccak256", keccak256(runtime));
        require(runtime.length <= EIP170_LIMIT, "EIP-170");
        // Without any call opcode there is no way to reach MODEXP or another precompile.
        require(_countCalls(runtime) == 0, "external call");
    }

    function testGasDirectOneSignatureKat() public {
        Kat memory kat = _kat(0);
        bool valid = verifier.verify(kat.pk, kat.message, kat.sig);
        uint256 used = _lastExecution();
        require(valid, "KAT rejected");
        _report("direct 1-sig, KAT row 0", used, abi.encodeCall(verifier.verify, (kat.pk, kat.message, kat.sig)));
    }

    /// @dev Row 1 needs nine permutations, like most signatures. Row 0 needs eight.
    function testGasDirectOneSignatureNinePermutationKat() public {
        Kat memory kat = _kat(1);
        require(kat.draws > 8 * 68, "expected nine permutations");
        bool valid = verifier.verify(kat.pk, kat.message, kat.sig);
        uint256 used = _lastExecution();
        require(valid, "KAT rejected");
        _report("direct 1-sig, KAT row 1", used, abi.encodeCall(verifier.verify, (kat.pk, kat.message, kat.sig)));
    }

    // ---------------------------------------------------------------- helpers

    function _verify(Kat memory kat) private view returns (bool) {
        return verifier.verify(kat.pk, kat.message, kat.sig);
    }

    function _flipPayloadBit(bytes memory sig, uint256 bit) private pure {
        sig[41 + bit / 8] ^= bytes1(uint8(0x80 >> (bit % 8)));
    }

    function _resize(bytes memory data, uint256 length) private pure returns (bytes memory out) {
        out = new bytes(length);
        for (uint256 i; i < length && i < data.length; ++i) {
            out[i] = data[i];
        }
    }

    function _coefficient(bytes memory pk, uint256 index) private pure returns (uint256 value) {
        for (uint256 pos = 14 * index; pos < 14 * index + 14; ++pos) {
            value = (value << 1) | ((uint8(pk[1 + pos / 8]) >> (7 - pos % 8)) & 1);
        }
    }

    function _setCoefficient(bytes memory pk, uint256 index, uint256 value) private pure {
        for (uint256 i; i < 14; ++i) {
            uint256 pos = 14 * index + i;
            uint8 bit = uint8(0x80 >> (pos % 8));
            uint8 current = uint8(pk[1 + pos / 8]);
            pk[1 + pos / 8] = bytes1((value >> (13 - i)) & 1 == 1 ? current | bit : current & ~bit);
        }
    }
}

contract DirectFalcon512QuorumTest is Falcon512Fixture {
    uint256 private constant MEMBERS = 3;
    uint256 private constant SIGNATURE_OFFSET = 1122;
    uint256 private constant RECORD_BYTES = 1788;
    bytes32 private constant ACTION_HASH = keccak256("example action hash");
    bytes32 private constant ACTION_TAG = keccak256("glaux.quorum.direct.falcon512.action.v1");

    DirectFalcon512QuorumErc8569Verifier private quorum;
    bytes32[256] private tree;

    function setUp() public {
        verifier = new DirectFalcon512Verifier();
        quorum = new DirectFalcon512QuorumErc8569Verifier(verifier);
        for (uint256 i; i < MEMBERS; ++i) {
            tree[128 + i] = keccak256(abi.encodePacked(bytes1(0), _key(i)));
        }
        _buildTree();
    }

    // ---------------------------------------------------------------- helpers

    function _buildTree() private {
        for (uint256 i = 127; i > 0; --i) {
            tree[i] = keccak256(abi.encode(tree[2 * i], tree[2 * i + 1]));
        }
    }

    /// @dev Weak test keys. See WeakFalcon512.
    function _key(uint256 member) private pure returns (bytes memory) {
        return WeakFalcon512.publicKey(101 * (member + 1));
    }

    function _policy(uint256 k) private pure returns (uint256) {
        return (uint256(0x01000710) << 224) | (k << 160) | (uint256(1) << 96);
    }

    function _digest(uint256 policy) private view returns (bytes32) {
        return keccak256(abi.encode(ACTION_TAG, tree[1], policy, ACTION_HASH));
    }

    function _path(uint256 index) private view returns (bytes memory path) {
        for (uint256 at = 128 + index; at > 1; at >>= 1) {
            path = abi.encodePacked(path, tree[at ^ 1]);
        }
    }

    /// @dev Record for `member`'s key at roster position `index`, signing the k-of-n digest.
    function _record(uint256 index, uint256 member, uint256 k) private view returns (bytes memory) {
        (bytes memory sig,) =
            WeakFalcon512.sign(101 * (member + 1), abi.encodePacked(_digest(_policy(k))), 1000 * k + member);
        return abi.encodePacked(uint8(index), _key(member), _path(index), sig);
    }

    function _proof(uint256 first, uint256 second) private view returns (bytes memory) {
        return bytes.concat(ACTION_HASH, _record(first, first, 2), _record(second, second, 2));
    }

    function _verify(uint256 k, bytes memory proof) private view returns (bool) {
        return quorum.verifyQuorum(tree[1], _digest(_policy(k)), _policy(k), proof);
    }

    function _flip(bytes memory data, uint256 at) private pure returns (bytes memory changed) {
        changed = bytes.concat(data);
        changed[at] ^= 0x01;
    }

    // ---------------------------------------------------------------- interface and code

    function testInterfaceAndProofLayout() public view {
        require(IQuorumVerifier.verifyQuorum.selector == bytes4(0xcf61b5e4), "selector");
        require(type(IQuorumVerifier).interfaceId == bytes4(0xcf61b5e4), "interface ID");
        require(quorum.supportsInterface(0xcf61b5e4), "IQuorumVerifier");
        require(quorum.supportsInterface(type(IERC165).interfaceId), "IERC165");
        require(!quorum.supportsInterface(0xffffffff), "ERC-165 sentinel");
        require(quorum.PUBLIC_KEY_BYTES() == 897 && quorum.SIGNATURE_BYTES() == 666, "field sizes");
        require(quorum.MAX_THRESHOLD() == 12 && quorum.ROSTER_SIZE() == 128, "limits");
        require(quorum.SIGNATURE_OFFSET() == SIGNATURE_OFFSET && quorum.RECORD_BYTES() == RECORD_BYTES, "layout");
        require(quorum.actionDigestFor(tree[1], _policy(2), ACTION_HASH) == _digest(_policy(2)), "digest");
        require(quorum.verifierCodeHash() == address(verifier).codehash, "code hash pin");
    }

    function testRuntimeProperties() public {
        bytes memory runtime = address(quorum).code;
        emit log_named_uint("DirectFalcon512QuorumErc8569Verifier runtime bytes", runtime.length);
        require(runtime.length <= EIP170_LIMIT, "EIP-170");
        require(_countCalls(runtime) == 1, "expected one verifier call");
    }

    function testConstructorRejectsEmptyAndDelegatedCode() public {
        address target = address(0x2000);
        vm.expectRevert(VerifierCall.InvalidVerifier.selector);
        new DirectFalcon512QuorumErc8569Verifier(IFalcon512Verifier(target));
        vm.etch(target, abi.encodePacked(hex"ef0100", address(verifier)));
        vm.expectRevert(VerifierCall.InvalidVerifier.selector);
        new DirectFalcon512QuorumErc8569Verifier(IFalcon512Verifier(target));
    }

    // ---------------------------------------------------------------- acceptance and signer set

    function testAcceptsEveryPairOfThree() public view {
        require(_verify(2, _proof(0, 1)), "0 and 1");
        require(_verify(2, _proof(0, 2)), "0 and 2");
        require(_verify(2, _proof(1, 2)), "1 and 2");
    }

    function testAcceptsLastRosterIndex() public {
        tree[255] = tree[128 + 2];
        tree[128 + 2] = 0;
        _buildTree();
        bytes memory proof = bytes.concat(ACTION_HASH, _record(0, 0, 2), _record(127, 2, 2));
        require(_verify(2, proof), "index 127");
    }

    function testRejectsDuplicateUnorderedAndAliasedSigners() public view {
        bytes memory first = _record(0, 0, 2);
        bytes memory second = _record(1, 1, 2);
        require(_verify(2, bytes.concat(ACTION_HASH, first, second)), "control");
        require(!_verify(2, bytes.concat(ACTION_HASH, first, first)), "duplicate signer");
        require(!_verify(2, bytes.concat(ACTION_HASH, second, first)), "descending signers");
        second[0] = 0x81;
        require(!_verify(2, bytes.concat(ACTION_HASH, first, second)), "aliased index");
    }

    function testRejectsOneKeyEnrolledTwice() public {
        tree[128 + 5] = tree[128];
        _buildTree();
        require(_verify(1, bytes.concat(ACTION_HASH, _record(5, 0, 1))), "second enrollment is a member");
        bytes memory proof = bytes.concat(ACTION_HASH, _record(0, 0, 2), _record(5, 0, 2));
        require(!_verify(2, proof), "one key counted twice");
    }

    function testRejectsNonmemberBeforeCallingVerifier() public {
        // Member 3 signs correctly but is not enrolled. The first record is valid.
        bytes memory proof = bytes.concat(ACTION_HASH, _record(0, 0, 2), _record(3, 3, 2));
        vm.expectCall(address(verifier), abi.encodePacked(IFalcon512Verifier.verify.selector), 0);
        require(!_verify(2, proof), "outsider");
    }

    function testRejectsChangedPath() public view {
        bytes memory proof = _proof(0, 1);
        for (uint256 i; i < 7; ++i) {
            require(!_verify(2, _flip(proof, 32 + RECORD_BYTES + 898 + 32 * i)), "changed sibling");
        }
    }

    // ---------------------------------------------------------------- statement binding and signatures

    function testRejectsInvalidSignatureInEitherRecord() public view {
        bytes memory proof = _proof(0, 1);
        for (uint256 i; i < 2; ++i) {
            uint256 at = 32 + i * RECORD_BYTES + SIGNATURE_OFFSET;
            require(!_verify(2, _flip(proof, at)), "signature header");
            require(!_verify(2, _flip(proof, at + 1)), "nonce");
            require(!_verify(2, _flip(proof, at + 665)), "padding");
            require(!_verify(2, _flip(proof, at - SIGNATURE_OFFSET + 1)), "public key");
        }
        require(_verify(2, proof), "restored proof");
    }

    function testRejectsWrongStatement() public view {
        bytes memory proof = _proof(0, 1);
        uint256 policy = _policy(2);
        bytes32 digest = _digest(policy);
        require(!quorum.verifyQuorum(tree[1] ^ bytes32(uint256(1)), digest, policy, proof), "root");
        require(!quorum.verifyQuorum(tree[1], digest ^ bytes32(uint256(1)), policy, proof), "digest");
        require(!quorum.verifyQuorum(tree[1], digest, policy, _flip(proof, 0)), "action hash");
        // A consistent digest for another epoch passes the header check, so the signatures must fail.
        uint256 nextEpoch = policy + (uint256(1) << 96);
        require(!quorum.verifyQuorum(tree[1], digest, nextEpoch, proof), "policy binding");
        require(!quorum.verifyQuorum(tree[1], _digest(nextEpoch), nextEpoch, proof), "signature binding");
    }

    function testRejectsUnsupportedPolicies() public view {
        bytes memory proof = _proof(0, 1);
        uint256 policy = _policy(2);
        uint256[7] memory unsupported = [
            policy | (uint256(1) << 240),
            policy ^ (uint256(3) << 248),
            policy ^ (uint256(1) << 96),
            policy | 1,
            _policy(0),
            _policy(1),
            _policy(3)
        ];
        for (uint256 i; i < unsupported.length; ++i) {
            uint256 invalid = unsupported[i];
            require(!quorum.verifyQuorum(tree[1], _digest(invalid), invalid, proof), "unsupported policy");
        }
        bytes memory thirteen = new bytes(32 + 13 * RECORD_BYTES);
        require(!_verify(13, thirteen), "threshold above twelve");
    }

    function testRejectsMalformedProofLength() public view {
        bytes memory proof = _proof(0, 1);
        require(!_verify(2, bytes.concat(proof, hex"00")), "trailing byte");
        assembly ("memory-safe") {
            mstore(proof, sub(mload(proof), 1))
        }
        require(!_verify(2, proof), "truncated");
        require(!_verify(1, ""), "empty");
    }

    // ---------------------------------------------------------------- dependency and delegation

    function testVerifierFailureModesReturnFalse() public {
        bytes memory proof = bytes.concat(ACTION_HASH, _record(0, 0, 1));
        require(_verifyWith(hex"600160005260206000f3", proof), "always-true control");
        require(!_verifyWith(hex"60006000fd", proof), "revert");
        require(!_verifyWith(hex"600160005260206000fd", proof), "revert carrying true");
        require(!_verifyWith(hex"00", proof), "empty return data");
        require(!_verifyWith(hex"600260005260206000f3", proof), "noncanonical bool");
        require(!_verifyWith(hex"600160005260406000f3", proof), "extra word");
    }

    function _verifyWith(bytes memory code, bytes memory proof) private returns (bool) {
        address target = address(0x3000);
        vm.etch(target, code);
        DirectFalcon512QuorumErc8569Verifier direct =
            new DirectFalcon512QuorumErc8569Verifier(IFalcon512Verifier(target));
        return direct.verifyQuorum(tree[1], _digest(_policy(1)), _policy(1), proof);
    }

    function testVerifierCodeChangeReturnsFalse() public {
        bytes memory proof = bytes.concat(ACTION_HASH, _record(0, 0, 1));
        require(_verify(1, proof), "control");
        vm.etch(address(verifier), hex"600160005260206000f3");
        require(!_verify(1, proof), "code hash pin");
    }

    function testDelegatedExecutionReturnsFalse() public {
        address eoa = address(0x4001);
        vm.etch(eoa, abi.encodePacked(hex"ef0100", address(quorum)));
        DirectFalcon512QuorumErc8569Verifier delegated = DirectFalcon512QuorumErc8569Verifier(eoa);
        require(delegated.SELF() == address(quorum), "delegation reaches the verifier");
        bytes memory proof = bytes.concat(ACTION_HASH, _record(0, 0, 1));
        require(!delegated.verifyQuorum(tree[1], _digest(_policy(1)), _policy(1), proof), "delegated execution");
    }

    // ---------------------------------------------------------------- gas

    /// @dev Direct call with a weak-key signature, for comparison with the KAT measurement.
    function testGasDirectOneSignatureWeakKey() public {
        bytes memory message = abi.encodePacked(_digest(_policy(2)));
        (bytes memory sig, uint256 permutations) = WeakFalcon512.sign(101, message, 2000);
        bytes memory key = _key(0);
        bool valid = verifier.verify(key, message, sig);
        uint256 used = _lastExecution();
        require(valid, "weak signature rejected");
        emit log_named_uint("SHAKE256 permutations", permutations);
        _report("direct 1-sig, weak key", used, abi.encodeCall(verifier.verify, (key, message, sig)));
    }

    function testGasQuorumOneOfThree() public {
        _measure("quorum 1-of-3", 1, bytes.concat(ACTION_HASH, _record(0, 0, 1)));
    }

    function testGasQuorumTwoOfThree() public {
        for (uint256 member; member < 2; ++member) {
            (, uint256 permutations) =
                WeakFalcon512.sign(101 * (member + 1), abi.encodePacked(_digest(_policy(2))), 2000 + member);
            emit log_named_uint("SHAKE256 permutations", permutations);
        }
        _measure("quorum 2-of-3", 2, _proof(0, 1));
    }

    function _measure(string memory name, uint256 k, bytes memory proof) private {
        require(proof.length == 32 + k * RECORD_BYTES, "proof length");
        uint256 policy = _policy(k);
        bytes32 digest = _digest(policy);
        bytes32 root = tree[1];
        bool valid = quorum.verifyQuorum(root, digest, policy, proof);
        uint256 used = _lastExecution();
        require(valid, "quorum rejected");
        emit log_named_uint(string.concat(name, " proof bytes"), proof.length);
        _report(name, used, abi.encodeCall(quorum.verifyQuorum, (root, digest, policy, proof)));
    }
}
