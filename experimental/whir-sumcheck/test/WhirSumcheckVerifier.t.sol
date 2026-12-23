// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;
import {WhirSumcheckVerifier} from "../contracts/WhirSumcheckVerifier.sol";

interface Vm {
    function readFileBinary(string calldata path) external view returns (bytes memory);
    function lastCallGas() external view returns (uint64, uint64, uint64, int64, uint64);
}

contract WhirSumcheckVerifierTest {
    Vm constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));
    event log_named_uint(string key, uint256 value);
    WhirSumcheckVerifier verifier;

    function setUp() public {
        verifier = new WhirSumcheckVerifier();
    }

    function fixture(string memory name) private view returns (bytes memory s, bytes memory proof) {
        string memory base = string.concat("experimental/whir-sumcheck/fixtures/", name);
        try vm.readFileBinary(string.concat(base, ".public")) returns (bytes memory data) {
            s = data;
        } catch {
            base = string.concat("fixtures/", name);
            s = vm.readFileBinary(string.concat(base, ".public"));
        }
        proof = vm.readFileBinary(string.concat(base, ".bin"));
    }

    function measure(string memory name) private {
        (bytes memory s, bytes memory proof) = fixture(name);
        bytes memory input = abi.encodeCall(verifier.verify, (s, proof));
        uint256 tokens;
        assembly {
            let ptr := add(input, 32)
            let end := add(ptr, mload(input))
            for {} lt(ptr, end) { ptr := add(ptr, 1) } {
                tokens := add(tokens, sub(4, mul(3, iszero(byte(0, mload(ptr))))))
            }
        }
        require(verifier.verify(s, proof));
        (, uint64 exec,,,) = vm.lastCallGas();
        (bool success, bytes memory output) = address(verifier).call(input);
        (, uint64 txGas,,,) = vm.lastCallGas();
        require(success && abi.decode(output, (bool)));
        uint256 floor = 21000 + 10 * tokens;
        uint256 standard = 21000 + 4 * tokens + exec;
        emit log_named_uint("proof", proof.length);
        emit log_named_uint("calldata", input.length);
        emit log_named_uint("tokens", tokens);
        emit log_named_uint("verify STATICCALL", exec);
        emit log_named_uint("tx CALL", txGas);
        emit log_named_uint("floor", floor);
        emit log_named_uint("total", standard > floor ? standard : floor);
        emit log_named_uint("runtime", address(verifier).code.length);
        require(address(verifier).code.length <= 24576);
        require(txGas == (standard > floor ? standard : floor), "run with --isolate");
    }

    function testRate4Digest32Target128() public {
        measure("2-32-128");
    }

    function testRate4Digest32Target160() public {
        measure("2-32-160");
    }

    function testRate4Digest40Target128() public {
        measure("2-40-128");
    }

    function testRate4Digest40Target160() public {
        measure("2-40-160");
    }

    function testRate4Digest48Target128() public {
        measure("2-48-128");
    }

    function testRate4Digest48Target160() public {
        measure("2-48-160");
    }

    function testRate8Digest32Target128() public {
        measure("3-32-128");
    }

    function testRate8Digest32Target160() public {
        measure("3-32-160");
    }

    function testRate8Digest40Target128() public {
        measure("3-40-128");
    }

    function testRate8Digest40Target160() public {
        measure("3-40-160");
    }

    function testRate8Digest48Target128() public {
        measure("3-48-128");
    }

    function testRate8Digest48Target160() public {
        measure("3-48-160");
    }

    function reject(bytes memory s, bytes memory proof) private view {
        (bool success,) = address(verifier).staticcall(abi.encodeCall(verifier.verify, (s, proof)));
        require(!success, "accepted malformed proof");
    }

    // First transition for the 32-byte digest fixture. The wire encodes
    // four cubics, a root, a new OOD answer, then the nonce.
    uint256 constant NONCE = 4 * 128 + 32 + 32;

    function tamper(uint256 offset) private view {
        (bytes memory s, bytes memory proof) = fixture("3-32-128");
        proof[offset] ^= 0x01;
        reject(s, proof);
    }

    function testRejectSumcheck() public view {
        tamper(32);
    }

    function testRejectOOD() public view {
        tamper(NONCE - 1);
    }

    function testRejectNonce() public view {
        tamper(NONCE + 7);
    }

    function testRejectShiftEvaluation() public view {
        tamper(NONCE + 8);
    }

    function testRejectMerkleSibling() public view {
        (bytes memory s, bytes memory proof) = fixture("3-40-160");
        proof[proof.length - 1] ^= 0x01;
        reject(s, proof);
    }

    function testRejectNoncanonical() public view {
        (bytes memory s, bytes memory proof) = fixture("3-32-128");
        bytes8 invalid = bytes8(uint64(0xffffffff00000001));
        for (uint256 i; i < 8; i++) {
            proof[i + 24] = invalid[i];
        }
        reject(s, proof);
    }

    function testRejectWrongClaim() public view {
        (bytes memory s, bytes memory proof) = fixture("3-48-160");
        s[4 + 48 + 96 + 31] ^= 0x01;
        reject(s, proof);
    }

    function testRejectTrailing() public view {
        (bytes memory s, bytes memory proof) = fixture("3-32-128");
        reject(s, bytes.concat(proof, hex"00"));
    }

    function testRejectTruncated() public view {
        (bytes memory s, bytes memory proof) = fixture("3-32-128");
        assembly { mstore(proof, sub(mload(proof), 1)) }
        reject(s, proof);
    }
}
