// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;
import {Vm} from "./TestBase.sol";
import {P2SpxRecursiveBatchVerifier as Verifier} from "../src/P2SpxRecursiveBatchVerifier.sol";
import {RecAirEval} from "../src/RecAirEval.sol";
import {WrapBindingAndAir} from "../src/WrapBindingAndAir.sol";

abstract contract RecursiveBase {
    Vm internal constant vm = Vm(0x7109709ECfa91a80626fF3989D68f67F5b1DD12D);
    event log_named_uint(string key, uint256 value);
    Verifier internal recursive;

    function deploy(string memory name, bytes memory args) internal returns (address addr) {
        bytes memory init = bytes.concat(vm.getCode(name), args);
        assembly ("memory-safe") { addr := create(0, add(init, 32), mload(init)) }
        require(addr != address(0));
    }

    function setUp() public virtual {
        address wrap = deploy("WrapBindingAndAir.sol:WrapBindingAndAir", "");
        address rec = deploy("RecAirEval.sol:RecAirEval", "");
        recursive =
            Verifier(deploy("P2SpxRecursiveBatchVerifier.sol:P2SpxRecursiveBatchVerifier", abi.encode(wrap, rec)));
    }

    function vector(uint256 n) internal view returns (bytes memory) {
        return vm.readFileBinary(
            string.concat("../vectors/v2/n", n == 5 ? "5" : n == 16 ? "16" : n == 64 ? "64" : "128", ".bin")
        );
    }

    function publicHash(bytes memory p) internal pure returns (bytes32) {
        bytes32 h;
        assembly ("memory-safe") { h := keccak256(add(p, 32), 352) }
        return keccak256(abi.encode(keccak256("glaux.p2spx.stark.v2.scheme3"), h));
    }

    function callGas() internal view returns (uint256) {
        (, uint64 gasUsed,,,) = vm.lastCallGas();
        return gasUsed;
    }
}

contract RecursiveVerifierVectors is RecursiveBase {
    function check(uint256 n) internal {
        bytes memory p = vector(n);
        require(recursive.verifyProof(publicHash(p), p), "roundtrip");
        emit log_named_uint("verifyProof", callGas());
    }

    function testPaddedTwoKeys() public {
        check(5);
    }

    function test16() public {
        check(16);
    }

    function test64() public {
        check(64);
    }

    function test128() public {
        check(128);
    }
}
