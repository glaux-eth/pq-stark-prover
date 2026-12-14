// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {TestBase} from "./TestBase.sol";

contract SizeAndBytecodeParity is TestBase {
    event log_string(string value);

    function testHardfork() public {
        string memory version = vm.getEvmVersion();
        bytes32 fork = keccak256(bytes(version));
        require(fork == keccak256("prague") || fork == keccak256("osaka"), version);
        emit log_string(version);
    }

    function testRuntime() public {
        require(verifier.AIR_EVAL() == air);
        require(air.code.length > 0 && air.code.length <= 24576);
        require(address(verifier).code.length > 0 && address(verifier).code.length <= 24576);
        emit log_named_uint("P2SpxAirEval", air.code.length);
        emit log_named_uint("P2SpxBatchVerifier", address(verifier).code.length);
    }

    function check(string memory name) private view {
        string memory path = string.concat("/", name, ".sol/", name, ".json");
        string memory a = string.concat("./out", path);
        string memory b = string.concat("./out-osaka", path);
        bool hasA = vm.exists(a);
        bool hasB = vm.exists(b);
        require(hasA || hasB, name);
        bytes memory code = vm.parseJsonBytes(vm.readFile(hasA ? a : b), ".deployedBytecode.object");
        require(code.length <= 24576, name);
        if (hasA && hasB) {
            bytes memory osaka = vm.parseJsonBytes(vm.readFile(b), ".deployedBytecode.object");
            require(keccak256(code) == keccak256(osaka), name);
        }
    }

    function testArtifacts() public view {
        check("P2SpxBatchVerifier");
        check("P2SpxAirEval");
        check("P2SpxPrecomputed");
        check("GoldilocksExt2");
        check("KeccakMultiproof");
        check("BatchBridge");
        check("IStarkBatchVerifier");
    }
}
