// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;
import {SlhRecursiveBase} from "./SlhRecursiveVerifierVectors.t.sol";

import {KernelExample} from "./RecursiveKernels.t.sol";
import {RecursiveAir as A} from "../src/lib/RecursiveAir.sol";
import {SlhRecursivePrecomputed as S} from "../src/generated/SlhRecursivePrecomputed.sol";
import {SlhRecursiveRuntime as R} from "../src/generated/SlhRecursiveRuntime.sol";

contract SlhRecursiveSizeAndParity is SlhRecursiveBase {
    function testRuntime() public {
        require(address(recursive).codehash == R.SLH_VERIFIER_HASH);
        address[3] memory targets = [address(recursive), recursive.WRAP(), recursive.REC()];
        for (uint256 i; i < 3; ++i) {
            uint256 n = targets[i].code.length;
            emit log_named_uint("runtime bytes", n);
            require(n > 23 && n <= 24576);
        }
        require(recursive.WRAP().codehash == recursive.WRAP_HASH());
        require(recursive.REC().codehash == recursive.REC_HASH());
    }

    function _check(string memory name) private view {
        string memory suffix = string.concat("/", name, ".sol/", name, ".json");
        string memory a = string.concat("./out", suffix);
        string memory b = string.concat("./out-osaka", suffix);
        require(vm.exists(a) || vm.exists(b));
        bytes memory code = vm.parseJsonBytes(vm.readFile(vm.exists(a) ? a : b), ".deployedBytecode.object");
        require(code.length <= 24576);
        if (vm.exists(a) && vm.exists(b)) {
            require(keccak256(code) == keccak256(vm.parseJsonBytes(vm.readFile(b), ".deployedBytecode.object")));
        }
    }

    function testArtifacts() public view {
        _check("SlhRecursiveBatchVerifier");
        _check("SlhWrapBindingAndAir");
        _check("SlhRecAirEval");
        _check("StarkBatchAggregatorSlh");
        _check("K384Multiproof");
        _check("BatchBridgeSlh");
    }
}

contract SlhRecKernelVectors is KernelExample {
    function testRecResiduals() public pure {
        uint256[] memory r = example(S.SLH_REC_SIZE, 280);
        r[280] = 32 << 128;
        r[281] = 0x22e1fbf03f8b95d6 << 128;
        for (uint256 i; i < 282; ++i) {
            r[i] = A.wide(r[i]);
        }
        require(S.evalSlhRec(r, ALPHA) == S.SLH_REC_EXAMPLE);
    }
}
