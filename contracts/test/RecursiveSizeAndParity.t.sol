// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;
import {RecursiveBase} from "./RecursiveVerifierVectors.t.sol";
import {TransactionCost} from "./E2EAggregatorEntryPointV2.t.sol";

contract RecursiveSizeAndParity is RecursiveBase {
    function testRuntime() public {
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
        string memory path = string.concat("/", name, ".sol/", name, ".json");
        string memory a = string.concat("./out", path);
        string memory b = string.concat("./out-osaka", path);
        require(vm.exists(a) || vm.exists(b));
        bytes memory code = vm.parseJsonBytes(vm.readFile(vm.exists(a) ? a : b), ".deployedBytecode.object");
        require(code.length <= 24576);
        if (vm.exists(a) && vm.exists(b)) {
            require(keccak256(code) == keccak256(vm.parseJsonBytes(vm.readFile(b), ".deployedBytecode.object")));
        }
    }

    function testArtifacts() public view {
        _check("P2SpxRecursiveBatchVerifier");
        _check("WrapBindingAndAir");
        _check("RecAirEval");
        _check("StarkBatchAggregatorV2");
        _check("K384Multiproof");
        _check("BatchBridgeV2");
    }

    function testFloor() public pure {
        (uint256 standard, uint256 floor) = TransactionCost.totals(hex"0001ff00", 59);
        require(standard == 21099 && floor == 21100);
        (standard, floor) = TransactionCost.totals(hex"0001ff00", 61);
        require(standard == 21101 && floor == 21100);
    }
}
