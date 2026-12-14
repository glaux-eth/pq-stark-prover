// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {TestBase, Meta} from "./TestBase.sol";
import {GoldilocksExt2 as F} from "../src/lib/GoldilocksExt2.sol";

contract Configuration is TestBase {
    function create(bytes memory args) private returns (address result) {
        bytes memory init = bytes.concat(vm.getCode("P2SpxBatchVerifier.sol:P2SpxBatchVerifier"), args);
        assembly ("memory-safe") { result := create(0, add(init, 32), mload(init)) }
    }

    function testInvalidParameters() public {
        bytes32 id = Meta.PROGRAM_ID;
        bytes32[3] memory r = roots();
        require(create(abi.encode(0, 3, 16, 19, 24, r, air)) == address(0));
        require(create(abi.encode(id, 1, 16, 19, 24, r, air)) == address(0));
        require(create(abi.encode(id, 3, 8, 19, 24, r, air)) == address(0));
        require(create(abi.encode(id, 3, 16, 0, 24, r, air)) == address(0));
        require(create(abi.encode(id, 3, 16, 18, 24, r, air)) == address(0));
        require(create(abi.encode(id, 3, 16, 19, 23, r, air)) == address(0));
        require(create(abi.encode(id, 3, 16, 19, 32, r, air)) != address(0));
        require(create(abi.encode(id, 3, 16, 19, 33, r, air)) == address(0));
        require(create(abi.encode(id, 3, 16, 19, 24, r, address(verifier))) == address(0));
        require(create(abi.encode(id, 3, 16, 38, 24, r, air)) != address(0));
        r[1] = 0;
        require(create(abi.encode(id, 3, 16, 19, 24, r, air)) == address(0));
    }

    function testPinnedRoots() public {
        bytes32[3] memory r = roots();
        (r[0], r[1]) = (r[1], r[0]);
        require(create(abi.encode(Meta.PROGRAM_ID, 3, 16, 19, 24, r, air)) == address(0));
        for (uint256 i; i < 3; ++i) {
            r = roots();
            r[i] ^= bytes32(uint256(1));
            require(create(abi.encode(Meta.PROGRAM_ID, 3, 16, 19, 24, r, air)) == address(0));
        }
    }

    function testFuzzField(uint64 a, uint64 b) public pure {
        if (!F.canonical(a) || !F.canonical(b) || (a == 0 && b == 0)) return;
        uint128 x = F.lift(a) | b;
        require(F.mul(x, F.inv(x)) == F.ONE);
        require(F.pow(x, F.P) == F.sub(F.lift(a), b));
        if (a != 0) require(mulmod(a, F.inverse(a), F.P) == 1);
    }
}
