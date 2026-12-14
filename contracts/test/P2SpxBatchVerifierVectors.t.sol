// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {TestBase, Meta} from "./TestBase.sol";

contract P2SpxBatchVerifierVectors is TestBase {
    function check(uint256 count) internal {
        (Meta.Vector memory v, bytes memory proof) = vector(count);
        require(verifier.verifyProof(v.publicInputsHash, proof), v.name);
        uint256 used = callGas();
        bytes memory data = abi.encodeCall(verifier.verifyProof, (v.publicInputsHash, proof));
        uint256 tokens;
        unchecked {
            for (uint256 i; i < data.length; ++i) {
                tokens += data[i] == 0 ? 1 : 4;
            }
        }
        uint256 floor = 21000 + 10 * tokens;
        uint256 normal = 21000 + 4 * tokens + used;
        emit log_named_uint("proof bytes", proof.length);
        emit log_named_uint("verifyProof", used);
        emit log_named_uint("EIP-7623 floor", floor);
        emit log_named_uint("transaction gas", normal > floor ? normal : floor);
    }

    function testN1() public {
        check(1);
    }

    function testN2() public {
        check(2);
    }

    function testN3() public {
        check(3);
    }

    function testN4() public {
        check(4);
    }
}
