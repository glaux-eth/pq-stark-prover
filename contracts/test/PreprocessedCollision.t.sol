// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {TestBase, Meta} from "./TestBase.sol";
import {P2SpxBatchVerifier} from "../src/P2SpxBatchVerifier.sol";
import {P2SpxPrecomputed as C} from "../src/generated/P2SpxPrecomputed.sol";
import {KeccakMultiproof as Merkle} from "../src/lib/KeccakMultiproof.sol";

contract CollisionHarness is P2SpxBatchVerifier {
    constructor(bytes32[3] memory roots, address air)
        P2SpxBatchVerifier(Meta.PROGRAM_ID, Meta.SCHEME_ID, 16, 19, 24, roots, air)
    {}

    function check(bytes calldata proof) external pure {
        // Same sorted queries as preprocessed_collision in the Rust prover.
        uint256[] memory queries = new uint256[](3);
        queries[0] = 7;
        queries[1] = PERIOD + 6;
        queries[2] = PERIOD + 7;
        uint256[] memory ids = _project(queries, PERIOD);
        require(ids.length == 2 && ids[0] == 6 && ids[1] == 7);
        uint256 end = Merkle.read(proof, 0, C.PREPROCESSED_ROOT_V1_N4, 255, PERIOD, 304, ids);
        require(end != 0 && end == proof.length);

        bytes32[3] memory leaves;
        for (uint256 i; i < queries.length; ++i) {
            uint256 index = _index(ids, queries[i] % PERIOD);
            require(index == (i == 1 ? 0 : 1));
            uint256 at = 4 + 304 * index;
            leaves[i] = keccak256(proof[at:at + 304]);
        }
        require(leaves[0] == leaves[2] && leaves[0] != leaves[1]);
    }
}

contract PreprocessedCollision is TestBase {
    function testPreprocessedCollision() public {
        address harness = deploy("PreprocessedCollision.t.sol:CollisionHarness", abi.encode(roots(), air));
        CollisionHarness(harness).check(vm.parseBytes(vm.readLine("../vectors/preprocessed-n4.hex")));
    }
}
