// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {TestBase, Meta} from "./TestBase.sol";

contract P2SpxBatchVerifierNegative is TestBase {
    uint256 constant SUFFIX = 352 + 118;
    uint256 constant SUFFIX2 = 352 + 151; // One record with two keys.
    uint256 constant SUFFIX3 = 352 + 3 * 118;
    uint256 constant SUFFIX4 = 352 + 4 * 118;
    uint256 constant POLY = SUFFIX + 2772 + 3 * 32;
    uint256 constant NONCE = POLY + 16 * 16;

    function reject(bytes32 publicHash, bytes memory proof) private view {
        require(!verifier.verifyProof(publicHash, proof), "accepted invalid proof");
    }

    function flip(uint256 at) private view {
        flip(1, at);
    }

    function flip(uint256 count, uint256 at) private view {
        (Meta.Vector memory v, bytes memory proof) = vector(count);
        proof[at] ^= 0x01;
        reject(v.publicInputsHash, proof);
    }

    // Rebind the public hash so malformed headers actually reach their field checks.
    function header(uint256 at, bytes1 value) private view {
        (, bytes memory proof) = vector(1);
        proof[at] = value;
        rejectHeader(proof);
    }

    function rejectHeader(bytes memory proof) private view {
        bytes32 hash;
        assembly ("memory-safe") { hash := keccak256(add(proof, 32), 352) }
        reject(keccak256(abi.encode(Meta.PROGRAM_ID, hash)), proof);
    }

    function testPublicHash() public view {
        (, bytes memory p) = vector(1);
        reject(bytes32(0), p);
    }

    function testCrossVectorPublicHash() public view {
        (, bytes memory p) = vector(1);
        reject(Meta.get(4).publicInputsHash, p);
    }

    function testWrongProgram() public view {
        header(288, 0);
    }

    function testDirtyChainId() public view {
        header(32, 0x01);
    }

    function testDirtyEntryPoint() public view {
        header(64, 0x01);
    }

    function testDirtyAggregator() public view {
        header(96, 0x01);
    }

    function testDirtyBatchSeq() public view {
        header(128, 0x01);
    }

    function testVersion() public view {
        header(31, 0x02);
    }

    function testEmptyBatch() public view {
        header(223, 0);
    }

    function testTooManyOps() public view {
        header(223, 0x05);
    }

    function testRoot() public view {
        header(224, 0);
    }

    function testZeroSeq() public view {
        header(159, 0);
    }

    function testDirtyExpiry() public view {
        header(256, 0x80);
    }

    function testZeroValidUntil() public view {
        (, bytes memory p) = vector(1);
        for (uint256 i = 256; i < 288; ++i) {
            p[i] = 0;
        }
        rejectHeader(p);
    }

    function testKeyCount() public view {
        flip(436);
    }

    function testKeyTag() public view {
        flip(437);
    }

    function testUnsorted() public view {
        (Meta.Vector memory v, bytes memory p) = vector(2);
        for (uint256 i = 437; i < 470; ++i) {
            (p[i], p[i + 33]) = (p[i + 33], p[i]);
        }
        reject(v.publicInputsHash, p);
    }

    function testWrongB() public view {
        flip(SUFFIX + 1);
    }

    function testWrongQ() public view {
        flip(SUFFIX + 2);
    }

    function testWrongG() public view {
        flip(SUFFIX + 3);
    }

    function testGrinding() public view {
        flip(NONCE + 7);
    }

    function testTraceRoot() public view {
        flip(SUFFIX + 4);
    }

    function testQuotientRoot() public view {
        flip(SUFFIX + 36);
    }

    function testFriRoundZeroRoot() public view {
        flip(SUFFIX + 2772);
    }

    function testFriRoundZeroLeaf() public view {
        flip(tree(3) + 4 + 7);
    }

    function testCurrent() public view {
        flip(SUFFIX + 68 + 7);
    }

    function testNext() public view {
        flip(SUFFIX + 1060 + 7);
    }

    function testQuotientOod() public view {
        flip(SUFFIX + 2052 + 7);
    }

    function testFixedStart() public view {
        flip(SUFFIX + 2164 + 5 * 16 + 7);
    }

    function testFixedFinish() public view {
        flip(SUFFIX + 2164 + 35 * 16 + 7);
    }

    function testFinalPolynomial() public view {
        flip(POLY + 7);
    }

    function testN2FinalPolynomial() public view {
        // Last of eight Fp2 coefficients after four round roots.
        flip(2, SUFFIX2 + 2772 + 4 * 32 + 7 * 16 + 7);
    }

    function testN3PaddedPublicOod() public view {
        // Column 12 binds the first message word, repeated in slot four.
        flip(3, SUFFIX3 + 68 + 12 * 16 + 7);
    }

    function testN3BatchRoot() public view {
        (, bytes memory p) = vector(3);
        p[224] ^= 0x01;
        rejectHeader(p);
    }

    function testN4Current() public view {
        flip(4, SUFFIX4 + 68 + 7);
    }

    // Both vectors end with the last authentication sibling of the arity-4 round.
    function flipFri4Sibling(uint256 count) private view {
        (Meta.Vector memory v, bytes memory p) = vector(count);
        p[p.length - 1] ^= 0x01;
        reject(v.publicInputsHash, p);
    }

    function testN2Fri4Sibling() public view {
        flipFri4Sibling(2);
    }

    function testN4Fri4Sibling() public view {
        flipFri4Sibling(4);
    }

    function testTrailing() public view {
        (Meta.Vector memory v, bytes memory p) = vector(1);
        reject(v.publicInputsHash, bytes.concat(p, hex"00"));
    }

    function testTruncated() public view {
        (Meta.Vector memory v, bytes memory p) = vector(1);
        assembly ("memory-safe") { mstore(p, sub(mload(p), 1)) }
        reject(v.publicInputsHash, p);
    }

    function testFuzzTruncation(uint32 length) public view {
        (Meta.Vector memory v, bytes memory p) = vector(1);
        uint256 n = length % p.length;
        assembly ("memory-safe") { mstore(p, n) }
        reject(v.publicInputsHash, p);
    }

    function noncanonical(uint256 at) private view {
        (Meta.Vector memory v, bytes memory p) = vector(1);
        for (uint256 i; i < 8; ++i) {
            p[at + i] = bytes8(0xffffffff00000001)[i];
        }
        reject(v.publicInputsHash, p);
    }

    function testNoncanonicalKey() public view {
        noncanonical(438);
    }

    function testNoncanonicalOod() public view {
        noncanonical(SUFFIX + 68);
    }

    function testNoncanonicalFixed() public view {
        noncanonical(SUFFIX + 2164);
    }

    function testNoncanonicalPoly() public view {
        noncanonical(POLY);
    }

    function testNoncanonicalMain() public view {
        noncanonical(NONCE + 12);
    }

    function testNoncanonicalPrep() public view {
        noncanonical(tree(2) + 4);
    }

    function testNoncanonicalQuotient() public view {
        noncanonical(tree(1) + 4);
    }

    function testNoncanonicalFri() public view {
        noncanonical(tree(3) + 4);
    }

    // Each next length prefix follows the preceding tree's last sibling.
    function tree(uint256 number) private view returns (uint256 at) {
        (, bytes memory p) = vector(1);
        at = NONCE + 8;
        for (uint256 i; i < number; ++i) {
            uint256 length;
            assembly ("memory-safe") { length := shr(224, mload(add(add(p, 32), at))) }
            at += 4 + length;
        }
    }

    function testMainSibling() public view {
        flip(tree(1) - 1);
    }

    function testQuotientSibling() public view {
        flip(tree(2) - 1);
    }

    function testPreprocessedSibling() public view {
        flip(tree(3) - 1);
    }

    function testFriSibling() public view {
        flip(tree(4) - 1);
    }

    function testLastFriSibling() public view {
        flip(tree(6) - 1);
    }

    function testOversizedMultiproof() public view {
        flip(tree(0));
    }

    function testWrongMultiproofConsumption() public view {
        flip(tree(1) + 3);
    }
}
