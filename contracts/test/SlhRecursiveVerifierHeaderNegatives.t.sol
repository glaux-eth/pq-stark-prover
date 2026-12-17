// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;
import {SlhRecursiveBase} from "./SlhRecursiveVerifierVectors.t.sol";
import {StarkBatchAggregatorSlh as Aggregator} from "./StarkBatchAggregatorSlh.sol";

interface JsonVm {
    function readFile(string calldata path) external view returns (string memory);
    function toString(uint256 value) external pure returns (string memory);
    function parseJsonUint(string calldata json, string calldata key) external pure returns (uint256);
    function parseJsonInt(string calldata json, string calldata key) external pure returns (int256);
    function parseJsonBool(string calldata json, string calldata key) external pure returns (bool);
    function parseJsonString(string calldata json, string calldata key) external pure returns (string memory);
    function parseJsonBytes32(string calldata json, string calldata key) external pure returns (bytes32);
    function parseJsonBytes(string calldata json, string calldata key) external pure returns (bytes memory);
}

/// @notice Replays the external header corpus in vectors/slh/header-negatives/cases.json.
/// @dev Each case XORs one ABI word of the 352-byte header prefix. The mutated bytes go to verifyProof with their
/// recomputed publicInputsHash and, unchanged, to submitBatch as raw calldata, so dirty high bits reach the decoder.
contract SlhRecursiveVerifierHeaderNegatives is SlhRecursiveBase {
    JsonVm internal constant json = JsonVm(0x7109709ECfa91a80626fF3989D68f67F5b1DD12D);
    string internal constant CASES = "../vectors/slh/header-negatives/cases.json";
    uint256 internal constant PER_FIXTURE = 26;

    struct Run {
        bytes32 pinnedHash;
        Aggregator agg;
        Aggregator.BatchHeader header;
        uint256 seen;
        uint256 controls;
        uint256 flipped;
        uint256 dirty;
    }

    function setupAggregator(Aggregator.BatchHeader memory h) private returns (Aggregator agg) {
        vm.warp(h.validUntil - 1 days);
        vm.chainId(h.chainId);
        address template = deploy(
            "StarkBatchAggregatorSlh.sol:StarkBatchAggregatorSlh",
            abi.encode(h.entryPoint, recursive, address(recursive).codehash, h.programId, 0)
        );
        vm.etch(h.aggregator, template.code);
        return Aggregator(h.aggregator);
    }

    function key(uint256 i, string memory field) private pure returns (string memory) {
        return string.concat(".cases[", json.toString(i), "].", field);
    }

    function fixtureIndex(uint256 n) private pure returns (uint256) {
        return n == 5 ? 0 : n == 16 ? 1 : n == 64 ? 2 : 3;
    }

    function mutate(bytes memory pinned, int256 at, bytes32 mask) private pure returns (bytes memory p) {
        p = bytes.concat(pinned);
        if (at < 0) return p;
        require(at < 11 && mask != 0);
        // forge-lint: disable-next-line(unsafe-typecast)
        uint256 offset = 32 + 32 * uint256(at);
        assembly ("memory-safe") {
            let ptr := add(p, offset)
            mstore(ptr, xor(mload(ptr), mask))
        }
    }

    /// @dev abi.encodeCall cleans the header, so overwrite its 11 words with the possibly dirty proof prefix.
    function submitCall(Aggregator.BatchHeader memory pinned, bytes memory p) private pure returns (bytes memory data) {
        data = abi.encodeCall(Aggregator.submitBatch, (pinned, p));
        assembly ("memory-safe") { mcopy(add(data, 36), add(p, 32), 352) }
    }

    function selectorOf(bytes memory revertData) private pure returns (bytes memory) {
        return revertData.length < 4 ? revertData : bytes.concat(bytes4(revertData));
    }

    function submit(string memory doc, uint256 i, bytes memory p, bool control, Run memory r) private {
        Aggregator agg = r.agg;
        (bool ok, bytes memory ret) = address(agg).call(submitCall(r.header, p));
        if (control) {
            require(ok && abi.decode(ret, (bytes32)) == agg.hashHeader(r.header), "control submitBatch");
            ++r.controls;
            return;
        }
        bytes memory expected = json.parseJsonBytes(doc, key(i, "submitBatch.revertData"));
        require(!ok && keccak256(ret) == keccak256(expected), "submitBatch revert");
        bytes memory sel = json.parseJsonBytes(doc, key(i, "submitBatch.selector"));
        require(keccak256(sel) == keccak256(selectorOf(ret)), "selector");
        if (uint256(json.parseJsonBytes32(doc, key(i, "xorMask"))) == 2) ++r.flipped;
        else ++r.dirty;
    }

    function check(string memory doc, uint256 i, bytes memory pinned, Run memory r) private {
        int256 at = json.parseJsonInt(doc, key(i, "word"));
        bytes memory p = mutate(pinned, at, json.parseJsonBytes32(doc, key(i, "xorMask")));
        bytes32 h = publicHash(p);
        bool control = at < 0;
        // Independent path: the generator's pure Python Keccak.
        require(h == json.parseJsonBytes32(doc, key(i, "mutatedPublicInputsHash")), "python publicInputsHash");
        require(control == (h == r.pinnedHash), "hash moved");

        // Entry point 1: the verifier returns a boolean and never reverts on a mutated header.
        bool accepts = json.parseJsonBool(doc, key(i, "verifyProof.accepts"));
        require(accepts == control, "corpus control flag");
        require(recursive.verifyProof(h, p) == accepts, "verifyProof");
        if (!control) require(!recursive.verifyProof(r.pinnedHash, p), "stale hash");

        // Entry point 2: exact revert data, including the empty ABI validator revert.
        submit(doc, i, p, control, r);
        ++r.seen;
    }

    function corpus(uint256 n) private {
        string memory doc = json.readFile(CASES);
        string memory name = string.concat("n", json.toString(n));
        bytes memory pinned = vector(n);
        Run memory r;
        r.pinnedHash = publicHash(pinned);
        r.header = abi.decode(pinned, (Aggregator.BatchHeader));
        string memory fx = string.concat(".fixtures[", json.toString(fixtureIndex(n)), "]");
        require(keccak256(bytes(json.parseJsonString(doc, string.concat(fx, ".name")))) == keccak256(bytes(name)));
        require(json.parseJsonBytes32(doc, string.concat(fx, ".pinnedPublicInputsHash")) == r.pinnedHash, "pinned");
        Aggregator agg = setupAggregator(r.header);
        r.agg = agg;
        require(agg.publicInputsHash(r.header) == r.pinnedHash);
        require(json.parseJsonBytes32(doc, string.concat(fx, ".headerHash")) == agg.hashHeader(r.header));

        uint256 count = json.parseJsonUint(doc, ".caseCount");
        for (uint256 i; i < count; ++i) {
            if (keccak256(bytes(json.parseJsonString(doc, key(i, "fixture")))) != keccak256(bytes(name))) continue;
            check(doc, i, pinned, r);
        }
        require(r.seen == PER_FIXTURE && r.controls == 1 && r.flipped == 11 && r.dirty == 14, "coverage");
        emit log_named_uint("cases", r.seen);
        emit log_named_uint("entry point runs", 2 * r.seen);
    }

    function testShape() public view {
        string memory doc = json.readFile(CASES);
        require(json.parseJsonUint(doc, ".caseCount") == 4 * PER_FIXTURE);
        for (uint256 w; w < 11; ++w) {
            string memory k = string.concat(".words[", json.toString(w), "].index");
            require(json.parseJsonUint(doc, k) == w);
        }
    }

    function testPaddedTwoKeys() public {
        corpus(5);
    }

    function test16() public {
        corpus(16);
    }

    function test64() public {
        corpus(64);
    }

    function test128() public {
        corpus(128);
    }
}
