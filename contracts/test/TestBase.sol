// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {P2SpxBatchVerifier} from "../src/P2SpxBatchVerifier.sol";
import {P2SpxPrecomputed as C} from "../src/generated/P2SpxPrecomputed.sol";
import {V1VectorMeta as Meta} from "./generated/V1VectorMeta.sol";

interface Vm {
    function getEvmVersion() external view returns (string memory);
    function getCode(string calldata artifact) external view returns (bytes memory);
    function readFileBinary(string calldata path) external view returns (bytes memory);
    function readFile(string calldata path) external view returns (string memory);
    function readLine(string calldata path) external returns (string memory);
    function parseBytes(string calldata value) external pure returns (bytes memory);
    function exists(string calldata path) external view returns (bool);
    function parseJsonBytes(string calldata json, string calldata key) external pure returns (bytes memory);
    function etch(address target, bytes calldata code) external;
    function chainId(uint256 id) external;
    function warp(uint256 time) external;
    function expectRevert(bytes calldata data) external;
    function expectRevert(bytes4 selector) external;
    function lastCallGas()
        external
        view
        returns (uint64 gasLimit, uint64 gasTotalUsed, uint64 gasMemoryUsed, int64 gasRefunded, uint64 gasRemaining);
}

abstract contract TestBase {
    Vm internal constant vm = Vm(0x7109709ECfa91a80626fF3989D68f67F5b1DD12D);
    event log_named_uint(string key, uint256 value);
    P2SpxBatchVerifier internal verifier;
    address internal air;

    function deploy(string memory artifact, bytes memory args) internal returns (address addr) {
        bytes memory init = bytes.concat(vm.getCode(artifact), args);
        assembly ("memory-safe") { addr := create(0, add(init, 32), mload(init)) }
        require(addr != address(0), "deployment failed");
    }

    function roots() internal pure returns (bytes32[3] memory) {
        return [C.PREPROCESSED_ROOT_V1_N1, C.PREPROCESSED_ROOT_V1_N2, C.PREPROCESSED_ROOT_V1_N4];
    }

    function setUp() public virtual {
        air = deploy("P2SpxAirEval.sol:P2SpxAirEval", "");
        verifier = P2SpxBatchVerifier(
            deploy(
                "P2SpxBatchVerifier.sol:P2SpxBatchVerifier",
                abi.encode(Meta.PROGRAM_ID, Meta.SCHEME_ID, 16, 19, 24, roots(), air)
            )
        );
    }

    function vector(uint256 count) internal view returns (Meta.Vector memory v, bytes memory p) {
        v = Meta.get(count);
        p = vm.readFileBinary(string.concat("../vectors/v1/", v.name, ".bin"));
    }

    function callGas() internal view returns (uint256) {
        (, uint64 gasUsed,,,) = vm.lastCallGas();
        return gasUsed;
    }
}
