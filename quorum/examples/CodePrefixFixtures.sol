// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {IERC165, IQuorumVerifier} from "./IQuorumVerifier.sol";

interface CodePrefixVm {
    function etch(address target, bytes calldata code) external;
    function getEvmVersion() external view returns (string memory);
    function setEvmVersion(string calldata version) external;
    function mockCall(address target, bytes calldata input, bytes calldata result) external;
}

CodePrefixVm constant CODE_PREFIX_VM = CodePrefixVm(address(uint160(uint256(keccak256("hevm cheat code")))));

function rejectedCodeTargets(address delegate) returns (address[6] memory targets) {
    bytes[6] memory runtime = [
        bytes(""),
        abi.encodePacked(hex"ef0100", delegate),
        abi.encodePacked(hex"ef0101", delegate),
        hex"ef000000",
        hex"ef",
        hex"ef020000"
    ];
    for (uint256 i; i < targets.length; ++i) {
        address target = address(uint160(0x856900 + i));
        if (i == 2) {
            // revm's etch parses 0xef01 as EIP-7702 and rejects version 1. Install
            // legacy code under Berlin, before EIP-3541, then restore the tested fork.
            bytes memory initcode = bytes.concat(hex"6017600c60003960176000f3", runtime[i]);
            string memory fork = CODE_PREFIX_VM.getEvmVersion();
            CODE_PREFIX_VM.setEvmVersion("berlin");
            assembly ("memory-safe") {
                target := create(0, add(initcode, 32), mload(initcode))
            }
            CODE_PREFIX_VM.setEvmVersion(fork);
            require(target != address(0), "fixture deployment");
        } else {
            CODE_PREFIX_VM.etch(target, runtime[i]);
        }
        require(keccak256(target.code) == keccak256(runtime[i]), "fixture code");
        targets[i] = target;
    }
}

// Keep ERC-165 probes from independently causing the same InvalidVerifier error.
function mockQuorumInterfaces(address target) {
    if (target.code.length == 0) return;
    CODE_PREFIX_VM.mockCall(
        target, abi.encodeCall(IERC165.supportsInterface, (type(IQuorumVerifier).interfaceId)), abi.encode(true)
    );
    CODE_PREFIX_VM.mockCall(target, abi.encodeCall(IERC165.supportsInterface, (bytes4(0xffffffff))), abi.encode(false));
}
