// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract BridgeGateTest {
    event log_named_uint(string key, uint256 value);

    function testRoot() external {
        bytes32[8] memory nodes;
        uint256 beforeGas = gasleft();
        for (uint256 i; i < 8; ++i) {
            uint8 scheme = uint8(1 + i % 2);
            uint256 repeatByte = type(uint256).max / 255;
            bytes32 pk = bytes32(repeatByte * (i + 1));
            bytes32 message = bytes32(repeatByte * (i + 17));
            nodes[i] = keccak256(abi.encodePacked(scheme, pk, message));
        }
        for (uint256 n = 8; n > 1; n /= 2) {
            for (uint256 i; i < n; i += 2) {
                nodes[i / 2] = keccak256(abi.encodePacked(nodes[i], nodes[i + 1]));
            }
        }
        uint256 used = beforeGas - gasleft();
        require(nodes[0] == 0xf4b4c4476deef3822facd3e5cabb4dfa86538c4852df52fbb8bca0334376d5f5);
        emit log_named_uint("K including fixture construction", used);
    }
}
