// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

interface Coset4NormVm {
    function envOr(string calldata name, string calldata defaultValue) external view returns (string memory);
    function readFile(string calldata path) external view returns (string memory);
    function parseJsonBytes(string calldata json, string calldata key) external pure returns (bytes memory);
}

interface ICoset4Norm {
    function coset4Norm(uint256 coefficients, uint256 x) external view returns (uint256);
}

contract Coset4NormTest {
    address private kernel;

    function setUp() public {
        Coset4NormVm vm = Coset4NormVm(address(uint160(uint256(keccak256("hevm cheat code")))));
        bool osaka = keccak256(bytes(vm.envOr("FOUNDRY_PROFILE", "default"))) == keccak256("osaka");
        string memory artifact = vm.readFile(
            osaka
                ? "../../target/coset4norm-out-osaka/Coset4Norm.yul/Coset4Norm.json"
                : "../../target/coset4norm-out/Coset4Norm.yul/Coset4Norm.json"
        );
        bytes memory init = vm.parseJsonBytes(artifact, ".bytecode.object");
        address deployed;
        assembly ("memory-safe") {
            deployed := create(0, add(init, 32), mload(init))
        }
        require(deployed.code.length != 0, "kernel deployment");
        kernel = deployed;
    }

    function check(uint256 coefficients, uint256 x, uint256 expected) private view {
        require(ICoset4Norm(kernel).coset4Norm(coefficients, x) == expected, "reference vector");
    }

    function testReferenceEvaluations() public view {
        // norm_poly_fp4_root14_pow17
        check(
            0x1de58bb85ec7da0a18d858bc4ff82d7ff5f26f44c8f9f47fffffffeffb4a5e5,
            0x226731514eac2162,
            0x446e76812accf27999848911e2ca12485bff3c769085ae17f4112f350e69a01d
        );
        // all_zero
        check(0x0, 0x0, 0x0);
        // max_canonical_p_minus_1
        check(
            0xffffffff00000000ffffffff00000000ffffffff00000000ffffffff00000000,
            0xffffffff00000000,
            0x10000000000000001fffffffefffffffe0000000000000001
        );
        // constant_one_at_one
        check(
            0x1000000000000000000000000000000000000000000000000,
            0x1,
            0x2000000000000000200000000000000020000000000000002
        );
        // pure_quartic_at_two
        check(0x0, 0x2, 0x10000000000000001000000000000000100000000000000010);
        // max_reduced_square
        check(
            0xffffffff00000000ffffffff00000000,
            0xfffeffff00000001,
            0xfffeffff00000003ffffffff0000000000010000000000020000000000000001
        );
        // frobenius_point_omega4
        check(
            0x30000000000000005000000000000000b000000000000000d,
            0x1000000000000,
            0xfff7fffefffffffafffffffefffffffe0007fffffffffff90000000000000021
        );
        // negative_one_point
        check(
            0x1000000000000000200000000000000030000000000000004,
            0xffffffff00000000,
            0xffffffff000000000001ffffffffffff000000000000000bfffdffff00000000
        );
        // pure_linear_at_root14
        check(
            0xffffffff0000000000000000000000000000000000000000,
            0xe0ee099310bba1e2,
            0x11d5480684e25ad4474e40de9f31ee5fd3b15b2da6599e979e3862558c0a0b0c
        );
        // pure_cubic_at_root14_inv
        check(
            0xffffffff00000000, 0x409730a1895adfb6, 0x763f730c0270e1b8d30f3b8f74862ca3bfa0c97a3d09fb8862d100f6caf4b09d
        );
        // random_fp4_norm_0
        check(
            0x130843a43f9cc96763666c4f8511aedc87b2469284cee494dda4a8c50cb3343c,
            0x5ec9ee608d3f6dec,
            0x7a916127ef7283fdf6f80465f7392460c927a702fa10f268a5ecba66aa3dfb41
        );
        // random_fp4_norm_1
        check(
            0x76d650d7cb8f4ad7e6164f55a762fcd09f507daf1905802b723e0ae674388480,
            0xba76fb1242bb61cc,
            0x1209cb78db726a5230be8c38f9cf27b924f97e13d325a7f508aeca2897f59b85
        );
        // random_fp4_norm_2
        check(
            0xcb5ed6a8bec4cba7a936ade083a5f3be5f0d8b1b8f3b165f938faf4c04244263,
            0x5e76edf19f3af13b,
            0xe6092463f04548b259d4b4154aa8df1bb0ebe9008e7d809d315686b421a37efe
        );
        // random_coeffs_0
        check(
            0xc2a1f165fd94c5567b8b6a60ca8740dc8ee554f3f398a0a95646d453af32ee56,
            0xe44892958cf42e81,
            0x76c08927d16d7481b15fa5b347c5a448e0b7877810c9e2554e3262c5a109d6c8
        );
        // random_coeffs_1
        check(
            0x963366c2e4eb51e5acc3fd587ed868ef3fb903fd49e5361b5a9c0a803ce2cfcb,
            0x5b5cab98bc160bb0,
            0xe7fa3a78e56705c650d8faf713e7f36ef6faf68c766fec77da9732ec3fe8bf9c
        );
        // random_coeffs_2
        check(
            0xd6265f240659891372bab4187de815b680097f0e5ab4b1ef1c1356b092377c21,
            0xf5445ee977692ec8,
            0xf990c7e829c7e0f3b4a677ae396a4d85138585345555ef4faf6f92a4624aec32
        );
    }

    function rejected(bytes memory data, bytes memory expected) private {
        (bool success, bytes memory result) = kernel.call(data);
        require(!success && keccak256(result) == keccak256(expected), "revert data");
    }

    function testReferenceReverts() public {
        uint256 p = 0xffffffff00000001;
        bytes4 selector = ICoset4Norm.coset4Norm.selector;
        for (uint256 shift; shift < 256; shift += 64) {
            rejected(abi.encodeWithSelector(selector, p << shift, 0), hex"81ab7440");
        }
        rejected(abi.encodeWithSelector(selector, type(uint64).max, 0), hex"81ab7440");
        rejected(abi.encodeWithSelector(selector, 0, p), hex"81ab7440");
        rejected(abi.encodeWithSelector(selector, 0, type(uint64).max), hex"81ab7440");
        rejected(abi.encodeWithSelector(selector, 0, 0x10000000000000000), hex"81ab7440");
        bytes memory valid = abi.encodeWithSelector(selector, 0, 0);
        assembly ("memory-safe") {
            mstore(valid, 67)
        }
        rejected(valid, "");
        assembly ("memory-safe") {
            mstore(valid, 68)
        }
        rejected(bytes.concat(valid, hex"00"), hex"ca0ad260");
    }

    function testWrongSelector() public {
        rejected(abi.encodeWithSelector(bytes4(0x12345678), 0, 0), "");
    }

    function testNonzeroValue() public {
        require(address(this).balance != 0, "test funding");
        (bool success, bytes memory result) =
            kernel.call{value: 1}(abi.encodeWithSelector(ICoset4Norm.coset4Norm.selector, 0, 0));
        require(!success && result.length == 0, "nonzero value");
    }
}
