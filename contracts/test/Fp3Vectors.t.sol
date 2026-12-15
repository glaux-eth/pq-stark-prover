// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {GoldilocksExt3 as F} from "../src/lib/GoldilocksExt3.sol";
import {V2Vectors as V} from "./generated/V2Vectors.sol";

contract Fp3Vectors {
    event log_named_uint(string key, uint256 value);

    function read(bytes memory data, uint256 i) private pure returns (uint256 v) {
        assembly ("memory-safe") { v := shr(64, mload(add(add(data, 32), mul(24, i)))) }
    }

    function testFieldVectors() public pure {
        bytes memory data = V.FIELD;
        for (uint256 i; i < data.length / 24; i += 8) {
            uint256 a = read(data, i);
            uint256 b = read(data, i + 1);
            require(F.isCanonical(a) && F.isCanonical(b));
            (uint256 x, uint256 y, uint256 z) = F.unpack(a);
            require(F.pack(x, y, z) == a);
            require(F.add(a, b) == read(data, i + 2));
            require(F.sub(a, b) == read(data, i + 3));
            require(F.mul(a, b) == read(data, i + 4));
            require(F.mulBase(a, b >> 128) == read(data, i + 5));
            require(F.square(a) == read(data, i + 6));
            if (a != 0) {
                require(F.inv(a) == read(data, i + 7));
                require(F.mul(a, F.inv(a)) == F.fromBase(1));
            }
            checkUnpacked(a, b, read(data, i + 4));
        }
    }

    function checkUnpacked(uint256 u, uint256 v, uint256 expected) private pure {
        (uint256 a, uint256 b, uint256 c) = F.unpack(u);
        (uint256 x, uint256 y, uint256 z) = F.unpack(v);
        (a, b, c) = F.mul(a, b, c, x, y, z);
        require(F.pack(a, b, c) == expected);
    }

    function inverse(uint256 x) external pure returns (uint256) {
        return F.inv(x);
    }

    function testRejectZeroInverse() public view {
        try this.inverse(0) returns (uint256) {
            revert();
        } catch {}
    }

    function testCanonical() public pure {
        require(F.isCanonical(0) && F.isCanonical(F.fromBase(1)));
        for (uint256 shift; shift < 192; shift += 64) {
            require(F.isCanonical((F.P - 1) << shift));
            require(!F.isCanonical(F.P << shift));
            require(!F.isCanonical(uint256(type(uint64).max) << shift));
        }
        require(!F.isCanonical(1 << 192));
    }

    function testGasPacked() public {
        bytes memory data = V.FIELD;
        uint256 a = read(data, 24);
        uint256 b = read(data, 25);
        uint256 before = gasleft();
        uint256 result = F.mul(a, b);
        uint256 used = before - gasleft();
        require(result == read(data, 28));
        emit log_named_uint("packed mul", used);
    }

    function testGasUnpacked() public {
        bytes memory data = V.FIELD;
        (uint256 a, uint256 b, uint256 c) = F.unpack(read(data, 24));
        (uint256 x, uint256 y, uint256 z) = F.unpack(read(data, 25));
        uint256 before = gasleft();
        (a, b, c) = F.mul(a, b, c, x, y, z);
        uint256 used = before - gasleft();
        require(F.pack(a, b, c) == read(data, 28));
        emit log_named_uint("unpacked mul", used);
    }
}
