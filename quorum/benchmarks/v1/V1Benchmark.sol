// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

interface BenchVm {
    function envOr(string calldata name, string calldata defaultValue) external view returns (string memory);
    function etch(address target, bytes calldata code) external;
    function exists(string calldata path) external view returns (bool);
    function getCode(string calldata artifact) external view returns (bytes memory);
    function lastCallGas() external view returns (uint64, uint64, uint64, int64, uint64);
    function parseBytes(string calldata text) external pure returns (bytes memory);
    function parseJsonBytes(string calldata json, string calldata key) external pure returns (bytes memory);
    function parseJsonBytes32(string calldata json, string calldata key) external pure returns (bytes32);
    function parseUint(string calldata text) external pure returns (uint256);
    function readFile(string calldata path) external view returns (string memory);
    function readFileBinary(string calldata path) external view returns (bytes memory);
    function split(string calldata text, string calldata delimiter) external pure returns (string[] memory);
    function toString(uint256 value) external pure returns (string memory);
    function toString(bytes32 value) external pure returns (string memory);
}

/// @notice Shared metering and `V1_BENCHMARK` JSON output for the v1 campaign probes.
/// @dev Every gas figure comes from `vm.lastCallGas()` around a real verifier call. The measured functions are
///      `view`, so the figure is execution gas without the intrinsic transaction cost, and `--isolate` makes
///      nested account accesses cold.
abstract contract V1Probe {
    BenchVm internal constant vm = BenchVm(address(uint160(uint256(keccak256("hevm cheat code")))));
    /// @dev EIP-7825 per-transaction gas cap.
    uint256 internal constant TX_GAS_CAP = 1 << 24;

    /// @dev Forge prints this event's string verbatim in the `-vv` logs.
    event log_string(string value);

    struct Priced {
        uint256 execGas;
        uint256 calldataBytes;
        uint256 zeroBytes;
        uint256 txGas;
    }

    function setUp() public view {
        require(bytes(vm.envOr("V1_BENCHMARK_REPEAT", "")).length == 0, "V1 probe: repeated witnesses are unsupported");
        string memory synthetic = vm.envOr("V1_BENCHMARK_SYNTHETIC", "");
        require(bytes(synthetic).length == 0 || _syntheticEnabled(), "V1 probe: invalid synthetic flag");
    }

    function _syntheticEnabled() internal view returns (bool) {
        return keccak256(bytes(vm.envOr("V1_BENCHMARK_SYNTHETIC", ""))) == keccak256("1");
    }

    /// @dev Load the compiled artifact so large child initcodes do not enlarge the probe runtime.
    function _deploy(string memory name, bytes memory args) internal returns (address deployed) {
        bytes memory init = bytes.concat(vm.getCode(string.concat(name, ".sol:", name)), args);
        assembly ("memory-safe") {
            deployed := create(0, add(init, 32), mload(init))
        }
        require(deployed != address(0), "V1 probe: deployment failed");
    }

    /// @dev Must be read immediately after the measured call.
    function _lastGas() internal view returns (uint256) {
        (, uint64 used,,,) = vm.lastCallGas();
        return used;
    }

    /// @dev EIP-7623: intrinsic + max(execution + 4 * tokens, 10 * tokens), a nonzero byte counting four tokens.
    function _price(uint256 execGas, bytes memory input) internal pure returns (Priced memory priced) {
        uint256 zeros;
        for (uint256 i; i < input.length; ++i) {
            if (input[i] == 0) ++zeros;
        }
        uint256 tokens = zeros + 4 * (input.length - zeros);
        uint256 standard = execGas + 4 * tokens;
        uint256 floor = 10 * tokens;
        priced = Priced(execGas, input.length, zeros, 21_000 + (standard > floor ? standard : floor));
    }

    /// @dev A call that cannot fit one transaction is reported as a note and never emitted as a row.
    function _fits(Priced memory priced, string memory label) internal returns (bool) {
        if (priced.txGas <= TX_GAS_CAP) return true;
        emit log_string(string.concat("note: ", label, " exceeds the EIP-7825 cap, so no row is emitted"));
        return false;
    }

    /// @dev The members of a row object, without the closing brace, so that callers can append fields.
    function _rowFields(string memory scheme, uint256 n, Priced memory priced, address target)
        internal
        view
        returns (string memory)
    {
        string memory slot = string.concat('{"scheme":"', scheme, '","n":', vm.toString(n));
        string memory gas = string.concat(',"exec_gas":', vm.toString(priced.execGas));
        string memory size = string.concat(',"calldata_bytes":', vm.toString(priced.calldataBytes));
        string memory zeros = string.concat(',"zero_bytes":', vm.toString(priced.zeroBytes));
        string memory code = string.concat(',"code_hash":"', vm.toString(target.codehash), '"');
        return string.concat(slot, gas, size, zeros, code);
    }

    function _emitRow(string memory rowFields, string memory dossierFields) internal {
        emit log_string(string.concat('V1_BENCHMARK {"row":', rowFields, '},"dossier":{', dossierFields, "}}"));
    }

    function _slice(bytes memory data, uint256 start, uint256 length) internal pure returns (bytes memory part) {
        require(start + length <= data.length, "V1 probe: slice out of bounds");
        part = new bytes(length);
        assembly ("memory-safe") {
            mcopy(add(part, 32), add(add(data, 32), start), length)
        }
    }

    function _word(bytes memory data, uint256 start) internal pure returns (bytes32 word) {
        require(start + 32 <= data.length, "V1 probe: word out of bounds");
        assembly ("memory-safe") {
            word := mload(add(add(data, 32), start))
        }
    }
}
