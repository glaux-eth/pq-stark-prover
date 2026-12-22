// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {Safe9of12QuorumSigner, safe9of12Policy} from "./Safe9of12QuorumSigner.sol";
import {ZeroDkgQuorumVerifierAdapter} from "../ZeroDkgQuorumVerifierAdapter.sol";
import {
    IQuorumProofVerifier,
    ZeroDkgQuorumController as Controller
} from "../../contracts/src/ZeroDkgQuorumController.sol";
import {QuorumTestBase} from "../../contracts/test/QuorumVerifierWire.t.sol";
import {QuorumActionTarget} from "../../contracts/test/QuorumFullE2E.t.sol";

interface SafeVm {
    function prank(address sender) external;
}

interface ISafe {
    function VERSION() external view returns (string memory);
    function masterCopy() external view returns (address);
    function setup(address[] memory, uint256, address, bytes memory, address, address, uint256, address) external;
    function getOwners() external view returns (address[] memory);
    function getThreshold() external view returns (uint256);
    function getModulesPaginated(address, uint256) external view returns (address[] memory, address);
    function nonce() external view returns (uint256);
    function getTransactionHash(
        address,
        uint256,
        bytes memory,
        uint8,
        uint256,
        uint256,
        uint256,
        address,
        address,
        uint256
    ) external view returns (bytes32);
    function execTransaction(
        address,
        uint256,
        bytes memory,
        uint8,
        uint256,
        uint256,
        uint256,
        address,
        address,
        bytes memory
    ) external payable returns (bool);
}

// Both vendored files contain deployed runtime. Reproduce the constructor
// writes (threshold in Safe, singleton in SafeProxy) before returning each blob.
contract SafeRuntime {
    address private proxySingleton; // slot 0
    uint256[3] private reserved;
    uint256 private safeThreshold; // slot 4

    constructor(bytes memory runtime, address singleton) {
        if (singleton == address(0)) safeThreshold = 1;
        else proxySingleton = singleton;
        assembly ("memory-safe") {
            return(add(runtime, 32), mload(runtime))
        }
    }
}

contract Safe9of12E2ETest is QuorumTestBase {
    address private constant DEPLOYER = address(0x1234);
    address private constant TARGET = address(0x1000);
    bytes32 private constant HI = 0xe1a1d5231d33d7e538e0b7559a76be11bb85238a9b67d76bb8f8ef9686b0a6a7;
    bytes16 private constant LOW = 0x281821cedc6a6bacc40e94dbb40cac27;
    bytes32 private constant SAFE_HASH = 0xef40dc4e33e50f0d500d72412c44fa9bbe843d29ec2d72502f3ca55a36ea78b0;
    string private constant SAFE_PROOF = "quorum/vectors/quorum/safe-9of12.bin";
    string private constant CONTROLLER_PROOF = "quorum/vectors/quorum/controller-9of12.bin";

    IQuorumProofVerifier private verifier;
    Controller private controller;
    ISafe private safe;
    Safe9of12QuorumSigner private signer;
    event log_named_uint(string name, uint256 value);

    function setUp() public {
        vm.chainId(1);
        vm.warp(1);
        address transcript = _deploy("QuorumTranscriptAndFri");
        address binder = _deploy("QuorumWrapBinding");
        address wrap = _deploy("QuorumWrapAirEval");
        address rec = _deploy("QuorumRecAirEval");
        address fold = _deploy("QuorumFoldEval");
        verifier =
            IQuorumProofVerifier(_deploy("QuorumRecursiveVerifier", abi.encode(transcript, binder, wrap, rec, fold)));
        controller = new Controller(address(verifier), HI, LOW, safe9of12Policy(1));
        require(address(controller) == 0x1d1499e622D69689cdf9004d05Ec547d650Ff211, "controller address");
        ZeroDkgQuorumVerifierAdapter adapter = new ZeroDkgQuorumVerifierAdapter(verifier);
        address singleton =
            address(new SafeRuntime(vm.readFileBinary("quorum/vectors/quorum/safe-1.5.0/Safe.bin"), address(0)));
        require(singleton.codehash == 0xdda019cbd7c867a533a2a86e5c53434fdc50b13122b5a5ddb4a8df61b31c20f2);
        require(ISafe(singleton).getThreshold() == 1, "singleton threshold");
        bytes memory proxy = vm.readFileBinary("quorum/vectors/quorum/safe-1.5.0/SafeProxy.bin");
        SafeVm(address(vm)).prank(DEPLOYER);
        safe = ISafe(address(new SafeRuntime(proxy, singleton)));
        SafeVm(address(vm)).prank(DEPLOYER);
        signer = new Safe9of12QuorumSigner(address(adapter), HI, LOW, 1);
        require(address(safe) == 0xFa0F05A76eBcbf400856cCcCF29FF66d8acC843f, "proxy address");
        require(address(signer) == 0x79d9A6d750690dba4E2F862f38b712188E3E567D, "signer address");
        require(address(safe).codehash == 0x4e381985ca68b3e5d27b4425fa581c19cf33146d3f887a3cfca96f55528ea46f);
        require(safe.masterCopy() == singleton && keccak256(bytes(safe.VERSION())) == keccak256("1.5.0"));
        address[] memory owners = new address[](1);
        owners[0] = address(signer);
        safe.setup(owners, 1, address(0), "", address(0), address(0), 0, address(0));
        vm.etch(TARGET, type(QuorumActionTarget).runtimeCode);
        vm.deal(address(safe), 1);
        vm.deal(address(controller), 1);
    }

    function testSafeConfigurationAndTransactionHash() public view {
        address[] memory owners = safe.getOwners();
        require(safe.getThreshold() == 1 && owners.length == 1 && owners[0] == address(signer), "owners");
        (address[] memory modules,) = safe.getModulesPaginated(address(1), 1);
        require(modules.length == 0, "module enabled");
        require(safe.nonce() == 0 && _hash() == SAFE_HASH, "Safe EIP-712 hash");
        require(
            signer.actionDigest(_hash(), 1, 3600) == 0x0d7a9c56c0c2c974a28534da5f1a39f476b7c0b0e3d865879311a8a5060afa84
        );
    }

    function _hash() private view returns (bytes32) {
        return safe.getTransactionHash(TARGET, 1, "quorum", 0, 0, 0, 0, address(0), address(0), safe.nonce());
    }

    function _envelope(bytes memory proof) private pure returns (bytes memory) {
        return abi.encodePacked(uint64(1), uint64(3600), proof);
    }

    function _transaction(bytes memory proof) private view returns (bytes memory) {
        bytes memory sig = _envelope(proof);
        bytes memory signatures =
            abi.encodePacked(uint256(uint160(address(signer))), uint256(65), uint8(0), sig.length, sig);
        return
            abi.encodeCall(ISafe.execTransaction, (TARGET, 1, "quorum", 0, 0, 0, 0, address(0), address(0), signatures));
    }

    function testVerifySafeQuorumProof() public {
        bytes memory proof = vm.readFileBinary(SAFE_PROOF);
        uint256 word = safe9of12Policy(1);
        bytes32 hash = _statementHash(HI, LOW, signer.actionDigest(_hash(), 1, 3600), word);
        require(verifier.verifyQuorumProof(hash, word, proof), "Safe proof");
        (, uint64 cost,,,) = vm.lastCallGas();
        emit log_named_uint("verifyQuorumProof gas", cost);
        emit log_named_uint("wire bytes", proof.length);
    }

    function testSafeOwnerValidation() public {
        bytes memory sig = _envelope(vm.readFileBinary(SAFE_PROOF));
        require(signer.isValidSignature(_hash(), sig) == 0x1626ba7e, "ERC-1271");
        (, uint64 cost,,,) = vm.lastCallGas();
        emit log_named_uint("isValidSignature gas", cost);
        require(signer.isValidSignature(bytes32(uint256(SAFE_HASH) ^ 1), sig) == 0xffffffff, "changed hash");
        vm.warp(3601);
        require(signer.isValidSignature(SAFE_HASH, sig) == 0xffffffff, "expired");
    }

    function testSafeExecTransactionAndReplay() public {
        bytes memory data = _transaction(vm.readFileBinary(SAFE_PROOF));
        (bool ok, bytes memory result) = address(safe).call(data);
        require(ok && abi.decode(result, (bool)), "Safe execution");
        _gas(data);
        require(safe.nonce() == 1 && address(safe).balance == 0, "Safe state");
        require(TARGET.balance == 1 && QuorumActionTarget(payable(TARGET)).calls() == 1, "target");
        vm.deal(address(safe), 1);
        (ok,) = address(safe).call(data);
        require(!ok && safe.nonce() == 1 && TARGET.balance == 1, "replay");
    }

    function testSafeRejectsCorruptProof() public {
        bytes memory proof = vm.readFileBinary(SAFE_PROOF);
        proof[proof.length - 1] ^= 0x01;
        (bool ok,) = address(safe).call(_transaction(proof));
        require(!ok && safe.nonce() == 0 && TARGET.balance == 0, "corrupt proof");
    }

    function testControllerExecuteAndReplay() public {
        // The controller proof is still pending generation. Remove this skip when it is committed.
        vm.skip(!vm.exists(CONTROLLER_PROOF));
        bytes memory proof = vm.readFileBinary(CONTROLLER_PROOF);
        Controller.Action memory a = Controller.Action(1, TARGET, 1, 100_000, keccak256("quorum"), 1, 3600);
        controller.execute(a, "quorum", proof);
        _gas(abi.encodeCall(Controller.execute, (a, "quorum", proof)));
        emit log_named_uint("wire bytes", proof.length);
        require(controller.nonceUsed(1) && address(controller).balance == 0, "controller state");
        require(TARGET.balance == 1 && QuorumActionTarget(payable(TARGET)).calls() == 1, "target");
        vm.expectRevert(Controller.NonceUsed.selector);
        controller.execute(a, "quorum", proof);
    }

    function _gas(bytes memory data) private {
        (, uint64 cost,, int64 refund,) = vm.lastCallGas();
        uint256 zeros;
        for (uint256 i; i < data.length; ++i) {
            if (data[i] == 0) ++zeros;
        }
        uint256 tokens = 4 * data.length - 3 * zeros;
        emit log_named_uint("execution gas", cost);
        emit log_named_uint("refund", uint64(refund));
        emit log_named_uint("calldata bytes", data.length);
        emit log_named_uint("zero bytes", zeros);
        emit log_named_uint("transaction gas", _total(cost - uint64(refund), tokens));
        emit log_named_uint("all nonzero, no refund", _total(cost, 4 * data.length));
    }

    function _total(uint256 execution, uint256 tokens) private pure returns (uint256) {
        uint256 standard = execution + 4 * tokens;
        uint256 floor = 10 * tokens;
        return 21_000 + (standard > floor ? standard : floor);
    }
}
