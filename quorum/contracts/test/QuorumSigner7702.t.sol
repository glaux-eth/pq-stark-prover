// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {IQuorumProofVerifier} from "../src/ZeroDkgQuorumController.sol";
import {QuorumWire as Wire} from "../src/QuorumWire.sol";
import {QuorumRuntime as Runtime} from "../src/generated/QuorumRuntime.sol";
import {ZeroDkgQuorumVerifierAdapter} from "../../examples/ZeroDkgQuorumVerifierAdapter.sol";
import {IERC1271, ZeroDkgSafeTxSigner} from "../../examples/SafeQuorumErc1271Signer.sol";
import {QuorumTestBase} from "./QuorumVerifierWire.t.sol";
import {SafeTxWireProbe} from "./SafeQuorumErc1271Signer.t.sol";

interface KeyVm {
    function addr(uint256 privateKey) external pure returns (address);
    function sign(uint256 privateKey, bytes32 digest) external pure returns (uint8 v, bytes32 r, bytes32 s);
}

/// @dev The ECDSA owner branch of Safe 1.5.0 checkNSignatures (v = 27 or 28), for one owner. Not Safe code.
contract SafeEcdsaOwnerProbe {
    function check(address owner, bytes32 dataHash, uint8 v, bytes32 r, bytes32 s) external pure returns (bool) {
        return v >= 27 && v <= 28 && ecrecover(dataHash, v, r, s) == owner;
    }
}

/// @dev The order used by OpenZeppelin SignatureChecker.isValidSignatureNow: ECDSA first, then ERC-1271.
contract EcdsaThen1271Checker {
    function check(address signer, bytes32 hash, bytes calldata signature) external view returns (bool) {
        if (signature.length == 65) {
            bytes32 r = bytes32(signature[:32]);
            bytes32 s = bytes32(signature[32:64]);
            uint8 v = uint8(signature[64]);
            if (ecrecover(hash, v, r, s) == signer) return true;
        }
        (bool ok, bytes memory ret) = signer.staticcall(abi.encodeCall(IERC1271.isValidSignature, (hash, signature)));
        return ok && ret.length == 32 && bytes4(ret) == IERC1271.isValidSignature.selector;
    }
}

/// The ERC tells consumers to reject a verifier that is an EIP-7702 delegation indicator. Nothing stops the
/// ERC-1271 signer itself from being one: an EOA delegated to a deployed ZeroDkgSafeTxSigner answers
/// isValidSignature with the council's roster and policy, so it looks like a quorum-only owner. Its own key
/// still signs for it wherever ecrecover is tried, with no quorum proof.
contract QuorumSigner7702Test is QuorumTestBase {
    KeyVm private constant keys = KeyVm(address(uint160(uint256(keccak256("hevm cheat code")))));
    uint256 private constant EOA_KEY = 0xA11CE;
    bytes4 private constant MAGIC = 0x1626ba7e;

    ZeroDkgQuorumVerifierAdapter private wireOnly;
    ZeroDkgSafeTxSigner private implementation;
    address private eoa;
    bytes32 private txHash = keccak256("example Safe transaction");

    function setUp() public {
        wireOnly = new ZeroDkgQuorumVerifierAdapter(new SafeTxWireProbe());
        implementation = new ZeroDkgSafeTxSigner(wireOnly, ROOT, POLICY);
        eoa = keys.addr(EOA_KEY);
        vm.etch(eoa, abi.encodePacked(hex"ef0100", address(implementation)));
    }

    function _wireFor(address owner, bytes32 hash) private view returns (bytes memory) {
        bytes memory domain = abi.encode(Wire.ACTION_TAG, block.chainid, owner, Runtime.PROGRAM_ID, ROOT, POLICY);
        bytes memory action = abi.encode(uint64(0), owner, 0, uint64(0), hash, uint64(0), uint64(0));
        bytes32 digest = keccak256(bytes.concat(domain, action));
        return abi.encodePacked(
            ROOT, digest, POLICY, uint8(0), domain, action, new bytes(Wire.CONTEXT_BYTES + Wire.L2_HEADER_BYTES)
        );
    }

    function _ecdsa(bytes32 hash) private pure returns (uint8 v, bytes32 r, bytes32 s) {
        return keys.sign(EOA_KEY, hash);
    }

    function testDelegatedEoaAnswersAsTheCouncilSigner() public view {
        require(eoa.code.length == 23, "delegation indicator");
        ZeroDkgSafeTxSigner delegated = ZeroDkgSafeTxSigner(eoa);
        require(delegated.rosterRoot() == ROOT && delegated.policy() == POLICY, "council configuration");
        require(delegated.isValidSignature(txHash, _wireFor(eoa, txHash)) == MAGIC, "quorum proof accepted");
        require(delegated.isValidSignature(txHash, "") == 0xffffffff, "no proof refused");
    }

    function testEoaKeyPassesSafeEcdsaOwnerBranchWithoutQuorum() public {
        SafeEcdsaOwnerProbe safe = new SafeEcdsaOwnerProbe();
        (uint8 v, bytes32 r, bytes32 s) = _ecdsa(txHash);
        require(safe.check(eoa, txHash, v, r, s), "EOA key signs for the council owner");
    }

    function testEoaKeyPassesEcdsaFirstCheckerWithoutQuorum() public {
        EcdsaThen1271Checker checker = new EcdsaThen1271Checker();
        (uint8 v, bytes32 r, bytes32 s) = _ecdsa(txHash);
        require(checker.check(eoa, txHash, abi.encodePacked(r, s, v)), "EOA key accepted");
        require(checker.check(eoa, txHash, _wireFor(eoa, txHash)), "quorum proof also accepted");
    }
}
