// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {rejectedCodeTargets} from "../CodePrefixFixtures.sol";
import {ZeroDkgQuorumVerifierAdapter} from "../ZeroDkgQuorumVerifierAdapter.sol";
import {IERC1271, ZeroDkgSafeTxSigner} from "../SafeQuorumErc1271Signer.sol";
import {QuorumWire as Wire} from "../../contracts/src/QuorumWire.sol";
import {QuorumRuntime as Runtime} from "../../contracts/src/generated/QuorumRuntime.sol";
import {QuorumTestBase} from "../../contracts/test/QuorumVerifierWire.t.sol";
import {SafeTxWireProbe} from "../../contracts/test/SafeQuorumErc1271Signer.t.sol";

interface DelegatedOwnerVm {
    function addr(uint256 privateKey) external pure returns (address);
    function deal(address to, uint256 newBalance) external;
    function sign(uint256 privateKey, bytes32 digest) external pure returns (uint8 v, bytes32 r, bytes32 s);
    function etch(address target, bytes calldata code) external;
    function prank(address sender) external;
    function warp(uint256 time) external;
}

/// @dev The non-contract owner branches of Safe 1.5.0 checkNSignatures, for one owner. Not Safe code:
///      v = 1 is msg.sender or an approved hash, v > 30 is eth_sign, otherwise plain ECDSA.
contract SafeOwnerBranchProbe {
    mapping(address owner => mapping(bytes32 dataHash => uint256)) public approvedHashes;

    function approveHash(bytes32 dataHash) external {
        approvedHashes[msg.sender][dataHash] = 1;
    }

    function check(address owner, bytes32 dataHash, uint8 v, bytes32 r, bytes32 s) external view returns (bool) {
        address current;
        if (v == 0) {
            return false; // contract signature: goes to isValidSignature, covered separately
        } else if (v == 1) {
            current = address(uint160(uint256(r)));
            if (msg.sender != current && approvedHashes[current][dataHash] == 0) return false;
        } else if (v > 30) {
            current = ecrecover(keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n32", dataHash)), v - 4, r, s);
        } else {
            current = ecrecover(dataHash, v, r, s);
        }
        return current == owner;
    }
}

/// @dev Any code an EOA can re-delegate to with a Type-4 transaction. It has no SELF and accepts everything.
contract AcceptAll1271 {
    function isValidSignature(bytes32, bytes calldata) external pure returns (bytes4) {
        return IERC1271.isValidSignature.selector;
    }
}

/// @dev The configuration-time check described in quorum/examples/README.md, before adding a signer as an owner.
library OwnerConfigCheck {
    function accepts(address owner, bytes32 expectedCodeHash) internal view returns (bool) {
        bytes memory code = owner.code;
        if (code.length == 0 || code[0] == 0xef) return false;
        return owner.codehash == expectedCodeHash;
    }
}

/// After #32 the canonical signer refuses delegated execution (address(this) != SELF), so an EOA delegated
/// to it no longer answers isValidSignature with MAGIC. That does not make such an EOA a safe owner: it still
/// reports the council's roster and policy, its key still signs on every non-contract Safe branch, and it can
/// re-delegate to code without SELF. Only checking the owner's code when configuring the account rejects it.
contract QuorumSigner7702Test is QuorumTestBase {
    DelegatedOwnerVm private constant cheats =
        DelegatedOwnerVm(address(uint160(uint256(keccak256("hevm cheat code")))));
    uint256 private constant EOA_KEY = 0xA11CE;
    bytes4 private constant MAGIC = 0x1626ba7e;
    bytes4 private constant INVALID = 0xffffffff;
    uint64 private constant VALID_AFTER = 100;
    uint64 private constant VALID_UNTIL = 200;

    ZeroDkgQuorumVerifierAdapter private wireOnly;
    ZeroDkgSafeTxSigner private implementation;
    address private eoa;
    bytes32 private txHash = keccak256("example Safe transaction");

    function setUp() public {
        wireOnly = new ZeroDkgQuorumVerifierAdapter(new SafeTxWireProbe());
        implementation = new ZeroDkgSafeTxSigner(wireOnly, ROOT, LO, POLICY);
        eoa = cheats.addr(EOA_KEY);
        cheats.etch(eoa, abi.encodePacked(hex"ef0100", address(implementation)));
        cheats.warp(150);
    }

    function _wireFor(address owner) private view returns (bytes memory) {
        bytes memory domain = abi.encode(Wire.ACTION_TAG, block.chainid, owner, Runtime.PROGRAM_ID, ROOT, LO, POLICY);
        bytes memory action = abi.encode(uint64(0), owner, 0, uint64(0), txHash, VALID_AFTER, VALID_UNTIL);
        bytes32 digest = keccak256(bytes.concat(domain, action));
        return abi.encodePacked(
            ROOT, LO, digest, POLICY, uint8(0), domain, action, new bytes(Wire.CONTEXT_BYTES + Wire.L2_HEADER_BYTES)
        );
    }

    function _envelopeFor(address owner) private view returns (bytes memory) {
        return abi.encodePacked(VALID_AFTER, VALID_UNTIL, _wireFor(owner));
    }

    function testBlindedDomainAndWireLength() public view {
        require(Runtime.PROGRAM_ID == keccak256("glaux.quorum.stark.zk.v1"));
        require(_wireFor(eoa).length == 561 + 9032 + 4760);
    }

    function testSelfStopsTheDelegatedEoaAnsweringButNotItsConfiguration() public view {
        require(implementation.isValidSignature(txHash, _envelopeFor(address(implementation))) == MAGIC, "canonical");
        ZeroDkgSafeTxSigner delegated = ZeroDkgSafeTxSigner(eoa);
        require(
            wireOnly.verifyQuorum(
                COMMITMENT, delegated.actionDigest(txHash, VALID_AFTER, VALID_UNTIL), POLICY, _wireFor(eoa)
            ),
            "wire valid for delegated digest"
        );
        require(delegated.isValidSignature(txHash, _envelopeFor(eoa)) == INVALID, "SELF refuses delegated execution");
        // A setup check reading ROSTER_ROOT()/policy() is still fooled unless it checks SELF() == owner (and custom code can spoof SELF()).
        require(delegated.ROSTER_ROOT() == COMMITMENT && delegated.policy() == POLICY, "council configuration");
        require(delegated.SELF() == address(implementation), "SELF reveals canonical implementation address");
    }

    function testEoaKeyPassesSafeEcdsaBranch() public {
        SafeOwnerBranchProbe safe = new SafeOwnerBranchProbe();
        (uint8 v, bytes32 r, bytes32 s) = cheats.sign(EOA_KEY, txHash);
        require(safe.check(eoa, txHash, v, r, s), "v = 27/28 without quorum");
    }

    function testEoaKeyPassesSafeEthSignBranch() public {
        SafeOwnerBranchProbe safe = new SafeOwnerBranchProbe();
        bytes32 prefixed = keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n32", txHash));
        (uint8 v, bytes32 r, bytes32 s) = cheats.sign(EOA_KEY, prefixed);
        require(safe.check(eoa, txHash, v + 4, r, s), "v > 30 without quorum");
    }

    function testEoaPassesSafeSenderAndApprovedHashBranch() public {
        SafeOwnerBranchProbe safe = new SafeOwnerBranchProbe();
        bytes32 r = bytes32(uint256(uint160(eoa)));
        cheats.prank(eoa);
        require(safe.check(eoa, txHash, 1, r, bytes32(0)), "v = 1 as msg.sender");
        require(!safe.check(eoa, txHash, 1, r, bytes32(0)), "v = 1 from anyone else");
        cheats.prank(eoa);
        safe.approveHash(txHash);
        require(safe.check(eoa, txHash, 1, r, bytes32(0)), "v = 1 by approved hash");
    }

    function testRedelegationReplacesTheSignerForPure1271Consumers() public {
        cheats.etch(eoa, abi.encodePacked(hex"ef0100", address(new AcceptAll1271())));
        require(IERC1271(eoa).isValidSignature(txHash, "") == MAGIC, "any signature after re-delegation");
    }

    function testConfigurationCheckRejectsEmptyAndEfPrefixedCode() public {
        address[6] memory targets = rejectedCodeTargets(address(implementation));
        for (uint256 i; i < targets.length; ++i) {
            require(!OwnerConfigCheck.accepts(targets[i], targets[i].codehash), "rejected code");
        }
        address target = targets[0];
        cheats.etch(target, abi.encodePacked(hex"00ef01", address(implementation)));
        require(OwnerConfigCheck.accepts(target, target.codehash), "accepted code");
    }

    function testConfigurationCheckRejectsTheDelegatedEoa() public {
        bytes32 expected = address(implementation).codehash;
        require(OwnerConfigCheck.accepts(address(implementation), expected), "canonical signer accepted");
        require(!OwnerConfigCheck.accepts(eoa, expected), "delegated EOA rejected");
        require(!OwnerConfigCheck.accepts(eoa, eoa.codehash), "delegated EOA rejected even for its own codehash");
        require(!OwnerConfigCheck.accepts(address(0xBEEF), expected), "empty account rejected");
        require(
            !OwnerConfigCheck.accepts(address(0xBEEF), address(0xBEEF).codehash),
            "nonexistent account rejected even for zero codehash"
        );

        address emptyFunded = address(0xCAFE);
        cheats.deal(emptyFunded, 1);
        require(emptyFunded.codehash == keccak256(""), "funded EOA has empty codehash");
        require(
            !OwnerConfigCheck.accepts(emptyFunded, keccak256("")),
            "funded empty account rejected even for empty codehash"
        );

        ZeroDkgSafeTxSigner otherCanonical = new ZeroDkgSafeTxSigner(wireOnly, ROOT, LO, POLICY);
        require(
            !OwnerConfigCheck.accepts(address(otherCanonical), expected),
            "different canonical deployment rejected for wrong hash"
        );
        require(
            OwnerConfigCheck.accepts(address(otherCanonical), address(otherCanonical).codehash),
            "other canonical deployment accepted for its own hash"
        );
    }
}
