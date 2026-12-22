// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {IERC165, IQuorumVerifier} from "./IQuorumVerifier.sol";
import {ISlhDsaVerifier} from "./ISlhDsaVerifier.sol";
import {VerifierCall} from "./ZeroDkgQuorumVerifierAdapter.sol";
import {QuorumWire as Wire} from "../contracts/src/QuorumWire.sol";

/// @notice Verifies one to four SLH-DSA-SHA2-128s approvals directly, without a STARK proof.
/// @dev Unaudited research example. Uses the version-1 count-mode policy word from PROFILE.md with threshold k <= 4.
///      The proof starts with a bytes32 application action hash, followed by exactly k records,
///      sorted by strictly increasing roster index:
///      uint8 index || bytes32 publicKey || bytes32[7] siblings (leaf to root) || bytes signature (7,856 B).
///      The roster is a 128-leaf Keccak-256 tree. An occupied leaf is keccak256(LEAF_TAG || publicKey),
///      an empty leaf is zero and a node is keccak256(left || right). This root differs from the STARK roster root.
contract DirectSlhQuorumErc8569Verifier is IQuorumVerifier {
    bytes1 public constant LEAF_TAG = 0x00;
    bytes32 public constant ACTION_TAG = keccak256("glaux.quorum.direct.action.v1");
    uint256 public constant MAX_THRESHOLD = 4;
    uint256 public constant ROSTER_SIZE = 128;
    uint256 public constant SIGNATURE_BYTES = 7856;
    uint256 public constant SIGNATURE_OFFSET = 1 + 32 + 7 * 32;
    uint256 public constant RECORD_BYTES = SIGNATURE_OFFSET + SIGNATURE_BYTES;

    address public immutable SELF;
    ISlhDsaVerifier public immutable verifier;
    bytes32 public immutable verifierCodeHash;

    constructor(ISlhDsaVerifier verifier_) {
        SELF = address(this);
        verifierCodeHash = VerifierCall.pin(address(verifier_));
        verifier = verifier_;
    }

    function supportsInterface(bytes4 interfaceId) external pure override returns (bool) {
        return interfaceId == type(IERC165).interfaceId || interfaceId == type(IQuorumVerifier).interfaceId;
    }

    function actionDigestFor(bytes32 rosterRoot, uint256 policy, bytes32 actionHash) public pure returns (bytes32) {
        return keccak256(abi.encode(ACTION_TAG, rosterRoot, policy, actionHash));
    }

    /// @dev Members sign the raw actionDigest. The consumer must derive actionHash from the intended action, chain,
    ///      account, nonce and validity window, and enforce the window and replay protection itself.
    function verifyQuorum(bytes32 rosterRoot, bytes32 actionDigest, uint256 policy, bytes calldata proof)
        external
        view
        override
        returns (bool)
    {
        if (address(this) != SELF) return false;
        uint256 k = _threshold(policy);
        if (k == 0 || proof.length != 32 + k * RECORD_BYTES) return false;
        if (actionDigestFor(rosterRoot, policy, bytes32(proof[:32])) != actionDigest) return false;
        // Check the whole roster before paying for the first signature.
        bytes calldata records = proof[32:];
        return _checkRoster(rosterRoot, records) && _checkSignatures(actionDigest, records);
    }

    /// @dev Returns zero for any policy this contract does not support.
    function _threshold(uint256 policy) private pure returns (uint256 k) {
        // Wire.capacity rejects malformed words. A nonzero mode byte selects weights, which the roster does not commit.
        if (Wire.capacity(policy) == 0 || ((policy >> 240) & type(uint8).max) != 0) return 0;
        k = (policy >> 160) & type(uint32).max;
        if (k > MAX_THRESHOLD) return 0;
    }

    function _checkRoster(bytes32 rosterRoot, bytes calldata proof) private pure returns (bool) {
        uint256 nextIndex;
        for (uint256 offset; offset < proof.length; offset += RECORD_BYTES) {
            uint256 index = uint8(proof[offset]);
            // The upper bound matters: index and index + 128 would follow the same path.
            if (index < nextIndex || index >= ROSTER_SIZE) return false;
            nextIndex = index + 1;
            if (_root(index, proof[offset + 1:offset + SIGNATURE_OFFSET]) != rosterRoot) return false;
            // A key enrolled at two indices still counts once.
            for (uint256 previous; previous < offset; previous += RECORD_BYTES) {
                if (_publicKey(proof, previous) == _publicKey(proof, offset)) return false;
            }
        }
        return true;
    }

    function _checkSignatures(bytes32 actionDigest, bytes calldata proof) private view returns (bool) {
        bytes memory message = abi.encodePacked(actionDigest);
        for (uint256 offset; offset < proof.length; offset += RECORD_BYTES) {
            bytes calldata key = proof[offset + 1:offset + 33];
            bytes calldata signature = proof[offset + SIGNATURE_OFFSET:offset + RECORD_BYTES];
            bytes memory input = abi.encodeCall(ISlhDsaVerifier.verifyPure, (key, bytes(""), message, signature));
            if (!VerifierCall.check(address(verifier), verifierCodeHash, input)) return false;
        }
        return true;
    }

    function _publicKey(bytes calldata proof, uint256 offset) private pure returns (bytes32) {
        return bytes32(proof[offset + 1:offset + 33]);
    }

    /// @dev `member` is the public key followed by its seven siblings.
    function _root(uint256 index, bytes calldata member) private pure returns (bytes32 node) {
        // Leaf and internal-node preimages have distinct lengths (33 and 64 bytes).
        node = keccak256(abi.encodePacked(LEAF_TAG, bytes32(member[:32])));
        for (uint256 at = 32; at < member.length; at += 32) {
            bytes32 sibling = bytes32(member[at:at + 32]);
            node = (index & 1) == 0 ? keccak256(abi.encode(node, sibling)) : keccak256(abi.encode(sibling, node));
            index >>= 1;
        }
    }
}
