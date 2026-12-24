// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {IERC165, IQuorumVerifier} from "../IQuorumVerifier.sol";
import {VerifierCall} from "../ZeroDkgQuorumVerifierAdapter.sol";
import {QuorumWire as Wire} from "../../contracts/src/QuorumWire.sol";
import {IDirectLeanXmssVerifier} from "./DirectLeanXmssVerifier.sol";

/// @notice Verifies one to four stateful Target-Sum leanXMSS (`GoldilocksPoseidon2W12`, `H = 32`) approvals
///         directly on-chain, without a STARK proof.
/// @dev Unaudited research example. STATEFUL SIGNATURE SCHEME: every epoch (`0..2^32 - 1`) under a member's
///      public key is a one-time WOTS key; signing two distinct digests at the same epoch compromises
///      unforgeability. This verifier is stateless (`0` storage) and checks cryptographic validity only.
///      The consuming account or controller must bind the intended action, chain, account, nonce and validity
///      window into `actionHash`, enforce the window, and prevent replay.
///
///      Uses the version-1 count-mode policy word from `PROFILE.md` with threshold `1 <= k <= 4`. At ~7.47M
///      gas per `H = 32` signature (~14.97M for `k = 2`), only `k <= 2` fits inside Osaka's EIP-7825
///      16,777,216-gas per-transaction cap; `k = 3, 4` require `eth_call`, higher per-tx limits, or STARK aggregation.
///      The proof starts with a `bytes32` application `actionHash`, followed by exactly `k` records sorted by
///      strictly increasing roster index:
///      `uint8 index || 56-byte public key || bytes32[7] siblings (leaf to root) || bytes signature (2,524 B)`.
///      The roster is a 128-leaf Keccak-256 tree: an occupied leaf is `keccak256(LEAF_TAG || publicKey)` (57 B),
///      an empty leaf is zero, and an internal node is `keccak256(left || right)` (64 B).
contract DirectLeanXmssQuorumErc8569Verifier is IQuorumVerifier {
    bytes1 public constant LEAF_TAG = 0x00;
    bytes32 public constant ACTION_TAG = keccak256("glaux.quorum.direct.leanxmss.action.v1");
    uint8 public constant TREE_HEIGHT = 32;
    uint256 public constant MAX_THRESHOLD = 4;
    uint256 public constant ROSTER_SIZE = 128;
    uint256 public constant PUBLIC_KEY_BYTES = 56;
    uint256 public constant SIGNATURE_BYTES = 2524;
    uint256 public constant SIGNATURE_OFFSET = 1 + PUBLIC_KEY_BYTES + 7 * 32;
    uint256 public constant RECORD_BYTES = SIGNATURE_OFFSET + SIGNATURE_BYTES;

    address public immutable SELF;
    IDirectLeanXmssVerifier public immutable verifier;
    bytes32 public immutable verifierCodeHash;

    constructor(IDirectLeanXmssVerifier verifier_) {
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

    /// @dev Members sign the 32-byte `actionDigest` at a fresh one-time `H = 32` epoch. The consumer must derive
    ///      `actionHash` from the intended action, chain, account, nonce and validity window, and enforce the
    ///      window and replay protection itself.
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
        // Validate the entire roster before paying for the first Poseidon2-W12 signature check.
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
        bytes32[MAX_THRESHOLD] memory keyHashes;
        uint256 count;
        uint256 nextIndex;
        for (uint256 offset; offset < proof.length; offset += RECORD_BYTES) {
            uint256 index = uint8(proof[offset]);
            // The upper bound matters: index and index + 128 would follow the same path.
            if (index < nextIndex || index >= ROSTER_SIZE) return false;
            nextIndex = index + 1;
            if (_root(index, proof[offset + 1:offset + SIGNATURE_OFFSET]) != rosterRoot) return false;
            // A key enrolled at two indices still counts once.
            bytes32 keyHash = keccak256(_publicKey(proof, offset));
            for (uint256 previous; previous < count; ++previous) {
                if (keyHashes[previous] == keyHash) return false;
            }
            keyHashes[count++] = keyHash;
        }
        return true;
    }

    function _checkSignatures(bytes32 actionDigest, bytes calldata proof) private view returns (bool) {
        for (uint256 offset; offset < proof.length; offset += RECORD_BYTES) {
            bytes calldata key = _publicKey(proof, offset);
            bytes calldata signature = proof[offset + SIGNATURE_OFFSET:offset + RECORD_BYTES];
            bytes memory input =
                abi.encodeCall(IDirectLeanXmssVerifier.verify, (TREE_HEIGHT, key, actionDigest, signature));
            if (!VerifierCall.check(address(verifier), verifierCodeHash, input)) return false;
        }
        return true;
    }

    function _publicKey(bytes calldata proof, uint256 offset) private pure returns (bytes calldata) {
        return proof[offset + 1:offset + 1 + PUBLIC_KEY_BYTES];
    }

    /// @dev `member` is the 56-byte public key followed by its seven 32-byte siblings.
    function _root(uint256 index, bytes calldata member) private pure returns (bytes32 node) {
        // Leaf and internal-node preimages have distinct lengths (57 and 64 bytes).
        node = keccak256(abi.encodePacked(LEAF_TAG, member[:PUBLIC_KEY_BYTES]));
        for (uint256 at = PUBLIC_KEY_BYTES; at < member.length; at += 32) {
            assembly ("memory-safe") {
                let sibling := calldataload(add(member.offset, at))
                switch and(index, 1)
                case 0 {
                    mstore(0, node)
                    mstore(32, sibling)
                }
                default {
                    mstore(0, sibling)
                    mstore(32, node)
                }
                node := keccak256(0, 64)
            }
            index >>= 1;
        }
    }
}
