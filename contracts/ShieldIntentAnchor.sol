// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/**
 * @title ShieldIntentAnchor
 * @notice Minimal replay-protected onchain commitment anchor for ShieldIntent AI
 *         on BNB Smart Chain Testnet (chainId 97).
 *
 * Stores only cryptographic digests (intentId, commitmentRoot, encryptedMemoHash)
 * so spend amounts, suppliers, treasury balances, and invoice memos remain private.
 */
contract ShieldIntentAnchor {
    struct AnchorRecord {
        address submitter;
        uint256 timestamp;
        bytes32 commitmentRoot;
        bytes32 encryptedMemoHash;
        bool exists;
    }

    mapping(bytes32 => AnchorRecord) private anchors;
    uint256 public totalAnchored;

    error IntentAlreadyAnchored(bytes32 intentId);
    error ZeroIntentId();
    error ZeroCommitmentRoot();

    event IntentAnchored(
        bytes32 indexed intentId,
        address indexed submitter,
        bytes32 commitmentRoot,
        bytes32 encryptedMemoHash,
        uint256 timestamp
    );

    /**
     * @notice Anchor a confidential intent digest on BNB Smart Chain.
     * @dev Selector matches keccak256("anchorConfidentialIntent(bytes32,bytes32,bytes32)")[0:4].
     * @param intentId Keccak-256 hash of the ShieldIntent intentId string.
     * @param commitmentRoot SHA-256 commit-reveal digest binding Pedersen commitments & expiry.
     * @param encryptedMemoHash Nym Sphinx packet root or encrypted memo digest.
     */
    function anchorConfidentialIntent(
        bytes32 intentId,
        bytes32 commitmentRoot,
        bytes32 encryptedMemoHash
    ) external {
        if (intentId == bytes32(0)) revert ZeroIntentId();
        if (commitmentRoot == bytes32(0)) revert ZeroCommitmentRoot();
        if (anchors[intentId].exists) revert IntentAlreadyAnchored(intentId);

        anchors[intentId] = AnchorRecord({
            submitter: msg.sender,
            timestamp: block.timestamp,
            commitmentRoot: commitmentRoot,
            encryptedMemoHash: encryptedMemoHash,
            exists: true
        });

        unchecked {
            totalAnchored += 1;
        }

        emit IntentAnchored(
            intentId,
            msg.sender,
            commitmentRoot,
            encryptedMemoHash,
            block.timestamp
        );
    }

    /**
     * @notice Returns whether an intentId has been anchored onchain.
     */
    function verifyAnchor(bytes32 intentId) external view returns (bool) {
        return anchors[intentId].exists;
    }

    /**
     * @notice Returns the full anchored digest record for an intentId.
     */
    function getAnchor(bytes32 intentId)
        external
        view
        returns (
            address submitter,
            uint256 timestamp,
            bytes32 commitmentRoot,
            bytes32 encryptedMemoHash,
            bool exists
        )
    {
        AnchorRecord storage rec = anchors[intentId];
        return (
            rec.submitter,
            rec.timestamp,
            rec.commitmentRoot,
            rec.encryptedMemoHash,
            rec.exists
        );
    }
}
