// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {IArcPQSignatureVerify} from "./IArcPQSignatureVerify.sol";

/// @title ArcPQVerifier
/// @author AchSwap Research
/// @notice Reference MIT-licensed Solidity library for calling Arc Mainnet's
///         SLH-DSA-SHA2-128s precompile and computing canonical ArcPQDigestV1 digests.
/// @dev Experimental reference code — review thoroughly before production use.
library ArcPQVerifier {
    /// @notice Arc Mainnet (chainId 5042) PQ Signature Verify precompile address.
    address internal constant PQ_PRECOMPILE = 0x1800000000000000000000000000000000000004;

    /// @notice Exact expected length of a raw SLH-DSA-SHA2-128s public key in bytes.
    uint256 internal constant PUBLIC_KEY_LENGTH = 32;

    /// @notice Exact expected length of a raw SLH-DSA-SHA2-128s signature in bytes.
    uint256 internal constant SIGNATURE_LENGTH = 7856;

    /// @notice Domain tag matching Arc PQ Provider Spec v0.1.0 (`ArcPQDigestV1`).
    bytes32 internal constant DOMAIN_TAG = keccak256("ARC_PQ_SIGNER_V1");

    error InvalidPublicKeyLength(uint256 length);
    error InvalidSignatureLength(uint256 length);
    error PrecompileCallFailed();

    /// @notice Computes the canonical 32-byte ArcPQDigestV1 digest bound to chain,
    ///         contract, purpose, nonce, deadline, payloadHash, and keyEpoch.
    /// @dev Matches the arc-pq-sdk TypeScript package and the Arc PQ Signer extension byte-for-byte.
    function computeDigestV1(
        uint256 chainId,
        address verifyingContract,
        string memory purpose,
        uint256 nonce,
        uint256 deadline,
        bytes32 payloadHash,
        uint256 keyEpoch
    ) internal pure returns (bytes32) {
        return keccak256(
            abi.encode(
                DOMAIN_TAG,
                chainId,
                verifyingContract,
                keccak256(bytes(purpose)),
                nonce,
                deadline,
                payloadHash,
                keyEpoch
            )
        );
    }

    /// @notice Verifies an SLH-DSA-SHA2-128s signature over a 32-byte digest via
    ///         Arc's precompile using strict length validation and low-level staticcall.
    /// @dev Fails closed (returns false or reverts on malformed length / absent precompile).
    ///      Never silently returns true if the precompile is absent on a non-Arc chain.
    function verifyDigest(
        bytes memory publicKey,
        bytes32 digest,
        bytes memory signature
    ) internal view returns (bool) {
        return verifyMessage(publicKey, abi.encodePacked(digest), signature);
    }

    /// @notice Verifies an SLH-DSA-SHA2-128s signature over an arbitrary raw message.
    /// @dev Precompile internally applies Pure FIPS 205 empty-context framing (0x00 || 0x00 || msg).
    function verifyMessage(
        bytes memory publicKey,
        bytes memory message,
        bytes memory signature
    ) internal view returns (bool) {
        if (publicKey.length != PUBLIC_KEY_LENGTH) {
            revert InvalidPublicKeyLength(publicKey.length);
        }
        if (signature.length != SIGNATURE_LENGTH) {
            revert InvalidSignatureLength(signature.length);
        }

        bytes memory callData = abi.encodeCall(
            IArcPQSignatureVerify.verifySlhDsaSha2128s,
            (publicKey, message, signature)
        );

        (bool ok, bytes memory ret) = PQ_PRECOMPILE.staticcall(callData);
        if (!ok || ret.length != 32) {
            revert PrecompileCallFailed();
        }
        return abi.decode(ret, (bool));
    }
}
