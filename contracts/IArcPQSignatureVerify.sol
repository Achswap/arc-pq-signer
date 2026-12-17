// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title IArcPQSignatureVerify
/// @notice Verified interface for Arc Mainnet's native post-quantum signature
///         verification precompile (NIST FIPS 205 SLH-DSA-SHA2-128s, Pure mode,
///         empty context).
/// @dev Empirically verified via read-only eth_call / eth_estimateGas on Arc Mainnet
///      (chainId 5042, blocks #36906019 & #36906666).
///      Address:  0x1800000000000000000000000000000000000004
///      Selector: 0xbf4db8ba
interface IArcPQSignatureVerify {
    /// @notice Verifies a Pure FIPS 205 SLH-DSA-SHA2-128s signature over `message`.
    /// @param publicKey 32-byte raw SLH-DSA-SHA2-128s public key (reverts if length != 32).
    /// @param message Raw message bytes (precompile internally applies 0x00 || 0x00 || message).
    /// @param signature 7,856-byte SLH-DSA-SHA2-128s signature (reverts if length != 7856).
    /// @return valid True if the signature is valid, false otherwise (does not revert on bad sig).
    function verifySlhDsaSha2128s(
        bytes calldata publicKey,
        bytes calldata message,
        bytes calldata signature
    ) external view returns (bool valid);
}
