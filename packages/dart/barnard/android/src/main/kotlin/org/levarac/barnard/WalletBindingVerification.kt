package org.levarac.barnard

public enum class WalletSignatureClassification {
    /** Only the length matches. Verify the record before showing it as verified. */
    VALID_EOA_SHAPE,
    /** The ERC-6492 suffix signals an unsupported wallet type. A retry cannot help. */
    SMART_WALLET_UNSUPPORTED,
    /**
     * The signature has an unexpected length. This can happen with a contract
     * wallet signature without the ERC-6492 suffix. Signing again cannot help
     * in that case. If you know the address is a contract, tell the user this
     * wallet type is unsupported.
     */
    INVALID
}

public enum class WalletBindingVerification {
    /** This record verified for the expected wallet address and owner key. */
    VALID,
    /** Explain that this wallet type is unsupported. Do not report failure or offer a retry. */
    SMART_WALLET_UNSUPPORTED,
    /**
     * Verification failed. This includes contract wallet signatures without
     * the ERC-6492 suffix, even if they match the EOA length. Signing again
     * cannot help those wallets. If you know the address is a contract, tell
     * the user this wallet type is unsupported.
     */
    INVALID
}
