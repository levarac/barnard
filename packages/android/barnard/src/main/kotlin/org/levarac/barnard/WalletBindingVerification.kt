package org.levarac.barnard

public enum class WalletSignatureClassification {
    /** Only the length matches. Verify the record before showing it as verified. */
    VALID_EOA_SHAPE,
    /** The ERC-6492 suffix signals an unsupported wallet type. A retry cannot help. */
    SMART_WALLET_UNSUPPORTED,
    /** The signature has an unexpected format. Ask for a fresh signature. */
    INVALID
}

public enum class WalletBindingVerification {
    /** This record verified for the expected wallet address and owner key. */
    VALID,
    /** Explain that this wallet type is unsupported. Do not report failure or offer a retry. */
    SMART_WALLET_UNSUPPORTED,
    /** The record failed verification. Checking the inputs and signing again may help. */
    INVALID
}
