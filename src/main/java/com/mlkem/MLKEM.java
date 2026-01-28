package com.mlkem;

/**
 * ML-KEM (Module-Lattice-based Key-Encapsulation Mechanism) interface.
 * Implements NIST FIPS 203.
 *
 * ML-KEM provides post-quantum secure key encapsulation with three security levels:
 * - ML-KEM-512: Security Level 1 (128-bit classical security)
 * - ML-KEM-768: Security Level 3 (192-bit classical security)
 * - ML-KEM-1024: Security Level 5 (256-bit classical security)
 */
public interface MLKEM {

    /**
     * Generates a new key pair using a secure random source.
     *
     * @return a new key pair
     */
    KeyPair generateKeyPair();

    /**
     * Generates a key pair deterministically from a 64-byte seed.
     * Useful for testing with known test vectors.
     *
     * @param seed a 64-byte seed (d || z)
     * @return the deterministic key pair
     */
    KeyPair generateKeyPair(byte[] seed);

    /**
     * Encapsulates a shared secret using the encapsulation key.
     * Produces both a shared secret and a ciphertext.
     *
     * @param encapsulationKey the public key
     * @return encapsulation containing shared secret and ciphertext
     */
    Encapsulation encapsulate(EncapsulationKey encapsulationKey);

    /**
     * Encapsulates deterministically using provided randomness.
     * Useful for testing with known test vectors.
     *
     * @param encapsulationKey the public key
     * @param randomness 32 bytes of randomness
     * @return encapsulation containing shared secret and ciphertext
     */
    Encapsulation encapsulate(EncapsulationKey encapsulationKey, byte[] randomness);

    /**
     * Decapsulates a ciphertext to recover the shared secret.
     * Uses implicit rejection: returns a pseudorandom value on failure
     * instead of an error, providing CCA security.
     *
     * @param decapsulationKey the private key
     * @param ciphertext the ciphertext to decapsulate
     * @return the shared secret (32 bytes)
     */
    byte[] decapsulate(DecapsulationKey decapsulationKey, byte[] ciphertext);

    /**
     * Returns the parameter set for this ML-KEM instance.
     *
     * @return the parameter set
     */
    ParameterSet getParameterSet();

    /**
     * Validates an encapsulation (public) key according to FIPS 203.
     * Checks that the key has the correct length and that all encoded
     * coefficients are in the valid range [0, q-1].
     *
     * @param keyBytes the encoded encapsulation key
     * @return true if the key is valid, false otherwise
     */
    boolean validateEncapsulationKey(byte[] keyBytes);

    /**
     * Validates a decapsulation (private) key according to FIPS 203.
     * Checks that the key has the correct length and structure.
     *
     * @param keyBytes the encoded decapsulation key
     * @return true if the key is valid, false otherwise
     */
    boolean validateDecapsulationKey(byte[] keyBytes);
}
