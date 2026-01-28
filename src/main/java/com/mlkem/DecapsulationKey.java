package com.mlkem;

/**
 * ML-KEM decapsulation (private) key.
 * Used to decapsulate a shared secret from a ciphertext.
 */
public interface DecapsulationKey {

    /**
     * Returns the encoded key bytes.
     *
     * @return the key bytes
     */
    byte[] getEncoded();

    /**
     * Returns the parameter set for this key.
     *
     * @return the parameter set
     */
    ParameterSet getParameterSet();

    /**
     * Returns the corresponding encapsulation (public) key.
     *
     * @return the encapsulation key
     */
    EncapsulationKey getEncapsulationKey();
}
