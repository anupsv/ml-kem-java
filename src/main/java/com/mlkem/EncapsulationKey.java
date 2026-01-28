package com.mlkem;

/**
 * ML-KEM encapsulation (public) key.
 * Used to encapsulate a shared secret.
 */
public interface EncapsulationKey {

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
}
