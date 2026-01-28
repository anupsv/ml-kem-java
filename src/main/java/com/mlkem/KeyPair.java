package com.mlkem;

/**
 * ML-KEM key pair containing both encapsulation and decapsulation keys.
 */
public interface KeyPair {

    /**
     * Returns the encapsulation (public) key.
     *
     * @return the encapsulation key
     */
    EncapsulationKey getEncapsulationKey();

    /**
     * Returns the decapsulation (private) key.
     *
     * @return the decapsulation key
     */
    DecapsulationKey getDecapsulationKey();
}
