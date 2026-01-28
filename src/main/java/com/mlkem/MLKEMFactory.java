package com.mlkem;

import com.mlkem.internal.MLKEMImpl;

import java.security.SecureRandom;

/**
 * Factory for creating ML-KEM instances.
 */
public final class MLKEMFactory {

    private MLKEMFactory() {
        // Utility class
    }

    /**
     * Creates an ML-KEM instance with the specified parameter set.
     *
     * @param parameterSet the parameter set (ML_KEM_512, ML_KEM_768, or ML_KEM_1024)
     * @return a new ML-KEM instance
     */
    public static MLKEM create(ParameterSet parameterSet) {
        return new MLKEMImpl(parameterSet);
    }

    /**
     * Creates an ML-KEM instance with the specified parameter set and random source.
     *
     * @param parameterSet the parameter set
     * @param random the random source to use
     * @return a new ML-KEM instance
     */
    public static MLKEM create(ParameterSet parameterSet, SecureRandom random) {
        return new MLKEMImpl(parameterSet, random);
    }

    /**
     * Creates an ML-KEM-512 instance (Security Level 1).
     *
     * @return a new ML-KEM-512 instance
     */
    public static MLKEM createMLKEM512() {
        return create(ParameterSet.ML_KEM_512);
    }

    /**
     * Creates an ML-KEM-768 instance (Security Level 3).
     *
     * @return a new ML-KEM-768 instance
     */
    public static MLKEM createMLKEM768() {
        return create(ParameterSet.ML_KEM_768);
    }

    /**
     * Creates an ML-KEM-1024 instance (Security Level 5).
     *
     * @return a new ML-KEM-1024 instance
     */
    public static MLKEM createMLKEM1024() {
        return create(ParameterSet.ML_KEM_1024);
    }
}
