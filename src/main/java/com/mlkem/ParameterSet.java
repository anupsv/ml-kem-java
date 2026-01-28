package com.mlkem;

/**
 * ML-KEM parameter sets as defined in NIST FIPS 203.
 *
 * Each parameter set provides different security levels:
 * - ML_KEM_512: Security Level 1 (128-bit classical security)
 * - ML_KEM_768: Security Level 3 (192-bit classical security)
 * - ML_KEM_1024: Security Level 5 (256-bit classical security)
 */
public enum ParameterSet {
    /**
     * ML-KEM-512: Security Level 1
     */
    ML_KEM_512(2, 3, 2, 10, 4, 800, 1632, 768),

    /**
     * ML-KEM-768: Security Level 3
     */
    ML_KEM_768(3, 2, 2, 10, 4, 1184, 2400, 1088),

    /**
     * ML-KEM-1024: Security Level 5
     */
    ML_KEM_1024(4, 2, 2, 11, 5, 1568, 3168, 1568);

    /** Prime modulus q = 3329 */
    public static final int Q = 3329;

    /** Polynomial degree n = 256 */
    public static final int N = 256;

    /** Shared secret size in bytes */
    public static final int SHARED_SECRET_SIZE = 32;

    private final int k;
    private final int eta1;
    private final int eta2;
    private final int du;
    private final int dv;
    private final int encapsulationKeySize;
    private final int decapsulationKeySize;
    private final int ciphertextSize;

    ParameterSet(int k, int eta1, int eta2, int du, int dv,
                 int encapsulationKeySize, int decapsulationKeySize, int ciphertextSize) {
        this.k = k;
        this.eta1 = eta1;
        this.eta2 = eta2;
        this.du = du;
        this.dv = dv;
        this.encapsulationKeySize = encapsulationKeySize;
        this.decapsulationKeySize = decapsulationKeySize;
        this.ciphertextSize = ciphertextSize;
    }

    /**
     * Returns the module rank k (number of polynomials in vectors).
     */
    public int getK() {
        return k;
    }

    /**
     * Returns eta1, the CBD parameter for secret key sampling.
     */
    public int getEta1() {
        return eta1;
    }

    /**
     * Returns eta2, the CBD parameter for error sampling.
     */
    public int getEta2() {
        return eta2;
    }

    /**
     * Returns du, the compression parameter for ciphertext component u.
     */
    public int getDu() {
        return du;
    }

    /**
     * Returns dv, the compression parameter for ciphertext component v.
     */
    public int getDv() {
        return dv;
    }

    /**
     * Returns the encapsulation (public) key size in bytes.
     */
    public int getEncapsulationKeySize() {
        return encapsulationKeySize;
    }

    /**
     * Returns the decapsulation (private) key size in bytes.
     */
    public int getDecapsulationKeySize() {
        return decapsulationKeySize;
    }

    /**
     * Returns the ciphertext size in bytes.
     */
    public int getCiphertextSize() {
        return ciphertextSize;
    }

    /**
     * Returns the size of byte array needed for eta1 CBD sampling (64 * eta1).
     */
    public int getEta1ByteSize() {
        return 64 * eta1;
    }

    /**
     * Returns the size of byte array needed for eta2 CBD sampling (64 * eta2).
     */
    public int getEta2ByteSize() {
        return 64 * eta2;
    }
}
