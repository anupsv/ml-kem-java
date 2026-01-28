package com.mlkem.internal;

import com.mlkem.*;
import com.mlkem.internal.crypto.HashFunctions;
import com.mlkem.internal.pke.KPKE;
import com.mlkem.internal.pke.PKEKeyPair;
import com.mlkem.internal.encode.ByteEncoding;
import com.mlkem.internal.util.ByteUtils;
import com.mlkem.internal.util.ConstantTime;

import java.security.SecureRandom;

/**
 * ML-KEM implementation.
 * Implements Algorithms 16, 17, and 18 from FIPS 203.
 */
public final class MLKEMImpl implements MLKEM {

    private final ParameterSet params;
    private final KPKE kpke;
    private final SecureRandom random;

    /**
     * Creates an ML-KEM instance with the specified parameter set.
     *
     * @param params the parameter set
     */
    public MLKEMImpl(ParameterSet params) {
        this(params, new SecureRandom());
    }

    /**
     * Creates an ML-KEM instance with the specified parameter set and random source.
     *
     * @param params the parameter set
     * @param random the random source
     */
    public MLKEMImpl(ParameterSet params, SecureRandom random) {
        this.params = params;
        this.kpke = new KPKE(params);
        this.random = random;
    }

    @Override
    public ParameterSet getParameterSet() {
        return params;
    }

    /**
     * ML-KEM.KeyGen (Algorithm 16 in FIPS 203).
     */
    @Override
    public KeyPair generateKeyPair() {
        byte[] d = new byte[32];
        byte[] z = new byte[32];
        random.nextBytes(d);
        random.nextBytes(z);
        return generateKeyPairInternal(d, z);
    }

    /**
     * ML-KEM.KeyGen from 64-byte seed (d || z).
     */
    @Override
    public KeyPair generateKeyPair(byte[] seed) {
        if (seed.length != 64) {
            throw new IllegalArgumentException("Seed must be 64 bytes");
        }
        byte[] d = ByteUtils.slice(seed, 0, 32);
        byte[] z = ByteUtils.slice(seed, 32, 32);
        return generateKeyPairInternal(d, z);
    }

    private KeyPair generateKeyPairInternal(byte[] d, byte[] z) {
        try {
            // Generate K-PKE key pair
            PKEKeyPair pkeKeyPair = kpke.generateKeyPair(d);
            byte[] ekPke = pkeKeyPair.getEncryptionKey();
            byte[] dkPke = pkeKeyPair.getDecryptionKey();

            // h = H(ek_pke)
            byte[] h = HashFunctions.H(ekPke);

            // Encapsulation key = ek_pke
            byte[] ekBytes = ekPke;

            // Decapsulation key = dk_pke || ek_pke || h || z
            byte[] dkBytes = ByteUtils.concat(dkPke, ekPke, h, z);

            MLKEMEncapsulationKey ek = new MLKEMEncapsulationKey(params, ekBytes);
            MLKEMDecapsulationKey dk = new MLKEMDecapsulationKey(params, dkBytes, ek);

            return new MLKEMKeyPair(ek, dk);
        } finally {
            // Zeroize sensitive seed material
            ConstantTime.zeroize(d);
            ConstantTime.zeroize(z);
        }
    }

    /**
     * ML-KEM.Encaps (Algorithm 17 in FIPS 203).
     */
    @Override
    public Encapsulation encapsulate(EncapsulationKey encapsulationKey) {
        byte[] m = new byte[32];
        random.nextBytes(m);
        return encapsulateInternal(encapsulationKey, m);
    }

    /**
     * ML-KEM.Encaps with deterministic randomness.
     */
    @Override
    public Encapsulation encapsulate(EncapsulationKey encapsulationKey, byte[] randomness) {
        if (randomness.length != 32) {
            throw new IllegalArgumentException("Randomness must be 32 bytes");
        }
        return encapsulateInternal(encapsulationKey, randomness);
    }

    private Encapsulation encapsulateInternal(EncapsulationKey encapsulationKey, byte[] m) {
        // Clone input to avoid modifying caller's data during zeroization
        byte[] mCopy = m.clone();
        byte[] r = null;
        try {
            byte[] ek = encapsulationKey.getEncoded();

            // h = H(ek)
            byte[] h = HashFunctions.H(ek);

            // (K, r) = G(m || h)
            byte[][] gr = HashFunctions.G(ByteUtils.concat(mCopy, h));
            byte[] K = gr[0];
            r = gr[1];

            // c = K-PKE.Encrypt(ek, m, r)
            byte[] c = kpke.encrypt(ek, mCopy, r);

            return new MLKEMEncapsulation(K, c);
        } finally {
            // Zeroize sensitive randomness (clone, not original)
            ConstantTime.zeroize(mCopy);
            ConstantTime.zeroize(r);
        }
    }

    /**
     * ML-KEM.Decaps (Algorithm 18 in FIPS 203).
     * Uses implicit rejection for CCA security.
     */
    @Override
    public byte[] decapsulate(DecapsulationKey decapsulationKey, byte[] ciphertext) {
        // Validate ciphertext length to prevent potential attacks
        int expectedLen = params.getCiphertextSize();
        if (ciphertext == null || ciphertext.length != expectedLen) {
            throw new IllegalArgumentException(
                "Invalid ciphertext length: expected " + expectedLen + " bytes");
        }

        byte[] dk = decapsulationKey.getEncoded();

        byte[] mPrime = null;
        byte[] rPrime = null;
        byte[] KPrime = null;
        byte[] KBar = null;

        try {
            // Parse decapsulation key: dk_pke || ek_pke || h || z
            int dkPkeLen = (params.getK() * 256 * 12) / 8;
            int ekPkeLen = params.getEncapsulationKeySize();

            byte[] dkPke = ByteUtils.slice(dk, 0, dkPkeLen);
            byte[] ekPke = ByteUtils.slice(dk, dkPkeLen, ekPkeLen);
            byte[] h = ByteUtils.slice(dk, dkPkeLen + ekPkeLen, 32);
            byte[] z = ByteUtils.slice(dk, dkPkeLen + ekPkeLen + 32, 32);

            // m' = K-PKE.Decrypt(dk_pke, c)
            mPrime = kpke.decrypt(dkPke, ciphertext);

            // (K', r') = G(m' || h)
            byte[][] gr = HashFunctions.G(ByteUtils.concat(mPrime, h));
            KPrime = gr[0];
            rPrime = gr[1];

            // K_bar = J(z || c) - implicit rejection key
            KBar = HashFunctions.J(ByteUtils.concat(z, ciphertext));

            // c' = K-PKE.Encrypt(ek_pke, m', r')
            byte[] cPrime = kpke.encrypt(ekPke, mPrime, rPrime);

            // Constant-time comparison (using fixed length since we validated above)
            boolean equal = ConstantTime.equalsFixedLength(ciphertext, cPrime, expectedLen);

            // Return K' if c == c', otherwise return K_bar (implicit rejection)
            return ConstantTime.select(equal, KPrime, KBar);
        } finally {
            // Zeroize sensitive intermediate values
            ConstantTime.zeroize(mPrime);
            ConstantTime.zeroize(rPrime);
            // Note: KPrime and KBar are both potentially returned, so we don't zeroize them here
            // The caller is responsible for the returned value
        }
    }

    /**
     * Validates an encapsulation (public) key according to FIPS 203.
     * Per Section 7.2, encapsulation key validation ensures:
     * 1. Correct length
     * 2. All decoded coefficients are in range [0, q-1]
     */
    @Override
    public boolean validateEncapsulationKey(byte[] keyBytes) {
        if (keyBytes == null || keyBytes.length != params.getEncapsulationKeySize()) {
            return false;
        }

        // ek = Encode_12(t̂) || ρ
        // t̂ is k polynomials with 12-bit coefficients
        int k = params.getK();
        int polyByteLen = (256 * 12) / 8; // 384 bytes per polynomial
        int tHatLen = k * polyByteLen;

        // Validate that remaining 32 bytes exist for ρ
        if (tHatLen + 32 != keyBytes.length) {
            return false;
        }

        // Decode and validate all coefficients in t̂
        for (int i = 0; i < k; i++) {
            for (int j = 0; j < 256 / 2; j++) {
                int offset = i * polyByteLen + j * 3;
                int b0 = keyBytes[offset] & 0xFF;
                int b1 = keyBytes[offset + 1] & 0xFF;
                int b2 = keyBytes[offset + 2] & 0xFF;

                // Extract two 12-bit coefficients
                int c0 = b0 | ((b1 & 0x0F) << 8);
                int c1 = (b1 >> 4) | (b2 << 4);

                // Check if coefficients are in valid range [0, q-1]
                if (c0 >= ParameterSet.Q || c1 >= ParameterSet.Q) {
                    return false;
                }
            }
        }

        return true;
    }

    /**
     * Validates a decapsulation (private) key according to FIPS 203.
     * Per Section 7.3, decapsulation key validation ensures:
     * 1. Correct length
     * 2. Embedded encapsulation key is valid
     * 3. Hash h matches H(ek)
     */
    @Override
    public boolean validateDecapsulationKey(byte[] keyBytes) {
        if (keyBytes == null || keyBytes.length != params.getDecapsulationKeySize()) {
            return false;
        }

        // dk = dk_pke || ek_pke || h || z
        int k = params.getK();
        int dkPkeLen = (k * 256 * 12) / 8;
        int ekPkeLen = params.getEncapsulationKeySize();

        // Validate dk_pke coefficients (12-bit encoded polynomials)
        for (int i = 0; i < k; i++) {
            int polyByteLen = (256 * 12) / 8;
            for (int j = 0; j < 256 / 2; j++) {
                int offset = i * polyByteLen + j * 3;
                int b0 = keyBytes[offset] & 0xFF;
                int b1 = keyBytes[offset + 1] & 0xFF;
                int b2 = keyBytes[offset + 2] & 0xFF;

                int c0 = b0 | ((b1 & 0x0F) << 8);
                int c1 = (b1 >> 4) | (b2 << 4);

                if (c0 >= ParameterSet.Q || c1 >= ParameterSet.Q) {
                    return false;
                }
            }
        }

        // Extract embedded ek_pke
        byte[] ekPke = ByteUtils.slice(keyBytes, dkPkeLen, ekPkeLen);

        // Validate the embedded encapsulation key
        if (!validateEncapsulationKey(ekPke)) {
            return false;
        }

        // Extract and verify h = H(ek_pke)
        byte[] storedH = ByteUtils.slice(keyBytes, dkPkeLen + ekPkeLen, 32);
        byte[] computedH = HashFunctions.H(ekPke);

        if (!ConstantTime.equals(storedH, computedH)) {
            return false;
        }

        // z (last 32 bytes) has no validation constraints - any value is valid

        return true;
    }

    // Inner classes for key implementations

    private static final class MLKEMEncapsulationKey implements EncapsulationKey {
        private final ParameterSet params;
        private final byte[] encoded;

        MLKEMEncapsulationKey(ParameterSet params, byte[] encoded) {
            this.params = params;
            this.encoded = encoded.clone();
        }

        @Override
        public byte[] getEncoded() {
            return encoded.clone();
        }

        @Override
        public ParameterSet getParameterSet() {
            return params;
        }
    }

    private static final class MLKEMDecapsulationKey implements DecapsulationKey {
        private final ParameterSet params;
        private final byte[] encoded;
        private final EncapsulationKey encapsulationKey;

        MLKEMDecapsulationKey(ParameterSet params, byte[] encoded, EncapsulationKey encapsulationKey) {
            this.params = params;
            this.encoded = encoded.clone();
            this.encapsulationKey = encapsulationKey;
        }

        @Override
        public byte[] getEncoded() {
            return encoded.clone();
        }

        @Override
        public ParameterSet getParameterSet() {
            return params;
        }

        @Override
        public EncapsulationKey getEncapsulationKey() {
            return encapsulationKey;
        }
    }

    private static final class MLKEMKeyPair implements KeyPair {
        private final EncapsulationKey encapsulationKey;
        private final DecapsulationKey decapsulationKey;

        MLKEMKeyPair(EncapsulationKey encapsulationKey, DecapsulationKey decapsulationKey) {
            this.encapsulationKey = encapsulationKey;
            this.decapsulationKey = decapsulationKey;
        }

        @Override
        public EncapsulationKey getEncapsulationKey() {
            return encapsulationKey;
        }

        @Override
        public DecapsulationKey getDecapsulationKey() {
            return decapsulationKey;
        }
    }

    private static final class MLKEMEncapsulation implements Encapsulation {
        private final byte[] sharedSecret;
        private final byte[] ciphertext;

        MLKEMEncapsulation(byte[] sharedSecret, byte[] ciphertext) {
            this.sharedSecret = sharedSecret.clone();
            this.ciphertext = ciphertext.clone();
        }

        @Override
        public byte[] getSharedSecret() {
            return sharedSecret.clone();
        }

        @Override
        public byte[] getCiphertext() {
            return ciphertext.clone();
        }
    }
}
