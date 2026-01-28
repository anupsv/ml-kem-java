package com.mlkem.internal.pke;

import com.mlkem.ParameterSet;
import com.mlkem.internal.algebra.*;
import com.mlkem.internal.compress.Compression;
import com.mlkem.internal.crypto.HashFunctions;
import com.mlkem.internal.crypto.PRF;
import com.mlkem.internal.encode.ByteEncoding;
import com.mlkem.internal.util.ByteUtils;
import com.mlkem.internal.util.ConstantTime;

/**
 * K-PKE (Module-Lattice-based Public Key Encryption) implementation.
 * Implements Algorithms 13, 14, and 15 from FIPS 203.
 */
public final class KPKE {

    private final ParameterSet params;

    /**
     * Creates a K-PKE instance with the specified parameter set.
     *
     * @param params the parameter set
     */
    public KPKE(ParameterSet params) {
        this.params = params;
    }

    /**
     * K-PKE.KeyGen (Algorithm 13 in FIPS 203).
     * Generates a K-PKE key pair from a 32-byte seed.
     *
     * @param d the 32-byte seed
     * @return the PKE key pair
     */
    public PKEKeyPair generateKeyPair(byte[] d) {
        byte[] sigma = null;
        try {
            int k = params.getK();
            int eta1 = params.getEta1();

            // G(d || k) -> (rho, sigma) with domain separation (FIPS 203 final)
            byte[] dWithDomainSep = new byte[d.length + 1];
            System.arraycopy(d, 0, dWithDomainSep, 0, d.length);
            dWithDomainSep[d.length] = (byte) k;  // Module dimension as domain separator
            byte[][] gs = HashFunctions.G(dWithDomainSep);
            byte[] rho = gs[0];
            sigma = gs[1];

            // Generate matrix A from rho
            NttMatrix aHat = NttMatrix.expandA(rho, k);

            // Sample secret vector s and error vector e
            NttPolynomial[] sHat = new NttPolynomial[k];
            NttPolynomial[] eHat = new NttPolynomial[k];

            int nonce = 0;
            for (int i = 0; i < k; i++) {
                byte[] prfOutput = PRF.prfEta(sigma, nonce++, eta1);
                Polynomial s = Polynomial.sampleCBD(prfOutput, eta1);
                sHat[i] = s.toNtt();
                ConstantTime.zeroize(prfOutput);
            }
            for (int i = 0; i < k; i++) {
                byte[] prfOutput = PRF.prfEta(sigma, nonce++, eta1);
                Polynomial e = Polynomial.sampleCBD(prfOutput, eta1);
                eHat[i] = e.toNtt();
                ConstantTime.zeroize(prfOutput);
            }

            NttVector sHatVec = new NttVector(sHat);
            NttVector eHatVec = new NttVector(eHat);

            // t_hat = A_hat * s_hat + e_hat
            NttVector tHat = aHat.multiply(sHatVec).add(eHatVec);

            // Encode encryption key: ek = Encode_12(t_hat) || rho
            byte[] tHatEncoded = encodeNttVector(tHat, 12);
            byte[] encryptionKey = ByteUtils.concat(tHatEncoded, rho);

            // Encode decryption key: dk = Encode_12(s_hat)
            byte[] decryptionKey = encodeNttVector(sHatVec, 12);

            return new PKEKeyPair(encryptionKey, decryptionKey);
        } finally {
            // Zeroize the secret sigma value
            ConstantTime.zeroize(sigma);
        }
    }

    /**
     * K-PKE.Encrypt (Algorithm 14 in FIPS 203).
     * Encrypts a 32-byte message using the encryption key.
     *
     * @param encryptionKey the K-PKE encryption key
     * @param message the 32-byte message to encrypt
     * @param randomness the 32-byte randomness (r from G(m || H(ek)))
     * @return the ciphertext
     */
    public byte[] encrypt(byte[] encryptionKey, byte[] message, byte[] randomness) {
        int k = params.getK();
        int eta1 = params.getEta1();
        int eta2 = params.getEta2();
        int du = params.getDu();
        int dv = params.getDv();

        // Parse encryption key
        int tHatByteLen = (k * 256 * 12) / 8;
        byte[] tHatBytes = ByteUtils.slice(encryptionKey, 0, tHatByteLen);
        byte[] rho = ByteUtils.slice(encryptionKey, tHatByteLen, 32);

        // Decode t_hat
        NttVector tHat = decodeNttVector(tHatBytes, k, 12);

        // Generate matrix A^T from rho
        NttMatrix aHat = NttMatrix.expandA(rho, k);

        // Sample vectors r, e1, e2
        NttPolynomial[] rHat = new NttPolynomial[k];
        Polynomial[] e1 = new Polynomial[k];

        int nonce = 0;
        for (int i = 0; i < k; i++) {
            byte[] prfOutput = PRF.prfEta(randomness, nonce++, eta1);
            Polynomial r = Polynomial.sampleCBD(prfOutput, eta1);
            rHat[i] = r.toNtt();
            ConstantTime.zeroize(prfOutput);
        }
        for (int i = 0; i < k; i++) {
            byte[] prfOutput = PRF.prfEta(randomness, nonce++, eta2);
            e1[i] = Polynomial.sampleCBD(prfOutput, eta2);
            ConstantTime.zeroize(prfOutput);
        }
        byte[] prfOutput = PRF.prfEta(randomness, nonce, eta2);
        Polynomial e2 = Polynomial.sampleCBD(prfOutput, eta2);
        ConstantTime.zeroize(prfOutput);

        NttVector rHatVec = new NttVector(rHat);

        // u = NTT^-1(A^T * r_hat) + e1
        NttVector aTrHat = aHat.multiplyTranspose(rHatVec);
        Polynomial[] u = new Polynomial[k];
        Polynomial[] aTrHatInv = aTrHat.fromNtt();
        for (int i = 0; i < k; i++) {
            u[i] = aTrHatInv[i].add(e1[i]);
        }

        // v = NTT^-1(t_hat^T * r_hat) + e2 + Decompress_1(m)
        NttPolynomial tHatDotRHat = tHat.dot(rHatVec);
        Polynomial v = tHatDotRHat.fromNtt().add(e2);

        // Decode and decompress message
        int[] mCoeffs = ByteEncoding.decodePolynomial(message, 1);
        int[] mDecompressed = Compression.decompressPolynomial(mCoeffs, 1);
        v = v.add(new Polynomial(mDecompressed));

        // Compress and encode u
        byte[] c1 = encodeCompressedVector(u, du);

        // Compress and encode v
        int[] vCoeffs = Compression.compressPolynomial(v.getCoefficients(), dv);
        byte[] c2 = ByteEncoding.encodePolynomial(vCoeffs, dv);

        return ByteUtils.concat(c1, c2);
    }

    /**
     * K-PKE.Decrypt (Algorithm 15 in FIPS 203).
     * Decrypts a ciphertext using the decryption key.
     *
     * @param decryptionKey the K-PKE decryption key
     * @param ciphertext the ciphertext to decrypt
     * @return the 32-byte decrypted message
     */
    public byte[] decrypt(byte[] decryptionKey, byte[] ciphertext) {
        int k = params.getK();
        int du = params.getDu();
        int dv = params.getDv();

        // Parse ciphertext
        int c1Len = (k * 256 * du) / 8;
        byte[] c1 = ByteUtils.slice(ciphertext, 0, c1Len);
        byte[] c2 = ByteUtils.slice(ciphertext, c1Len, ciphertext.length - c1Len);

        // Decode and decompress u
        Polynomial[] u = decodeDecompressedVector(c1, k, du);

        // Decode and decompress v
        int[] vCoeffs = ByteEncoding.decodePolynomial(c2, dv);
        int[] vDecompressed = Compression.decompressPolynomial(vCoeffs, dv);
        Polynomial v = new Polynomial(vDecompressed);

        // Decode s_hat
        NttVector sHat = decodeNttVector(decryptionKey, k, 12);

        // Convert u to NTT domain
        NttVector uHat = NttVector.fromPolynomials(u);

        // w = v - NTT^-1(s_hat^T * u_hat)
        NttPolynomial sHatDotUHat = sHat.dot(uHat);
        Polynomial sHatDotUHatInv = sHatDotUHat.fromNtt();
        Polynomial w = v.subtract(sHatDotUHatInv);

        // Compress w to 1 bit (extract message)
        int[] wCoeffs = Compression.compressPolynomial(w.getCoefficients(), 1);
        return ByteEncoding.encodePolynomial(wCoeffs, 1);
    }

    // Helper methods

    /**
     * Encodes an NTT vector directly (without inverse NTT).
     * The coefficients are encoded as-is in NTT form.
     */
    private byte[] encodeNttVector(NttVector vec, int d) {
        int polyByteLen = (256 * d) / 8;
        byte[] result = new byte[vec.size() * polyByteLen];

        for (int i = 0; i < vec.size(); i++) {
            byte[] encoded = ByteEncoding.encodePolynomial(vec.get(i).getCoefficients(), d);
            System.arraycopy(encoded, 0, result, i * polyByteLen, polyByteLen);
        }
        return result;
    }

    /**
     * Decodes bytes directly into an NTT vector (without forward NTT).
     * The coefficients are decoded as-is into NTT form.
     */
    private NttVector decodeNttVector(byte[] bytes, int k, int d) {
        int polyByteLen = (256 * d) / 8;
        NttPolynomial[] nttPolys = new NttPolynomial[k];

        for (int i = 0; i < k; i++) {
            byte[] polyBytes = ByteUtils.slice(bytes, i * polyByteLen, polyByteLen);
            int[] coefficients = ByteEncoding.decodePolynomial(polyBytes, d);
            nttPolys[i] = new NttPolynomial(coefficients);
        }
        return new NttVector(nttPolys);
    }

    private byte[] encodeCompressedVector(Polynomial[] polys, int d) {
        int polyByteLen = (256 * d) / 8;
        byte[] result = new byte[polys.length * polyByteLen];

        for (int i = 0; i < polys.length; i++) {
            int[] compressed = Compression.compressPolynomial(polys[i].getCoefficients(), d);
            byte[] encoded = ByteEncoding.encodePolynomial(compressed, d);
            System.arraycopy(encoded, 0, result, i * polyByteLen, polyByteLen);
        }

        return result;
    }

    private Polynomial[] decodeDecompressedVector(byte[] bytes, int k, int d) {
        int polyByteLen = (256 * d) / 8;
        Polynomial[] polys = new Polynomial[k];

        for (int i = 0; i < k; i++) {
            byte[] polyBytes = ByteUtils.slice(bytes, i * polyByteLen, polyByteLen);
            int[] decoded = ByteEncoding.decodePolynomial(polyBytes, d);
            int[] decompressed = Compression.decompressPolynomial(decoded, d);
            polys[i] = new Polynomial(decompressed);
        }

        return polys;
    }
}
