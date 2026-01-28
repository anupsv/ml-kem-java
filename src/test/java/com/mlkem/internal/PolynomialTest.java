package com.mlkem.internal;

import com.mlkem.internal.algebra.FieldElement;
import com.mlkem.internal.algebra.Polynomial;
import com.mlkem.internal.algebra.NttPolynomial;
import org.junit.jupiter.api.Test;

import java.util.Random;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Tests for Polynomial operations.
 */
class PolynomialTest {

    @Test
    void testPolynomialAddition() {
        int[] a = new int[256];
        int[] b = new int[256];
        a[0] = 100;
        a[1] = 200;
        b[0] = 50;
        b[1] = 150;

        Polynomial pa = new Polynomial(a);
        Polynomial pb = new Polynomial(b);
        Polynomial sum = pa.add(pb);

        assertEquals(150, sum.get(0));
        assertEquals(350, sum.get(1));
    }

    @Test
    void testPolynomialSubtraction() {
        int[] a = new int[256];
        int[] b = new int[256];
        a[0] = 100;
        a[1] = 200;
        b[0] = 50;
        b[1] = 300;

        Polynomial pa = new Polynomial(a);
        Polynomial pb = new Polynomial(b);
        Polynomial diff = pa.subtract(pb);

        assertEquals(50, diff.get(0));
        // 200 - 300 = -100 mod q = 3229
        assertEquals(FieldElement.Q - 100, diff.get(1));
    }

    @Test
    void testNttRoundTrip() {
        Random random = new Random(42);
        int[] coeffs = new int[256];
        for (int i = 0; i < 256; i++) {
            coeffs[i] = random.nextInt(FieldElement.Q);
        }

        Polynomial p = new Polynomial(coeffs);
        NttPolynomial ntt = p.toNtt();
        Polynomial recovered = ntt.fromNtt();

        for (int i = 0; i < 256; i++) {
            assertEquals(coeffs[i], recovered.get(i),
                "Coefficient " + i + " mismatch after NTT round-trip");
        }
    }

    @Test
    void testCBDSamplingEta2() {
        // Create deterministic bytes
        byte[] bytes = new byte[128]; // 64 * eta = 64 * 2 = 128
        for (int i = 0; i < bytes.length; i++) {
            bytes[i] = (byte) i;
        }

        Polynomial p = Polynomial.sampleCBD(bytes, 2);

        // All coefficients should be in [-2, 2] mod q
        for (int i = 0; i < 256; i++) {
            int coeff = p.get(i);
            // Coefficient should be 0, 1, 2, q-1, or q-2
            boolean valid = coeff == 0 || coeff == 1 || coeff == 2 ||
                           coeff == FieldElement.Q - 1 || coeff == FieldElement.Q - 2;
            assertTrue(valid,
                "CBD eta=2 coefficient " + i + " = " + coeff + " is not in range [-2, 2] mod q");
        }
    }

    @Test
    void testCBDSamplingEta3() {
        // Create deterministic bytes
        byte[] bytes = new byte[192]; // 64 * eta = 64 * 3 = 192
        for (int i = 0; i < bytes.length; i++) {
            bytes[i] = (byte) i;
        }

        Polynomial p = Polynomial.sampleCBD(bytes, 3);

        // All coefficients should be in [-3, 3] mod q
        for (int i = 0; i < 256; i++) {
            int coeff = p.get(i);
            // Coefficient should be 0, 1, 2, 3, q-1, q-2, or q-3
            boolean valid = coeff <= 3 || coeff >= FieldElement.Q - 3;
            assertTrue(valid,
                "CBD eta=3 coefficient " + i + " = " + coeff + " is not in range [-3, 3] mod q");
        }
    }

    @Test
    void testNttMultiplication() {
        // Test simple multiplication
        int[] a = new int[256];
        int[] b = new int[256];
        a[0] = 2;  // a(x) = 2
        b[0] = 3;  // b(x) = 3

        Polynomial pa = new Polynomial(a);
        Polynomial pb = new Polynomial(b);

        NttPolynomial nttA = pa.toNtt();
        NttPolynomial nttB = pb.toNtt();
        NttPolynomial nttC = nttA.multiply(nttB);
        Polynomial pc = nttC.fromNtt();

        // 2 * 3 = 6
        assertEquals(6, pc.get(0));
        for (int i = 1; i < 256; i++) {
            assertEquals(0, pc.get(i), "Expected 0 at position " + i);
        }
    }
}
