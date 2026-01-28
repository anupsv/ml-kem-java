package com.mlkem.internal;

import com.mlkem.internal.algebra.NttTransform;
import com.mlkem.internal.algebra.FieldElement;
import org.junit.jupiter.api.Test;

import java.util.Random;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Tests for NTT transformation.
 */
class NttTransformTest {

    @Test
    void testNttRoundTrip() {
        Random random = new Random(42);
        int[] original = new int[256];
        for (int i = 0; i < 256; i++) {
            original[i] = random.nextInt(FieldElement.Q);
        }

        int[] ntt = NttTransform.ntt(original);
        int[] recovered = NttTransform.invNtt(ntt);

        // All coefficients should match after round-trip
        for (int i = 0; i < 256; i++) {
            int expected = original[i] % FieldElement.Q;
            int actual = recovered[i] % FieldElement.Q;
            if (expected < 0) expected += FieldElement.Q;
            if (actual < 0) actual += FieldElement.Q;
            assertEquals(expected, actual, "Coefficient " + i + " mismatch");
        }
    }

    @Test
    void testNttMultiplication() {
        // Test that NTT multiplication corresponds to polynomial multiplication
        // a(x) = 1 + x
        int[] a = new int[256];
        a[0] = 1;
        a[1] = 1;

        // b(x) = 1 + x
        int[] b = new int[256];
        b[0] = 1;
        b[1] = 1;

        // c(x) = a(x) * b(x) = 1 + 2x + x^2
        int[] aHat = NttTransform.ntt(a);
        int[] bHat = NttTransform.ntt(b);
        int[] cHat = NttTransform.nttMul(aHat, bHat);
        int[] c = NttTransform.invNtt(cHat);

        // Expected: c[0] = 1, c[1] = 2, c[2] = 1
        assertEquals(1, c[0] % FieldElement.Q);
        assertEquals(2, c[1] % FieldElement.Q);
        assertEquals(1, c[2] % FieldElement.Q);

        // Rest should be 0
        for (int i = 3; i < 256; i++) {
            int val = c[i] % FieldElement.Q;
            if (val < 0) val += FieldElement.Q;
            assertEquals(0, val, "Coefficient " + i + " should be 0");
        }
    }

    @Test
    void testNttOfZero() {
        int[] zero = new int[256];
        int[] nttZero = NttTransform.ntt(zero);

        for (int i = 0; i < 256; i++) {
            assertEquals(0, nttZero[i], "NTT of zero should be zero");
        }
    }

    @Test
    void testNttLinearity() {
        Random random = new Random(123);

        int[] a = new int[256];
        int[] b = new int[256];
        for (int i = 0; i < 256; i++) {
            a[i] = random.nextInt(FieldElement.Q);
            b[i] = random.nextInt(FieldElement.Q);
        }

        // Compute NTT(a + b)
        int[] sum = new int[256];
        for (int i = 0; i < 256; i++) {
            sum[i] = FieldElement.add(a[i], b[i]);
        }
        int[] nttSum = NttTransform.ntt(sum);

        // Compute NTT(a) + NTT(b)
        int[] nttA = NttTransform.ntt(a);
        int[] nttB = NttTransform.ntt(b);
        int[] nttSumExpected = new int[256];
        for (int i = 0; i < 256; i++) {
            nttSumExpected[i] = FieldElement.add(nttA[i], nttB[i]);
        }

        // They should be equal (NTT is linear)
        for (int i = 0; i < 256; i++) {
            assertEquals(nttSumExpected[i], nttSum[i],
                "NTT linearity failed at coefficient " + i);
        }
    }
}
