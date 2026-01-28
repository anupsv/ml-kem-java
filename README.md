# ML-KEM Java

A pure Java implementation of **ML-KEM** (Module-Lattice-based Key-Encapsulation Mechanism) as specified in [NIST FIPS 203](https://csrc.nist.gov/pubs/fips/203/final).

ML-KEM is a post-quantum cryptographic algorithm designed to be secure against attacks by both classical and quantum computers. It is the standardized version of CRYSTALS-Kyber, selected by NIST as the primary key encapsulation mechanism for post-quantum cryptography.

## Features

- **Full FIPS 203 Compliance** - Implements all algorithms from the NIST standard
- **All Security Levels** - Supports ML-KEM-512, ML-KEM-768, and ML-KEM-1024
- **Pure Java** - No native dependencies required (uses Bouncy Castle for SHA-3/SHAKE)
- **Production Ready** - Validated against official NIST ACVP test vectors
- **Security Focused** - Constant-time operations, implicit rejection, and zeroization of sensitive data
- **Clean API** - Simple, intuitive interface for key generation, encapsulation, and decapsulation
- **Well Tested** - Comprehensive unit tests and Known Answer Tests (KATs)

## Security Levels

| Parameter Set | Security Level | Classical Security | Public Key | Ciphertext |
|--------------|----------------|-------------------|------------|------------|
| ML-KEM-512   | Level 1        | 128-bit           | 800 bytes  | 768 bytes  |
| ML-KEM-768   | Level 3        | 192-bit           | 1184 bytes | 1088 bytes |
| ML-KEM-1024  | Level 5        | 256-bit           | 1568 bytes | 1568 bytes |

## Installation

### Gradle

```kotlin
dependencies {
    implementation("com.mlkem:ml-kem-java:1.0.0")
}
```

### Maven

```xml
<dependency>
    <groupId>com.mlkem</groupId>
    <artifactId>ml-kem-java</artifactId>
    <version>1.0.0</version>
</dependency>
```

### Building from Source

```bash
git clone https://github.com/anupsv/ml-kem-java.git
cd ml-kem-java
./gradlew build
```

## Quick Start

### Basic Key Exchange

```java
import com.mlkem.*;

// Create ML-KEM instance (choose your security level)
MLKEM kem = MLKEMFactory.createMLKEM768();

// Alice generates a key pair
KeyPair keyPair = kem.generateKeyPair();
EncapsulationKey publicKey = keyPair.getEncapsulationKey();
DecapsulationKey privateKey = keyPair.getDecapsulationKey();

// Alice sends her public key to Bob...

// Bob encapsulates a shared secret using Alice's public key
Encapsulation encapsulation = kem.encapsulate(publicKey);
byte[] sharedSecretBob = encapsulation.getSharedSecret();
byte[] ciphertext = encapsulation.getCiphertext();

// Bob sends the ciphertext to Alice...

// Alice decapsulates to recover the same shared secret
byte[] sharedSecretAlice = kem.decapsulate(privateKey, ciphertext);

// Both parties now have the same 32-byte shared secret
// Use it to derive symmetric encryption keys (e.g., with HKDF)
```

### Choosing a Security Level

```java
// Security Level 1 (128-bit) - Fastest, suitable for most applications
MLKEM kem512 = MLKEMFactory.createMLKEM512();

// Security Level 3 (192-bit) - Recommended for general use
MLKEM kem768 = MLKEMFactory.createMLKEM768();

// Security Level 5 (256-bit) - Highest security, for sensitive applications
MLKEM kem1024 = MLKEMFactory.createMLKEM1024();

// Or use the generic factory method
MLKEM kem = MLKEMFactory.create(ParameterSet.ML_KEM_768);
```

### Deterministic Operations (for Testing)

```java
MLKEM kem = MLKEMFactory.createMLKEM768();

// Deterministic key generation from a 64-byte seed
byte[] seed = new byte[64];
// ... fill seed with known values ...
KeyPair keyPair = kem.generateKeyPair(seed);

// Deterministic encapsulation with 32 bytes of randomness
byte[] randomness = new byte[32];
// ... fill randomness with known values ...
Encapsulation enc = kem.encapsulate(publicKey, randomness);
```

### Serializing Keys

```java
// Get raw key bytes for storage or transmission
byte[] publicKeyBytes = keyPair.getEncapsulationKey().getEncoded();
byte[] privateKeyBytes = keyPair.getDecapsulationKey().getEncoded();

// Keys can be reconstructed from bytes for decapsulation
// (Implementation provides internal key classes)
```

## API Reference

### MLKEM Interface

| Method | Description |
|--------|-------------|
| `generateKeyPair()` | Generate a new random key pair |
| `generateKeyPair(byte[] seed)` | Generate a deterministic key pair from a 64-byte seed |
| `encapsulate(EncapsulationKey ek)` | Encapsulate a shared secret |
| `encapsulate(EncapsulationKey ek, byte[] randomness)` | Deterministic encapsulation |
| `decapsulate(DecapsulationKey dk, byte[] ciphertext)` | Decapsulate to recover shared secret |
| `getParameterSet()` | Get the parameter set for this instance |

### Key Sizes

| Parameter Set | Encapsulation Key | Decapsulation Key | Ciphertext | Shared Secret |
|--------------|-------------------|-------------------|------------|---------------|
| ML-KEM-512   | 800 bytes         | 1632 bytes        | 768 bytes  | 32 bytes      |
| ML-KEM-768   | 1184 bytes        | 2400 bytes        | 1088 bytes | 32 bytes      |
| ML-KEM-1024  | 1568 bytes        | 3168 bytes        | 1568 bytes | 32 bytes      |

## Security Considerations

### Implicit Rejection

This implementation uses **implicit rejection** as specified in FIPS 203. When decapsulation fails (e.g., due to a modified ciphertext), the algorithm returns a pseudorandom value derived from the private key and ciphertext, rather than an error. This provides IND-CCA2 security and prevents timing-based oracle attacks.

### Constant-Time Operations

Security-critical operations are implemented to run in constant time where feasible:
- Byte array comparisons use XOR accumulation
- Conditional selection uses bitwise operations
- Field arithmetic avoids data-dependent branches

**Note:** Achieving true constant-time behavior in Java is challenging due to JIT compilation. For highest-security applications, consider native implementations.

### Zeroization

Sensitive intermediate values (seeds, randomness, secret polynomials) are zeroized after use. Due to Java's garbage collection, this is a best-effort measure.

### Recommendations

1. **Use ML-KEM-768** for most applications (good balance of security and performance)
2. **Use ML-KEM-1024** for long-term secrets or classified information
3. **Combine with classical cryptography** in hybrid schemes during the transition period
4. **Use the shared secret with a KDF** (e.g., HKDF) to derive encryption keys

## Testing

Run the test suite:

```bash
./gradlew test
```

### Test Coverage

- **Unit Tests** - Polynomial arithmetic, NTT transforms, compression, encoding
- **Integration Tests** - Full key generation, encapsulation, decapsulation cycles
- **Known Answer Tests (KAT)** - Validated against NIST ACVP test vectors for:
  - Key Generation (all parameter sets)
  - Encapsulation (all parameter sets)
  - Decapsulation (all parameter sets, including implicit rejection cases)

## Project Structure

```
src/main/java/com/mlkem/
├── MLKEM.java                 # Main interface
├── MLKEMFactory.java          # Factory for creating instances
├── ParameterSet.java          # ML-KEM-512/768/1024 parameters
├── KeyPair.java               # Key pair interface
├── EncapsulationKey.java      # Public key interface
├── DecapsulationKey.java      # Private key interface
├── Encapsulation.java         # Encapsulation result interface
└── internal/
    ├── MLKEMImpl.java         # Core KEM implementation
    ├── algebra/               # Polynomial and NTT operations
    │   ├── FieldElement.java  # Z_q arithmetic
    │   ├── Polynomial.java    # Polynomial in coefficient form
    │   ├── NttPolynomial.java # Polynomial in NTT form
    │   ├── NttTransform.java  # Forward/inverse NTT
    │   ├── NttVector.java     # Vector of NTT polynomials
    │   └── NttMatrix.java     # Matrix operations
    ├── compress/              # Compression functions
    ├── crypto/                # Hash functions (SHA-3, SHAKE)
    ├── encode/                # Byte encoding/decoding
    ├── pke/                   # K-PKE encryption scheme
    └── util/                  # Utilities (constant-time ops, etc.)
```

## Dependencies

- **Java 17+** - Required
- **Bouncy Castle** (`bcprov-jdk18on:1.78.1`) - SHA-3 and SHAKE implementations
- **JUnit 5** (test only) - Unit testing framework
- **Jackson** (test only) - JSON parsing for test vectors

## Performance

Performance varies by security level and hardware. Typical operations on modern hardware:

| Operation | ML-KEM-512 | ML-KEM-768 | ML-KEM-1024 |
|-----------|------------|------------|-------------|
| Key Generation | ~0.3 ms | ~0.5 ms | ~0.8 ms |
| Encapsulation | ~0.3 ms | ~0.5 ms | ~0.8 ms |
| Decapsulation | ~0.4 ms | ~0.6 ms | ~0.9 ms |

*Benchmarks are approximate and vary based on JVM, hardware, and system load.*

## Standards Compliance

This implementation follows:
- **NIST FIPS 203** - Module-Lattice-Based Key-Encapsulation Mechanism Standard
- Algorithm numbers reference the FIPS 203 specification directly in code comments

## Contributing

Contributions are welcome! Please ensure:
1. All tests pass (`./gradlew test`)
2. Code follows existing style conventions
3. Security-sensitive changes include appropriate review

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

## References

- [NIST FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) - ML-KEM Standard
- [CRYSTALS-Kyber](https://pq-crystals.org/kyber/) - Original algorithm specification
- [NIST Post-Quantum Cryptography](https://csrc.nist.gov/projects/post-quantum-cryptography) - PQC standardization project

## Acknowledgments

- NIST for the FIPS 203 standard and test vectors
- The CRYSTALS team for the original Kyber algorithm
- The Bouncy Castle team for cryptographic primitives
