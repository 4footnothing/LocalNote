package app.privatenotes;

import java.nio.charset.StandardCharsets;

/** Test stub: only the parts of the Android Vault that Transfer.java uses (same code as the real Vault). */
final class Vault {
    static final int PIN_LENGTH = 10;
    static final int KDF_PBKDF2 = 1, KDF_ARGON2ID = 2;
    static final class Kdf {
        final int type, iterations, memKiB, lanes, pinLength;
        Kdf(int type, int iterations, int memKiB, int lanes, int pinLength) {
            this.type = type; this.iterations = iterations; this.memKiB = memKiB; this.lanes = lanes; this.pinLength = pinLength;
        }
    }
    static final Kdf ARGON = new Kdf(KDF_ARGON2ID, 3, 65536, 4, PIN_LENGTH);
    static byte[] derive(String pin, byte[] salt, Kdf kdf) throws Exception {
        return Argon2.hash(pin.getBytes(StandardCharsets.UTF_8), salt, kdf.iterations, kdf.memKiB, kdf.lanes, 32);
    }
}
