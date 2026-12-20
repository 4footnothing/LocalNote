package app.privatenotes;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

/**
 * Argon2id (RFC 9106, version 0x13) with BLAKE2b, in plain Java so it runs on any Android phone.
 * Lanes are filled in parallel threads, one per lane.
 */
final class Argon2 {
    private static final int SYNC_POINTS = 4;
    private static final int BLOCK_LONGS = 128;          // 1024-byte block as 128 64-bit words
    private static final int ADDRESSES_IN_BLOCK = 128;
    private static final int TYPE_ID = 2;
    private static final int VERSION = 0x13;

    private Argon2() { }

    /**
     * @param memoryKiB memory cost in KiB (blocks)
     * @param iterations number of passes
     * @param lanes degree of parallelism
     */
    static byte[] hash(byte[] password, byte[] salt, int iterations, int memoryKiB, int lanes, int outLen) throws Exception {
        return hash(password, salt, new byte[0], new byte[0], iterations, memoryKiB, lanes, outLen);
    }

    static byte[] hash(byte[] password, byte[] salt, byte[] secret, byte[] ad, int iterations, int memoryKiB, int lanes, int outLen) throws Exception {
        if (lanes < 1 || iterations < 1 || outLen < 4) throw new IllegalArgumentException("bad parameters");
        int memoryBlocks = Math.max(memoryKiB, 2 * SYNC_POINTS * lanes);
        final int segmentLength = memoryBlocks / (lanes * SYNC_POINTS);
        memoryBlocks = segmentLength * lanes * SYNC_POINTS;
        final int laneLength = segmentLength * SYNC_POINTS;
        final long[] memory = new long[memoryBlocks * BLOCK_LONGS];
        try {
            // H0
            Blake2b h = new Blake2b(64);
            h.updateInt(lanes); h.updateInt(outLen); h.updateInt(memoryKiB); h.updateInt(iterations);
            h.updateInt(VERSION); h.updateInt(TYPE_ID);
            h.updateInt(password.length); h.update(password);
            h.updateInt(salt.length); h.update(salt);
            h.updateInt(secret.length); h.update(secret);
            h.updateInt(ad.length); h.update(ad);
            byte[] h0 = Arrays.copyOf(h.digest(), 72);

            byte[] blockBytes = new byte[1024];
            for (int l = 0; l < lanes; l++) {
                for (int k = 0; k < 2; k++) {
                    putInt(h0, 64, k);
                    putInt(h0, 68, l);
                    hashLong(h0, blockBytes);
                    bytesToBlock(blockBytes, memory, (l * laneLength + k) * BLOCK_LONGS);
                }
            }
            Arrays.fill(h0, (byte) 0);

            final int fLanes = lanes, fIterations = iterations, fMemoryBlocks = memoryBlocks;
            ExecutorService pool = lanes > 1 ? Executors.newFixedThreadPool(Math.min(lanes, Runtime.getRuntime().availableProcessors())) : null;
            try {
                for (int pass = 0; pass < iterations; pass++) {
                    for (int slice = 0; slice < SYNC_POINTS; slice++) {
                        if (pool == null) {
                            fillSegment(memory, pass, 0, slice, fLanes, laneLength, segmentLength, fMemoryBlocks, fIterations);
                        } else {
                            List<Future<?>> jobs = new ArrayList<>();
                            for (int l = 0; l < lanes; l++) {
                                final int p = pass, lane = l, s = slice;
                                jobs.add(pool.submit((Callable<Void>) () -> {
                                    fillSegment(memory, p, lane, s, fLanes, laneLength, segmentLength, fMemoryBlocks, fIterations);
                                    return null;
                                }));
                            }
                            for (Future<?> f : jobs) f.get();
                        }
                    }
                }
            } finally {
                if (pool != null) pool.shutdownNow();
            }

            // final block = XOR of the last block of every lane
            long[] fin = new long[BLOCK_LONGS];
            for (int l = 0; l < lanes; l++) {
                int off = (l * laneLength + laneLength - 1) * BLOCK_LONGS;
                for (int k = 0; k < BLOCK_LONGS; k++) fin[k] ^= memory[off + k];
            }
            blockToBytes(fin, 0, blockBytes);
            byte[] out = new byte[outLen];
            hashLongVar(blockBytes, out);
            Arrays.fill(blockBytes, (byte) 0);
            return out;
        } finally {
            Arrays.fill(memory, 0L);
        }
    }

    private static void fillSegment(long[] memory, int pass, int lane, int slice, int lanes, int laneLength,
                                    int segmentLength, int memoryBlocks, int iterations) {
        long[] tmpR = new long[BLOCK_LONGS], tmp = new long[BLOCK_LONGS];
        boolean dataIndependent = pass == 0 && slice < SYNC_POINTS / 2;
        long[] address = null, input = null, zero = null;
        if (dataIndependent) {
            address = new long[BLOCK_LONGS];
            input = new long[BLOCK_LONGS];
            zero = new long[BLOCK_LONGS];
            input[0] = pass; input[1] = lane; input[2] = slice; input[3] = memoryBlocks; input[4] = iterations; input[5] = TYPE_ID;
        }
        int start = 0;
        if (pass == 0 && slice == 0) {
            start = 2;
            if (dataIndependent) nextAddresses(address, input, zero, tmpR, tmp);
        }
        int curr = lane * laneLength + slice * segmentLength + start;
        int prev = (curr % laneLength == 0) ? curr + laneLength - 1 : curr - 1;
        for (int i = start; i < segmentLength; i++, curr++, prev++) {
            if (curr % laneLength == 1) prev = curr - 1;
            long rand;
            if (dataIndependent) {
                if (i % ADDRESSES_IN_BLOCK == 0) nextAddresses(address, input, zero, tmpR, tmp);
                rand = address[i % ADDRESSES_IN_BLOCK];
            } else {
                rand = memory[prev * BLOCK_LONGS];
            }
            int refLane = (int) ((rand >>> 32) % lanes);
            if (pass == 0 && slice == 0) refLane = lane;
            int refIndex = indexAlpha(pass, slice, i, segmentLength, laneLength, rand & 0xFFFFFFFFL, refLane == lane);
            fillBlock(memory, prev * BLOCK_LONGS, (refLane * laneLength + refIndex) * BLOCK_LONGS, curr * BLOCK_LONGS, pass != 0, tmpR, tmp);
        }
    }

    private static int indexAlpha(int pass, int slice, int index, int segmentLength, int laneLength, long pseudoRand, boolean sameLane) {
        long area;
        if (pass == 0) {
            if (slice == 0) area = index - 1;
            else if (sameLane) area = (long) slice * segmentLength + index - 1;
            else area = (long) slice * segmentLength + (index == 0 ? -1 : 0);
        } else {
            if (sameLane) area = laneLength - segmentLength + index - 1;
            else area = laneLength - segmentLength + (index == 0 ? -1 : 0);
        }
        long rel = (pseudoRand * pseudoRand) >>> 32;
        rel = area - 1 - ((area * rel) >>> 32);
        long startPos = 0;
        if (pass != 0) startPos = (slice == SYNC_POINTS - 1) ? 0 : (long) (slice + 1) * segmentLength;
        return (int) ((startPos + rel) % laneLength);
    }

    private static void nextAddresses(long[] address, long[] input, long[] zero, long[] tmpR, long[] tmp) {
        input[6]++;
        long[] scratch = new long[BLOCK_LONGS];
        g(zero, 0, input, 0, address, 0, false, tmpR, tmp);
        System.arraycopy(address, 0, scratch, 0, BLOCK_LONGS);
        g(zero, 0, scratch, 0, address, 0, false, tmpR, tmp);
    }

    private static void fillBlock(long[] m, int prev, int ref, int next, boolean withXor, long[] tmpR, long[] tmp) {
        g(m, prev, m, ref, m, next, withXor, tmpR, tmp);
    }

    /** The compression function G: next = P(prev ^ ref) ^ (prev ^ ref) [^ next]. */
    private static void g(long[] xa, int xo, long[] ya, int yo, long[] out, int oo, boolean withXor, long[] r, long[] tmp) {
        for (int k = 0; k < BLOCK_LONGS; k++) r[k] = xa[xo + k] ^ ya[yo + k];
        System.arraycopy(r, 0, tmp, 0, BLOCK_LONGS);
        if (withXor) for (int k = 0; k < BLOCK_LONGS; k++) tmp[k] ^= out[oo + k];
        for (int i = 0; i < 8; i++) {
            int b = 16 * i;
            round(r, b, b + 1, b + 2, b + 3, b + 4, b + 5, b + 6, b + 7, b + 8, b + 9, b + 10, b + 11, b + 12, b + 13, b + 14, b + 15);
        }
        for (int i = 0; i < 8; i++) {
            int b = 2 * i;
            round(r, b, b + 1, b + 16, b + 17, b + 32, b + 33, b + 48, b + 49, b + 64, b + 65, b + 80, b + 81, b + 96, b + 97, b + 112, b + 113);
        }
        for (int k = 0; k < BLOCK_LONGS; k++) out[oo + k] = tmp[k] ^ r[k];
    }

    private static void round(long[] v, int v0, int v1, int v2, int v3, int v4, int v5, int v6, int v7,
                              int v8, int v9, int v10, int v11, int v12, int v13, int v14, int v15) {
        gb(v, v0, v4, v8, v12); gb(v, v1, v5, v9, v13); gb(v, v2, v6, v10, v14); gb(v, v3, v7, v11, v15);
        gb(v, v0, v5, v10, v15); gb(v, v1, v6, v11, v12); gb(v, v2, v7, v8, v13); gb(v, v3, v4, v9, v14);
    }

    private static long fBlaMka(long x, long y) {
        return x + y + 2 * ((x & 0xFFFFFFFFL) * (y & 0xFFFFFFFFL));
    }

    private static void gb(long[] v, int a, int b, int c, int d) {
        v[a] = fBlaMka(v[a], v[b]); v[d] = Long.rotateRight(v[d] ^ v[a], 32);
        v[c] = fBlaMka(v[c], v[d]); v[b] = Long.rotateRight(v[b] ^ v[c], 24);
        v[a] = fBlaMka(v[a], v[b]); v[d] = Long.rotateRight(v[d] ^ v[a], 16);
        v[c] = fBlaMka(v[c], v[d]); v[b] = Long.rotateRight(v[b] ^ v[c], 63);
    }

    // ------------------------------------------------------------------ variable-length hash H'

    private static void hashLong(byte[] in, byte[] out) { hashLongVar(in, out); }

    private static void hashLongVar(byte[] in, byte[] out) {
        int outLen = out.length;
        if (outLen <= 64) {
            Blake2b h = new Blake2b(outLen);
            h.updateInt(outLen); h.update(in);
            System.arraycopy(h.digest(), 0, out, 0, outLen);
            return;
        }
        Blake2b h = new Blake2b(64);
        h.updateInt(outLen); h.update(in);
        byte[] v = h.digest();
        System.arraycopy(v, 0, out, 0, 32);
        int pos = 32, remaining = outLen - 32;
        while (remaining > 64) {
            Blake2b n = new Blake2b(64); n.update(v); v = n.digest();
            System.arraycopy(v, 0, out, pos, 32);
            pos += 32; remaining -= 32;
        }
        Blake2b last = new Blake2b(remaining); last.update(v);
        System.arraycopy(last.digest(), 0, out, pos, remaining);
    }

    // ------------------------------------------------------------------ helpers

    private static void putInt(byte[] b, int off, int v) {
        b[off] = (byte) v; b[off + 1] = (byte) (v >>> 8); b[off + 2] = (byte) (v >>> 16); b[off + 3] = (byte) (v >>> 24);
    }

    private static void bytesToBlock(byte[] b, long[] m, int off) {
        for (int k = 0; k < BLOCK_LONGS; k++) {
            long v = 0;
            for (int j = 7; j >= 0; j--) v = (v << 8) | (b[k * 8 + j] & 0xffL);
            m[off + k] = v;
        }
    }

    private static void blockToBytes(long[] m, int off, byte[] b) {
        for (int k = 0; k < BLOCK_LONGS; k++) {
            long v = m[off + k];
            for (int j = 0; j < 8; j++) b[k * 8 + j] = (byte) (v >>> (8 * j));
        }
    }

    /** BLAKE2b (RFC 7693), unkeyed, output length 1..64. */
    static final class Blake2b {
        private static final long[] IV = {
                0x6a09e667f3bcc908L, 0xbb67ae8584caa73bL, 0x3c6ef372fe94f82bL, 0xa54ff53a5f1d36f1L,
                0x510e527fade682d1L, 0x9b05688c2b3e6c1fL, 0x1f83d9abfb41bd6bL, 0x5be0cd19137e2179L};
        private static final byte[][] SIGMA = {
                {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15},
                {14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3},
                {11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4},
                {7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8},
                {9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13},
                {2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9},
                {12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11},
                {13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10},
                {6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5},
                {10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0}};
        private final long[] h = new long[8];
        private final long[] m = new long[16];
        private final long[] v = new long[16];
        private final byte[] buf = new byte[128];
        private int bufLen;
        private long t0, t1;
        private final int outLen;

        Blake2b(int outLen) {
            this.outLen = outLen;
            System.arraycopy(IV, 0, h, 0, 8);
            h[0] ^= 0x01010000L ^ outLen;
        }

        void updateInt(int x) { update(new byte[]{(byte) x, (byte) (x >>> 8), (byte) (x >>> 16), (byte) (x >>> 24)}); }

        void update(byte[] in) { update(in, 0, in.length); }

        void update(byte[] in, int off, int len) {
            while (len > 0) {
                if (bufLen == 128) { increment(128); compress(false); bufLen = 0; }
                int n = Math.min(len, 128 - bufLen);
                System.arraycopy(in, off, buf, bufLen, n);
                bufLen += n; off += n; len -= n;
            }
        }

        byte[] digest() {
            increment(bufLen);
            Arrays.fill(buf, bufLen, 128, (byte) 0);
            compress(true);
            byte[] out = new byte[outLen];
            for (int k = 0; k < outLen; k++) out[k] = (byte) (h[k >>> 3] >>> (8 * (k & 7)));
            return out;
        }

        private void increment(int n) {
            long old = t0;
            t0 += n;
            if (Long.compareUnsigned(t0, old) < 0) t1++;
        }

        private void compress(boolean last) {
            for (int k = 0; k < 16; k++) {
                long x = 0;
                for (int j = 7; j >= 0; j--) x = (x << 8) | (buf[k * 8 + j] & 0xffL);
                m[k] = x;
            }
            System.arraycopy(h, 0, v, 0, 8);
            System.arraycopy(IV, 0, v, 8, 8);
            v[12] ^= t0; v[13] ^= t1;
            if (last) v[14] = ~v[14];
            for (int r = 0; r < 12; r++) {
                byte[] s = SIGMA[r % 10];
                mix(0, 4, 8, 12, m[s[0]], m[s[1]]);
                mix(1, 5, 9, 13, m[s[2]], m[s[3]]);
                mix(2, 6, 10, 14, m[s[4]], m[s[5]]);
                mix(3, 7, 11, 15, m[s[6]], m[s[7]]);
                mix(0, 5, 10, 15, m[s[8]], m[s[9]]);
                mix(1, 6, 11, 12, m[s[10]], m[s[11]]);
                mix(2, 7, 8, 13, m[s[12]], m[s[13]]);
                mix(3, 4, 9, 14, m[s[14]], m[s[15]]);
            }
            for (int k = 0; k < 8; k++) h[k] ^= v[k] ^ v[k + 8];
        }

        private void mix(int a, int b, int c, int d, long x, long y) {
            v[a] = v[a] + v[b] + x; v[d] = Long.rotateRight(v[d] ^ v[a], 32);
            v[c] = v[c] + v[d];     v[b] = Long.rotateRight(v[b] ^ v[c], 24);
            v[a] = v[a] + v[b] + y; v[d] = Long.rotateRight(v[d] ^ v[a], 16);
            v[c] = v[c] + v[d];     v[b] = Long.rotateRight(v[b] ^ v[c], 63);
        }
    }
}
