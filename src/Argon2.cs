using System;
using System.Threading.Tasks;

namespace PrivateNotes
{
    /// <summary>Argon2id (RFC 9106, version 0x13) with BLAKE2b. A line-for-line port of the Android app's Argon2.java.</summary>
    static class Argon2
    {
        const int SYNC_POINTS = 4, BLOCK = 128, ADDRESSES_IN_BLOCK = 128, TYPE_ID = 2, VERSION = 0x13;

        public static byte[] Hash(byte[] password, byte[] salt, int iterations, int memoryKiB, int lanes, int outLen)
        {
            return Hash(password, salt, new byte[0], new byte[0], iterations, memoryKiB, lanes, outLen);
        }

        public static byte[] Hash(byte[] password, byte[] salt, byte[] secret, byte[] ad, int iterations, int memoryKiB, int lanes, int outLen)
        {
            if (lanes < 1 || iterations < 1 || outLen < 4) throw new ArgumentException("bad parameters");
            int memoryBlocks = Math.Max(memoryKiB, 2 * SYNC_POINTS * lanes);
            int segmentLength = memoryBlocks / (lanes * SYNC_POINTS);
            memoryBlocks = segmentLength * lanes * SYNC_POINTS;
            int laneLength = segmentLength * SYNC_POINTS;
            var memory = new ulong[(long)memoryBlocks * BLOCK];
            try
            {
                var h = new Blake2b(64);
                h.UpdateInt(lanes); h.UpdateInt(outLen); h.UpdateInt(memoryKiB); h.UpdateInt(iterations);
                h.UpdateInt(VERSION); h.UpdateInt(TYPE_ID);
                h.UpdateInt(password.Length); h.Update(password);
                h.UpdateInt(salt.Length); h.Update(salt);
                h.UpdateInt(secret.Length); h.Update(secret);
                h.UpdateInt(ad.Length); h.Update(ad);
                var h0 = new byte[72];
                Buffer.BlockCopy(h.Digest(), 0, h0, 0, 64);

                var blockBytes = new byte[1024];
                for (int l = 0; l < lanes; l++)
                    for (int k = 0; k < 2; k++)
                    {
                        PutInt(h0, 64, k); PutInt(h0, 68, l);
                        HashLong(h0, blockBytes);
                        BytesToBlock(blockBytes, memory, (l * laneLength + k) * BLOCK);
                    }
                Array.Clear(h0, 0, h0.Length);

                for (int pass = 0; pass < iterations; pass++)
                    for (int slice = 0; slice < SYNC_POINTS; slice++)
                    {
                        int p = pass, s = slice;
                        if (lanes == 1) FillSegment(memory, p, 0, s, lanes, laneLength, segmentLength, memoryBlocks, iterations);
                        else Parallel.For(0, lanes, lane => FillSegment(memory, p, lane, s, lanes, laneLength, segmentLength, memoryBlocks, iterations));
                    }

                var fin = new ulong[BLOCK];
                for (int l = 0; l < lanes; l++)
                {
                    int off = (l * laneLength + laneLength - 1) * BLOCK;
                    for (int k = 0; k < BLOCK; k++) fin[k] ^= memory[off + k];
                }
                BlockToBytes(fin, 0, blockBytes);
                var outp = new byte[outLen];
                HashLong(blockBytes, outp);
                Array.Clear(blockBytes, 0, blockBytes.Length);
                return outp;
            }
            finally { Array.Clear(memory, 0, memory.Length); }
        }

        static void FillSegment(ulong[] memory, int pass, int lane, int slice, int lanes, int laneLength, int segmentLength, int memoryBlocks, int iterations)
        {
            var tmpR = new ulong[BLOCK]; var tmp = new ulong[BLOCK];
            bool dataIndependent = pass == 0 && slice < SYNC_POINTS / 2;
            ulong[] address = null, input = null, zero = null;
            if (dataIndependent)
            {
                address = new ulong[BLOCK]; input = new ulong[BLOCK]; zero = new ulong[BLOCK];
                input[0] = (ulong)pass; input[1] = (ulong)lane; input[2] = (ulong)slice; input[3] = (ulong)memoryBlocks; input[4] = (ulong)iterations; input[5] = TYPE_ID;
            }
            int start = 0;
            if (pass == 0 && slice == 0)
            {
                start = 2;
                if (dataIndependent) NextAddresses(address, input, zero, tmpR, tmp);
            }
            int curr = lane * laneLength + slice * segmentLength + start;
            int prev = (curr % laneLength == 0) ? curr + laneLength - 1 : curr - 1;
            for (int i = start; i < segmentLength; i++, curr++, prev++)
            {
                if (curr % laneLength == 1) prev = curr - 1;
                ulong rand;
                if (dataIndependent)
                {
                    if (i % ADDRESSES_IN_BLOCK == 0) NextAddresses(address, input, zero, tmpR, tmp);
                    rand = address[i % ADDRESSES_IN_BLOCK];
                }
                else rand = memory[(long)prev * BLOCK];
                int refLane = (int)((rand >> 32) % (ulong)lanes);
                if (pass == 0 && slice == 0) refLane = lane;
                int refIndex = IndexAlpha(pass, slice, i, segmentLength, laneLength, rand & 0xFFFFFFFFUL, refLane == lane);
                G(memory, prev * BLOCK, memory, (refLane * laneLength + refIndex) * BLOCK, memory, curr * BLOCK, pass != 0, tmpR, tmp);
            }
        }

        static int IndexAlpha(int pass, int slice, int index, int segmentLength, int laneLength, ulong pseudoRand, bool sameLane)
        {
            long area;
            if (pass == 0)
            {
                if (slice == 0) area = index - 1;
                else if (sameLane) area = (long)slice * segmentLength + index - 1;
                else area = (long)slice * segmentLength + (index == 0 ? -1 : 0);
            }
            else
            {
                if (sameLane) area = laneLength - segmentLength + index - 1;
                else area = laneLength - segmentLength + (index == 0 ? -1 : 0);
            }
            ulong rel = (pseudoRand * pseudoRand) >> 32;
            rel = (ulong)area - 1 - (((ulong)area * rel) >> 32);
            long startPos = 0;
            if (pass != 0) startPos = (slice == SYNC_POINTS - 1) ? 0 : (long)(slice + 1) * segmentLength;
            return (int)(((ulong)startPos + rel) % (ulong)laneLength);
        }

        static void NextAddresses(ulong[] address, ulong[] input, ulong[] zero, ulong[] tmpR, ulong[] tmp)
        {
            input[6]++;
            var scratch = new ulong[BLOCK];
            G(zero, 0, input, 0, address, 0, false, tmpR, tmp);
            Array.Copy(address, scratch, BLOCK);
            G(zero, 0, scratch, 0, address, 0, false, tmpR, tmp);
        }

        /// <summary>next = P(prev ^ ref) ^ (prev ^ ref) [^ next]</summary>
        static void G(ulong[] xa, int xo, ulong[] ya, int yo, ulong[] o, int oo, bool withXor, ulong[] r, ulong[] tmp)
        {
            for (int k = 0; k < BLOCK; k++) r[k] = xa[xo + k] ^ ya[yo + k];
            Array.Copy(r, tmp, BLOCK);
            if (withXor) for (int k = 0; k < BLOCK; k++) tmp[k] ^= o[oo + k];
            for (int i = 0; i < 8; i++)
            {
                int b = 16 * i;
                Round(r, b, b + 1, b + 2, b + 3, b + 4, b + 5, b + 6, b + 7, b + 8, b + 9, b + 10, b + 11, b + 12, b + 13, b + 14, b + 15);
            }
            for (int i = 0; i < 8; i++)
            {
                int b = 2 * i;
                Round(r, b, b + 1, b + 16, b + 17, b + 32, b + 33, b + 48, b + 49, b + 64, b + 65, b + 80, b + 81, b + 96, b + 97, b + 112, b + 113);
            }
            for (int k = 0; k < BLOCK; k++) o[oo + k] = tmp[k] ^ r[k];
        }

        static void Round(ulong[] v, int v0, int v1, int v2, int v3, int v4, int v5, int v6, int v7, int v8, int v9, int v10, int v11, int v12, int v13, int v14, int v15)
        {
            GB(v, v0, v4, v8, v12); GB(v, v1, v5, v9, v13); GB(v, v2, v6, v10, v14); GB(v, v3, v7, v11, v15);
            GB(v, v0, v5, v10, v15); GB(v, v1, v6, v11, v12); GB(v, v2, v7, v8, v13); GB(v, v3, v4, v9, v14);
        }

        static ulong FBlaMka(ulong x, ulong y) { return x + y + 2 * ((x & 0xFFFFFFFFUL) * (y & 0xFFFFFFFFUL)); }
        static ulong Rotr(ulong x, int n) { return (x >> n) | (x << (64 - n)); }

        static void GB(ulong[] v, int a, int b, int c, int d)
        {
            v[a] = FBlaMka(v[a], v[b]); v[d] = Rotr(v[d] ^ v[a], 32);
            v[c] = FBlaMka(v[c], v[d]); v[b] = Rotr(v[b] ^ v[c], 24);
            v[a] = FBlaMka(v[a], v[b]); v[d] = Rotr(v[d] ^ v[a], 16);
            v[c] = FBlaMka(v[c], v[d]); v[b] = Rotr(v[b] ^ v[c], 63);
        }

        /// <summary>Variable-length hash H'.</summary>
        static void HashLong(byte[] input, byte[] output)
        {
            int outLen = output.Length;
            if (outLen <= 64)
            {
                var h = new Blake2b(outLen); h.UpdateInt(outLen); h.Update(input);
                Buffer.BlockCopy(h.Digest(), 0, output, 0, outLen);
                return;
            }
            var h1 = new Blake2b(64); h1.UpdateInt(outLen); h1.Update(input);
            byte[] v = h1.Digest();
            Buffer.BlockCopy(v, 0, output, 0, 32);
            int pos = 32, remaining = outLen - 32;
            while (remaining > 64)
            {
                var n = new Blake2b(64); n.Update(v); v = n.Digest();
                Buffer.BlockCopy(v, 0, output, pos, 32);
                pos += 32; remaining -= 32;
            }
            var last = new Blake2b(remaining); last.Update(v);
            Buffer.BlockCopy(last.Digest(), 0, output, pos, remaining);
        }

        static void PutInt(byte[] b, int off, int v) { b[off] = (byte)v; b[off + 1] = (byte)(v >> 8); b[off + 2] = (byte)(v >> 16); b[off + 3] = (byte)(v >> 24); }
        static void BytesToBlock(byte[] b, ulong[] m, int off) { for (int k = 0; k < BLOCK; k++) m[off + k] = BitConverter.ToUInt64(b, k * 8); }
        static void BlockToBytes(ulong[] m, int off, byte[] b) { for (int k = 0; k < BLOCK; k++) { ulong v = m[off + k]; for (int j = 0; j < 8; j++) b[k * 8 + j] = (byte)(v >> (8 * j)); } }

        /// <summary>BLAKE2b (RFC 7693), unkeyed, output 1..64 bytes.</summary>
        sealed class Blake2b
        {
            static readonly ulong[] IV = {
                0x6a09e667f3bcc908UL, 0xbb67ae8584caa73bUL, 0x3c6ef372fe94f82bUL, 0xa54ff53a5f1d36f1UL,
                0x510e527fade682d1UL, 0x9b05688c2b3e6c1fUL, 0x1f83d9abfb41bd6bUL, 0x5be0cd19137e2179UL };
            static readonly byte[][] SIGMA = {
                new byte[]{0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15}, new byte[]{14,10,4,8,9,15,13,6,1,12,0,2,11,7,5,3},
                new byte[]{11,8,12,0,5,2,15,13,10,14,3,6,7,1,9,4}, new byte[]{7,9,3,1,13,12,11,14,2,6,5,10,4,0,15,8},
                new byte[]{9,0,5,7,2,4,10,15,14,1,11,12,6,8,3,13}, new byte[]{2,12,6,10,0,11,8,3,4,13,7,5,15,14,1,9},
                new byte[]{12,5,1,15,14,13,4,10,0,7,6,3,9,2,8,11}, new byte[]{13,11,7,14,12,1,3,9,5,0,15,4,8,6,2,10},
                new byte[]{6,15,14,9,11,3,0,8,12,2,13,7,1,4,10,5}, new byte[]{10,2,8,4,7,6,1,5,15,11,9,14,3,12,13,0} };
            readonly ulong[] h = new ulong[8], m = new ulong[16], v = new ulong[16];
            readonly byte[] buf = new byte[128];
            int bufLen; ulong t0, t1;
            readonly int outLen;

            public Blake2b(int outLen) { this.outLen = outLen; Array.Copy(IV, h, 8); h[0] ^= 0x01010000UL ^ (ulong)outLen; }
            public void UpdateInt(int x) { Update(new[] { (byte)x, (byte)(x >> 8), (byte)(x >> 16), (byte)(x >> 24) }); }
            public void Update(byte[] input) { Update(input, 0, input.Length); }
            public void Update(byte[] input, int off, int len)
            {
                while (len > 0)
                {
                    if (bufLen == 128) { Increment(128); Compress(false); bufLen = 0; }
                    int n = Math.Min(len, 128 - bufLen);
                    Buffer.BlockCopy(input, off, buf, bufLen, n);
                    bufLen += n; off += n; len -= n;
                }
            }
            public byte[] Digest()
            {
                Increment(bufLen);
                Array.Clear(buf, bufLen, 128 - bufLen);
                Compress(true);
                var o = new byte[outLen];
                for (int k = 0; k < outLen; k++) o[k] = (byte)(h[k >> 3] >> (8 * (k & 7)));
                return o;
            }
            void Increment(int n) { ulong old = t0; t0 += (ulong)n; if (t0 < old) t1++; }
            void Compress(bool last)
            {
                for (int k = 0; k < 16; k++) m[k] = BitConverter.ToUInt64(buf, k * 8);
                Array.Copy(h, v, 8); Array.Copy(IV, 0, v, 8, 8);
                v[12] ^= t0; v[13] ^= t1;
                if (last) v[14] = ~v[14];
                for (int r = 0; r < 12; r++)
                {
                    byte[] s = SIGMA[r % 10];
                    Mix(0, 4, 8, 12, m[s[0]], m[s[1]]); Mix(1, 5, 9, 13, m[s[2]], m[s[3]]);
                    Mix(2, 6, 10, 14, m[s[4]], m[s[5]]); Mix(3, 7, 11, 15, m[s[6]], m[s[7]]);
                    Mix(0, 5, 10, 15, m[s[8]], m[s[9]]); Mix(1, 6, 11, 12, m[s[10]], m[s[11]]);
                    Mix(2, 7, 8, 13, m[s[12]], m[s[13]]); Mix(3, 4, 9, 14, m[s[14]], m[s[15]]);
                }
                for (int k = 0; k < 8; k++) h[k] ^= v[k] ^ v[k + 8];
            }
            void Mix(int a, int b, int c, int d, ulong x, ulong y)
            {
                v[a] = v[a] + v[b] + x; v[d] = Rotr(v[d] ^ v[a], 32);
                v[c] = v[c] + v[d]; v[b] = Rotr(v[b] ^ v[c], 24);
                v[a] = v[a] + v[b] + y; v[d] = Rotr(v[d] ^ v[a], 16);
                v[c] = v[c] + v[d]; v[b] = Rotr(v[b] ^ v[c], 63);
            }
        }
    }
}
