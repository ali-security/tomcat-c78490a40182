/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.apache.tomcat.util.security;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;

import org.junit.Assert;
import org.junit.Test;

import org.apache.tomcat.util.buf.ByteChunk;

public class TestConstantTime {

    private static final String SECRET = "RIGHTSECRET";


    @Test
    public void testStringEquals() {
        Assert.assertTrue(ConstantTime.equals((String) null, (String) null, false));
        Assert.assertFalse(ConstantTime.equals(SECRET, null, false));
        Assert.assertFalse(ConstantTime.equals(null, SECRET, false));
        Assert.assertTrue(ConstantTime.equals("", "", false));
        Assert.assertFalse(ConstantTime.equals("a", "", false));
        Assert.assertFalse(ConstantTime.equals("", "a", false));

        Assert.assertTrue(ConstantTime.equals(SECRET, new String(SECRET), false));
        Assert.assertFalse(ConstantTime.equals(SECRET, "RIGHTSECRES", false));
        Assert.assertFalse(ConstantTime.equals(SECRET, "WRONGSECRET", false));
        Assert.assertFalse(ConstantTime.equals(SECRET, "RIGHT", false));
        Assert.assertFalse(ConstantTime.equals("RIGHT", SECRET, false));
        Assert.assertFalse(ConstantTime.equals(SECRET, SECRET + "X", false));
        Assert.assertFalse(ConstantTime.equals(SECRET + "X", SECRET, false));

        Assert.assertFalse(ConstantTime.equals(SECRET, "rightsecret", false));
        Assert.assertTrue(ConstantTime.equals(SECRET, "rightsecret", true));
        Assert.assertFalse(ConstantTime.equals(SECRET, "rightsecres", true));
    }


    @Test
    public void testByteArrayEquals() {
        byte[] secret = SECRET.getBytes(StandardCharsets.ISO_8859_1);
        Assert.assertTrue(ConstantTime.equals(secret, SECRET.getBytes(StandardCharsets.ISO_8859_1)));
        Assert.assertFalse(ConstantTime.equals(secret, "RIGHTSECRES".getBytes(StandardCharsets.ISO_8859_1)));
        Assert.assertFalse(ConstantTime.equals(secret, "RIGHT".getBytes(StandardCharsets.ISO_8859_1)));
        Assert.assertFalse(ConstantTime.equals(secret, (SECRET + "X").getBytes(StandardCharsets.ISO_8859_1)));
        Assert.assertTrue(ConstantTime.equals(new byte[0], new byte[0]));
    }


    @Test
    public void testByteChunkNull() {
        Assert.assertTrue(ConstantTime.equals((ByteChunk) null, (String) null));
        Assert.assertFalse(ConstantTime.equals((ByteChunk) null, SECRET));
        Assert.assertFalse(ConstantTime.equals(chunk(SECRET, 0), null));
    }


    @Test
    public void testByteChunkEmpty() {
        Assert.assertTrue(ConstantTime.equals(chunk("", 0), ""));
        Assert.assertTrue(ConstantTime.equals(new ByteChunk(), ""));
        Assert.assertFalse(ConstantTime.equals(chunk("a", 0), ""));
        Assert.assertFalse(ConstantTime.equals(chunk("", 0), SECRET));
        // A recycled chunk (e.g. an AJP attribute sent with the "null" length marker)
        Assert.assertFalse(ConstantTime.equals(new ByteChunk(), SECRET));
    }


    @Test
    public void testByteChunkMatch() {
        Assert.assertTrue(ConstantTime.equals(chunk(SECRET, 0), SECRET));
    }


    /*
     * The AJP secret is read into a ByteChunk that is a view onto the middle of the AJP message buffer, so the
     * comparison must honour the chunk's start offset rather than comparing from the beginning of the buffer.
     */
    @Test
    public void testByteChunkMatchWithOffset() {
        Assert.assertTrue(ConstantTime.equals(chunk(SECRET, 7), SECRET));
        Assert.assertFalse(ConstantTime.equals(chunk("RIGHTSECRES", 7), SECRET));
        Assert.assertFalse(ConstantTime.equals(chunk("WRONGSECRET", 7), SECRET));
    }


    @Test
    public void testByteChunkNearMiss() {
        // Same length, differs only in the first / last character
        Assert.assertFalse(ConstantTime.equals(chunk("XIGHTSECRET", 3), SECRET));
        Assert.assertFalse(ConstantTime.equals(chunk("RIGHTSECREX", 3), SECRET));
        // Prefix of the secret
        Assert.assertFalse(ConstantTime.equals(chunk("RIGHT", 3), SECRET));
        Assert.assertFalse(ConstantTime.equals(chunk("R", 3), SECRET));
        // Secret followed by extra characters
        Assert.assertFalse(ConstantTime.equals(chunk(SECRET + "X", 3), SECRET));
        Assert.assertFalse(ConstantTime.equals(chunk(SECRET + SECRET, 3), SECRET));
        // Case is significant
        Assert.assertFalse(ConstantTime.equals(chunk("rightsecret", 3), SECRET));
    }


    /*
     * Bytes are compared as ISO-8859-1 i.e. unsigned. Characters that do not fit in a single byte never match.
     */
    @Test
    public void testByteChunkHighBitAndWideChars() {
        String latin1 = "s\u00e9cr\u00eat\u00ff";
        Assert.assertTrue(ConstantTime.equals(chunk(latin1, 5), latin1));
        Assert.assertFalse(ConstantTime.equals(chunk("s\u00e9cr\u00eat\u00fe", 5), latin1));

        // 0x0169 must not match the byte 0x69 ('i')
        ByteChunk bc = new ByteChunk();
        bc.setBytes(new byte[] { 'a', 'b', 'i' }, 0, 3);
        Assert.assertFalse(ConstantTime.equals(bc, "ab\u0169"));
        // 0xFF69 must not match the byte 0x69 ('i')
        Assert.assertFalse(ConstantTime.equals(bc, "ab\uff69"));
        // The byte 0xE9 must not match the character 0xFFE9
        bc.setBytes(new byte[] { 'a', 'b', (byte) 0xE9 }, 0, 3);
        Assert.assertFalse(ConstantTime.equals(bc, "ab\uffe9"));
        Assert.assertTrue(ConstantTime.equals(bc, "ab\u00e9"));
    }


    /*
     * CVE-2026-43514. The AJP secret comparison returned as soon as the first mismatching byte was found so the time
     * taken leaked how many leading bytes of a guess were correct. A mismatch in the first byte must take as long to
     * detect as a mismatch in the last byte. The inputs are large enough that an early-exit comparison is several
     * orders of magnitude faster for the first-byte mismatch, so the (deliberately generous) threshold below is
     * insensitive to scheduling noise.
     */
    @Test
    public void testByteChunkTimeIndependentOfMismatchPosition() {
        int len = 1024 * 1024;
        char[] secretChars = new char[len];
        Arrays.fill(secretChars, 'a');
        String secret = new String(secretChars);

        byte[] buffer = new byte[len + 16];
        Arrays.fill(buffer, (byte) 'a');

        // Mismatch in the first byte
        ByteChunk early = new ByteChunk();
        byte[] earlyBytes = buffer.clone();
        earlyBytes[8] = 'b';
        early.setBytes(earlyBytes, 8, len);

        // Mismatch in the last byte
        ByteChunk late = new ByteChunk();
        byte[] lateBytes = buffer.clone();
        lateBytes[8 + len - 1] = 'b';
        late.setBytes(lateBytes, 8, len);

        // Warm-up
        for (int i = 0; i < 20; i++) {
            Assert.assertFalse(ConstantTime.equals(early, secret));
            Assert.assertFalse(ConstantTime.equals(late, secret));
        }

        long earlyMin = Long.MAX_VALUE;
        long lateMin = Long.MAX_VALUE;
        for (int i = 0; i < 20; i++) {
            long start = System.nanoTime();
            boolean result = ConstantTime.equals(early, secret);
            long duration = System.nanoTime() - start;
            Assert.assertFalse(result);
            earlyMin = Math.min(earlyMin, duration);

            start = System.nanoTime();
            result = ConstantTime.equals(late, secret);
            duration = System.nanoTime() - start;
            Assert.assertFalse(result);
            lateMin = Math.min(lateMin, duration);
        }

        Assert.assertTrue("First byte mismatch [" + earlyMin + "ns] detected much faster than last byte mismatch [" +
                lateMin + "ns]", earlyMin * 10 >= lateMin);
    }


    private static ByteChunk chunk(String value, int offset) {
        byte[] bytes = value.getBytes(StandardCharsets.ISO_8859_1);
        // Surround the value with other data to mimic a value read from a larger buffer (e.g. an AJP message)
        byte[] buffer = new byte[offset + bytes.length + 5];
        for (int i = 0; i < offset; i++) {
            buffer[i] = (byte) 'R';
        }
        System.arraycopy(bytes, 0, buffer, offset, bytes.length);
        for (int i = offset + bytes.length; i < buffer.length; i++) {
            buffer[i] = (byte) 'T';
        }
        ByteChunk bc = new ByteChunk();
        bc.setBytes(buffer, offset, bytes.length);
        return bc;
    }
}
