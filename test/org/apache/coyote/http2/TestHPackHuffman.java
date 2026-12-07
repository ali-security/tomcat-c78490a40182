/*
 *  Licensed to the Apache Software Foundation (ASF) under one or more
 *  contributor license agreements.  See the NOTICE file distributed with
 *  this work for additional information regarding copyright ownership.
 *  The ASF licenses this file to You under the Apache License, Version 2.0
 *  (the "License"); you may not use this file except in compliance with
 *  the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 *  Unless required by applicable law or agreed to in writing, software
 *  distributed under the License is distributed on an "AS IS" BASIS,
 *  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *  See the License for the specific language governing permissions and
 *  limitations under the License.
 */
package org.apache.coyote.http2;

import java.nio.ByteBuffer;

import org.junit.Assert;
import org.junit.Test;

public class TestHPackHuffman {

    /*
     * The Huffman code for '{' is fourteen 1 bits followed by a single 0 bit. Those 1 bits must not be counted as EOS
     * padding once the character has been decoded.
     */
    @Test
    public void testValueLeftBrace() throws Exception {
        doTestRoundTrip("test{");
    }


    @Test
    public void testValueLeftBraceMiddle() throws Exception {
        doTestRoundTrip("te{st");
    }


    @Test
    public void testValueLeftBraceLong() throws Exception {
        doTestRoundTrip("x-value{");
    }


    private void doTestRoundTrip(String data) throws Exception {
        ByteBuffer buf = ByteBuffer.allocate(128);
        Assert.assertTrue("Value was not Huffman encoded", HPackHuffman.encode(buf, data, false));
        buf.flip();
        // Skip the length byte
        buf.get();

        StringBuilder target = new StringBuilder();
        HPackHuffman.decode(buf, buf.remaining(), target);

        Assert.assertEquals("Value changed after encode/decode roundtrip", data, target.toString());
    }
}
