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

import java.io.File;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.List;

import org.junit.Assert;
import org.junit.Test;

import org.apache.catalina.connector.Connector;
import org.apache.catalina.startup.Tomcat;
import org.apache.tomcat.util.net.SSLHostConfig;
import org.apache.tomcat.util.net.SSLHostConfigCertificate;
import org.apache.tomcat.util.net.SSLHostConfigCertificate.Type;
import org.apache.tomcat.util.net.TesterSupport;

/**
 * Checks that the HTTP/2 authority (the <code>:authority</code> pseudo header
 * or, in its absence, the <code>host</code> header) is matched against the TLS
 * SNI host name when <code>strictSni</code> is enabled.
 */
public class TestHttp2Sni extends Http2TestBase {

    private static final String SNI_MISMATCH = "0-Goaway-[1]-[9]";
    private static final String OK = "3-Header-[:status]-[200]";


    @Test
    public void testAuthorityMatchesSni() throws Exception {
        doTestSni(true, null, "localhost", null, true, OK);
    }


    @Test
    public void testHostMatchesSni() throws Exception {
        doTestSni(true, null, null, "localhost", true, OK);
    }


    @Test
    public void testAuthorityDoesNotMatchSni() throws Exception {
        doTestSni(true, null, "foobar", null, true, SNI_MISMATCH);
    }


    @Test
    public void testHostDoesNotMatchSni() throws Exception {
        doTestSni(true, null, null, "foobar", true, SNI_MISMATCH);
    }


    @Test
    public void testAuthorityDoesNotMatchSniNoPort() throws Exception {
        doTestSni(true, null, "foobar", null, false, SNI_MISMATCH);
    }


    @Test
    public void testAuthorityDoesNotMatchSniUpperCase() throws Exception {
        // The SNI host uses the default configuration. A different case must
        // not allow the authority to fall back to the default configuration.
        doTestSni(true, "localhost", "FOOBAR", null, true, SNI_MISMATCH);
    }


    @Test
    public void testAuthorityUnknownUsesDefault() throws Exception {
        // The SNI host uses the default configuration, as does the authority
        doTestSni(true, "localhost", "something", null, true, OK);
    }


    @Test
    public void testAuthorityDoesNotMatchSniStrictSniDisabled() throws Exception {
        doTestSni(false, null, "foobar", null, true, OK);
    }


    private void doTestSni(boolean strictSni, String defaultSSLHostConfigName, String authority, String host,
            boolean includePort, String expected) throws Exception {
        enableHttp2(true);

        Tomcat tomcat = getTomcatInstance();
        Connector connector = tomcat.getConnector();
        addSslHostConfig(connector, "localhost");
        addSslHostConfig(connector, "foobar");
        Assert.assertTrue(connector.setProperty("strictSni", Boolean.toString(strictSni)));
        if (defaultSSLHostConfigName != null) {
            Assert.assertTrue(connector.setProperty("defaultSSLHostConfigName", defaultSSLHostConfigName));
        }

        configureAndStartWebApplication();
        openClientConnection(true, "localhost");
        doHttpUpgrade();
        sendClientPreface();
        validateHttp2InitialResponse();

        List<Header> headers = new ArrayList<>(4);
        headers.add(new Header(":method", "GET"));
        headers.add(new Header(":scheme", "https"));
        headers.add(new Header(":path", "/simple"));
        // The port is only known once Tomcat has started
        String port = includePort ? ":" + getPort() : "";
        if (authority != null) {
            headers.add(new Header(":authority", authority + port));
        }
        if (host != null) {
            headers.add(new Header("host", host + port));
        }

        byte[] headersFrameHeader = new byte[9];
        ByteBuffer headersPayload = ByteBuffer.allocate(128);

        buildGetRequest(headersFrameHeader, headersPayload, null, headers, 3);

        writeFrame(headersFrameHeader, headersPayload);

        parser.readFrame();

        String trace = output.getTrace();
        Assert.assertTrue(trace, trace.contains(expected));
    }


    private static void addSslHostConfig(Connector connector, String hostName) {
        SSLHostConfig sslHostConfig = new SSLHostConfig();
        SSLHostConfigCertificate certificate = new SSLHostConfigCertificate(sslHostConfig, Type.UNDEFINED);
        sslHostConfig.addCertificate(certificate);
        certificate.setCertificateKeystoreFile(new File(TesterSupport.LOCALHOST_RSA_JKS).getAbsolutePath());
        certificate.setCertificateKeystorePassword(TesterSupport.JKS_PASS);
        sslHostConfig.setHostName(hostName);
        connector.addSslHostConfig(sslHostConfig);
    }
}
