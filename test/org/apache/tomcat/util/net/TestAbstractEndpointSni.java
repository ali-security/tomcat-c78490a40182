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
package org.apache.tomcat.util.net;

import org.junit.Assert;
import org.junit.Test;

/**
 * Unit tests for {@link AbstractEndpoint#checkSni(String, String)}.
 */
public class TestAbstractEndpointSni {

    @Test
    public void testSniMatches() {
        AbstractEndpoint<?,?> endpoint = createEndpoint(SSLHostConfig.DEFAULT_SSL_HOST_NAME);

        Assert.assertTrue(endpoint.checkSni("localhost", "localhost"));
        Assert.assertTrue(endpoint.checkSni("localhost", "LOCALHOST"));
        Assert.assertTrue(endpoint.checkSni("LocalHost", "localhost"));
        // Absolute host name
        Assert.assertTrue(endpoint.checkSni("localhost", "localhost."));
        Assert.assertTrue(endpoint.checkSni("localhost", "LocalHost."));
    }


    @Test
    public void testSniDoesNotMatch() {
        AbstractEndpoint<?,?> endpoint = createEndpoint(SSLHostConfig.DEFAULT_SSL_HOST_NAME);

        Assert.assertFalse(endpoint.checkSni("localhost", "foobar"));
        Assert.assertFalse(endpoint.checkSni("foobar", "localhost"));
        Assert.assertFalse(endpoint.checkSni("localhost", "FOOBAR"));
        Assert.assertFalse(endpoint.checkSni("localhost", "foobar."));
        // Different host names that both use the default configuration
        Assert.assertTrue(endpoint.checkSni("something", "other"));
    }


    @Test
    public void testSniDoesNotMatchWithSniHostAsDefault() {
        // The SNI host name uses the default configuration
        AbstractEndpoint<?,?> endpoint = createEndpoint("localhost");

        // Unknown host name maps to the default which is the same configuration
        Assert.assertTrue(endpoint.checkSni("localhost", "something"));

        // Host names with their own configuration must not be able to fall
        // back to the default configuration by using a different case or an
        // absolute host name
        Assert.assertFalse(endpoint.checkSni("localhost", "foobar"));
        Assert.assertFalse(endpoint.checkSni("localhost", "FOOBAR"));
        Assert.assertFalse(endpoint.checkSni("localhost", "FooBar"));
        Assert.assertFalse(endpoint.checkSni("localhost", "foobar."));
        Assert.assertFalse(endpoint.checkSni("localhost", "FOOBAR."));
        Assert.assertFalse(endpoint.checkSni("localhost", "www.EXAMPLE.com"));
        Assert.assertFalse(endpoint.checkSni("localhost", "www.example.com."));
    }


    @Test
    public void testNoSni() {
        AbstractEndpoint<?,?> endpoint = createEndpoint(SSLHostConfig.DEFAULT_SSL_HOST_NAME);
        Assert.assertFalse(endpoint.checkSni(null, "localhost"));
        Assert.assertFalse(endpoint.checkSni(null, "LOCALHOST."));
        Assert.assertTrue(endpoint.checkSni(null, "something"));

        endpoint = createEndpoint("localhost");
        Assert.assertTrue(endpoint.checkSni(null, "localhost"));
        Assert.assertTrue(endpoint.checkSni(null, "something"));
        Assert.assertFalse(endpoint.checkSni(null, "foobar"));
        Assert.assertFalse(endpoint.checkSni(null, "FOOBAR."));
    }


    @Test
    public void testWildcard() {
        AbstractEndpoint<?,?> endpoint = createEndpoint(SSLHostConfig.DEFAULT_SSL_HOST_NAME);

        Assert.assertTrue(endpoint.checkSni("a.example.com", "b.example.com"));
        Assert.assertTrue(endpoint.checkSni("a.example.com", "B.EXAMPLE.COM."));
        Assert.assertFalse(endpoint.checkSni("a.example.com", "foobar"));
        Assert.assertFalse(endpoint.checkSni("a.example.com", "localhost"));
    }


    @Test
    public void testStrictSniDisabled() {
        AbstractEndpoint<?,?> endpoint = createEndpoint(SSLHostConfig.DEFAULT_SSL_HOST_NAME);
        endpoint.setStrictSni(false);

        Assert.assertTrue(endpoint.checkSni("localhost", "foobar"));
        Assert.assertTrue(endpoint.checkSni(null, "foobar"));
    }


    @Test
    public void testSslDisabled() {
        AbstractEndpoint<?,?> endpoint = createEndpoint(SSLHostConfig.DEFAULT_SSL_HOST_NAME);
        endpoint.setSSLEnabled(false);

        Assert.assertTrue(endpoint.checkSni("localhost", "foobar"));
        Assert.assertTrue(endpoint.checkSni(null, "foobar"));
    }


    @Test
    public void testStrictSniDefault() {
        Assert.assertTrue(new NioEndpoint().getStrictSni());
    }


    private static AbstractEndpoint<?,?> createEndpoint(String defaultSSLHostConfigName) {
        NioEndpoint endpoint = new NioEndpoint();
        endpoint.setSSLEnabled(true);
        endpoint.setDefaultSSLHostConfigName(defaultSSLHostConfigName);
        endpoint.addSslHostConfig(createSslHostConfig(SSLHostConfig.DEFAULT_SSL_HOST_NAME));
        endpoint.addSslHostConfig(createSslHostConfig("localhost"));
        endpoint.addSslHostConfig(createSslHostConfig("foobar"));
        endpoint.addSslHostConfig(createSslHostConfig("*.example.com"));
        return endpoint;
    }


    private static SSLHostConfig createSslHostConfig(String hostName) {
        SSLHostConfig sslHostConfig = new SSLHostConfig();
        sslHostConfig.setHostName(hostName);
        return sslHostConfig;
    }
}
