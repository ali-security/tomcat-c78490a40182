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
package org.apache.catalina.realm;

import java.lang.reflect.Field;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.Principal;
import java.util.Hashtable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import javax.naming.AuthenticationException;
import javax.naming.NamingEnumeration;
import javax.naming.NamingException;
import javax.naming.directory.Attributes;
import javax.naming.directory.BasicAttributes;
import javax.naming.directory.DirContext;
import javax.naming.directory.InitialDirContext;
import javax.naming.directory.SearchControls;
import javax.naming.directory.SearchResult;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.core.IsInstanceOf.instanceOf;

import org.junit.Assert;
import org.junit.BeforeClass;
import org.junit.Test;

import org.apache.catalina.Context;
import org.apache.catalina.LifecycleException;
import org.apache.naming.NameParserImpl;
import org.apache.tomcat.unittest.TesterContext;
import org.apache.tomcat.util.buf.HexUtils;
import org.easymock.EasyMock;

public class TestJNDIRealm {

    private static final String ALGORITHM = "MD5";

    private static final String USER = "test-user";
    private static final String PASSWORD = "test-password";
    private static final String REALM = "test-realm";

    private static final String NONCE = "test-nonce";
    // Not digested but doesn't matter for the purposes of the test
    private static final String DIGEST_A2 = "method:request-uri";
    public static final String USER_PASSWORD_ATTR = "test-pwd";

    private static final String GSSAPI = "GSSAPI";
    private static final String USER_PATTERN = "cn={0},ou=people,dc=example,dc=com";
    private static final String USER_DN = "cn=" + USER + ",ou=people,dc=example,dc=com";

    private static MessageDigest md5Helper;

    @BeforeClass
    public static void setupClass() throws Exception {
        md5Helper = MessageDigest.getInstance(ALGORITHM);
    }

    @Test
    public void testAuthenticateWithoutUserPassword() throws Exception {
        // GIVEN
        JNDIRealm realm = buildRealm(PASSWORD);

        // WHEN
        String expectedResponse =
                HexUtils.toHexString(md5Helper.digest((digestA1() + ":" + NONCE + ":" + DIGEST_A2).getBytes()));
        Principal principal =
                realm.authenticate(USER, expectedResponse, NONCE, null, null, null, REALM, DIGEST_A2, ALGORITHM);

        // THEN
        Assert.assertNull(principal);
    }

    @Test
    public void testAuthenticateWithUserPassword() throws Exception {
        // GIVEN
        JNDIRealm realm = buildRealm(PASSWORD);
        realm.setUserPassword(USER_PASSWORD_ATTR);

        // WHEN
        String expectedResponse =
                HexUtils.toHexString(md5Helper.digest((digestA1() + ":" + NONCE + ":" + DIGEST_A2).getBytes()));
        Principal principal =
                realm.authenticate(USER, expectedResponse, NONCE, null, null, null, REALM, DIGEST_A2, ALGORITHM);

        // THEN
        assertThat(principal, instanceOf(GenericPrincipal.class));
        Assert.assertEquals(PASSWORD, ((GenericPrincipal)principal).getPassword());
    }

    @Test
    public void testAuthenticateWithUserPasswordAndCredentialHandler() throws Exception {
        // GIVEN
        JNDIRealm realm = buildRealm(digestA1());
        realm.setCredentialHandler(buildCredentialHandler());
        realm.setUserPassword(USER_PASSWORD_ATTR);

        // WHEN
        String expectedResponse =
                HexUtils.toHexString(md5Helper.digest((digestA1() + ":" + NONCE + ":" + DIGEST_A2).getBytes()));
        Principal principal =
                realm.authenticate(USER, expectedResponse, NONCE, null, null, null, REALM, DIGEST_A2, ALGORITHM);

        // THEN
        assertThat(principal, instanceOf(GenericPrincipal.class));
        Assert.assertEquals(digestA1(), ((GenericPrincipal)principal).getPassword());
    }

    @Test
    public void testErrorRealm() throws Exception {
        Context context = new TesterContext();
        final JNDIRealm realm = new JNDIRealm();
        realm.setContainer(context);
        realm.setUserSearch("");
        // Connect to something that will fail
        realm.setConnectionURL("ldap://127.0.0.1:12345");
        realm.start();

        final CountDownLatch latch = new CountDownLatch(3);
        Runnable testThread = new Runnable() {
            @Override
            public void run() {
                realm.authenticate("foo", "bar");
                latch.countDown();
            }
        };
        (new Thread(testThread)).start();
        (new Thread(testThread)).start();
        (new Thread(testThread)).start();

        Assert.assertTrue(latch.await(30, TimeUnit.SECONDS));
    }


    /*
     * When the realm is configured to use GSSAPI authentication, the password
     * provided to HttpServletRequest.login(String username, String password)
     * must still be validated by binding to the directory as the user.
     */
    @Test
    public void testAuthenticateWithGssapiInvalidPassword() throws Exception {
        GssapiTesterDirContext dirContext = new GssapiTesterDirContext();
        JNDIRealm realm = buildGssapiRealm(dirContext);

        Principal principal = realm.authenticate(USER, "wrong-password");

        Assert.assertNull(principal);
        Assert.assertFalse(dirContext.isGssapiBindUsed());
        assertGssapiEnvironmentRestored(dirContext);
    }


    @Test
    public void testAuthenticateWithGssapiValidPassword() throws Exception {
        GssapiTesterDirContext dirContext = new GssapiTesterDirContext();
        JNDIRealm realm = buildGssapiRealm(dirContext);

        Principal principal = realm.authenticate(USER, PASSWORD);

        assertThat(principal, instanceOf(GenericPrincipal.class));
        Assert.assertEquals(USER, principal.getName());
        Assert.assertFalse(dirContext.isGssapiBindUsed());
        assertGssapiEnvironmentRestored(dirContext);
    }


    @Test
    public void testBindAsUserWithGssapi() throws Exception {
        GssapiTesterDirContext dirContext = new GssapiTesterDirContext();
        JNDIRealm realm = buildGssapiRealm(dirContext);
        JNDIRealm.User user = new JNDIRealm.User(USER, USER_DN, null, null, null);

        Assert.assertFalse(realm.bindAsUser(dirContext, user, "wrong-password"));
        assertGssapiEnvironmentRestored(dirContext);

        Assert.assertTrue(realm.bindAsUser(dirContext, user, PASSWORD));
        assertGssapiEnvironmentRestored(dirContext);

        Assert.assertFalse(dirContext.isGssapiBindUsed());
    }


    private void assertGssapiEnvironmentRestored(DirContext dirContext) throws NamingException {
        Hashtable<?,?> environment = dirContext.getEnvironment();
        Assert.assertEquals(GSSAPI, environment.get(javax.naming.Context.SECURITY_AUTHENTICATION));
        Assert.assertNull(environment.get(javax.naming.Context.SECURITY_PRINCIPAL));
        Assert.assertNull(environment.get(javax.naming.Context.SECURITY_CREDENTIALS));
    }


    private JNDIRealm buildGssapiRealm(DirContext dirContext) throws NoSuchFieldException,
            IllegalAccessException, LifecycleException {
        Context context = new TesterContext();
        JNDIRealm realm = new JNDIRealm();
        realm.setContainer(context);
        realm.setAuthentication(GSSAPI);
        realm.setUserPattern(USER_PATTERN);

        // Usually everything is created in create() but that's not the case here
        Field field = JNDIRealm.class.getDeclaredField("singleConnection");
        field.setAccessible(true);
        Field field2 = JNDIRealm.JNDIConnection.class.getDeclaredField("context");
        field2.setAccessible(true);
        field2.set(field.get(realm), dirContext);

        realm.start();

        return realm;
    }


    /*
     * Simulates a directory server where a bind using GSSAPI SASL
     * authentication is based on the Kerberos credentials of the Tomcat
     * process (so the configured principal and password are ignored) and a
     * simple bind validates the configured principal and password.
     */
    private static class GssapiTesterDirContext extends InitialDirContext {

        private final Hashtable<String,Object> environment = new Hashtable<>();
        private volatile boolean gssapiBindUsed = false;

        GssapiTesterDirContext() throws NamingException {
            super(true);
            environment.put(javax.naming.Context.SECURITY_AUTHENTICATION, GSSAPI);
        }

        boolean isGssapiBindUsed() {
            return gssapiBindUsed;
        }

        @Override
        public Hashtable<?,?> getEnvironment() {
            return new Hashtable<>(environment);
        }

        @Override
        public Object addToEnvironment(String propName, Object propVal) {
            return environment.put(propName, propVal);
        }

        @Override
        public Object removeFromEnvironment(String propName) {
            return environment.remove(propName);
        }

        @Override
        public Attributes getAttributes(String name, String[] attrIds) throws NamingException {
            if (GSSAPI.equals(environment.get(javax.naming.Context.SECURITY_AUTHENTICATION))) {
                // GSSAPI bind - the provided password is not used
                gssapiBindUsed = true;
                return new BasicAttributes();
            }
            if (USER_DN.equals(environment.get(javax.naming.Context.SECURITY_PRINCIPAL)) &&
                    PASSWORD.equals(environment.get(javax.naming.Context.SECURITY_CREDENTIALS))) {
                return new BasicAttributes();
            }
            throw new AuthenticationException();
        }

        @Override
        public void close() {
            // NO-OP
        }
    }


    private JNDIRealm buildRealm(String password) throws NamingException,
            NoSuchFieldException, IllegalAccessException, LifecycleException {
        Context context = new TesterContext();
        JNDIRealm realm = new JNDIRealm();
        realm.setContainer(context);
        realm.setUserSearch("");

        // Usually everything is created in create() but that's not the case here
        Field field = JNDIRealm.class.getDeclaredField("singleConnection");
        field.setAccessible(true);
        Field field2 = JNDIRealm.JNDIConnection.class.getDeclaredField("context");
        field2.setAccessible(true);
        field2.set(field.get(realm), mockDirContext(mockSearchResults(password)));

        realm.start();

        return realm;
    }

    private MessageDigestCredentialHandler buildCredentialHandler()
            throws NoSuchAlgorithmException {
        MessageDigestCredentialHandler credentialHandler = new MessageDigestCredentialHandler();
        credentialHandler.setAlgorithm(ALGORITHM);
        return credentialHandler;
    }

    private NamingEnumeration<SearchResult> mockSearchResults(String password)
            throws NamingException {
        NamingEnumeration<SearchResult> searchResults =
                EasyMock.createNiceMock(NamingEnumeration.class);
        EasyMock.expect(Boolean.valueOf(searchResults.hasMore()))
                .andReturn(Boolean.TRUE)
                .andReturn(Boolean.FALSE)
                .andReturn(Boolean.TRUE)
                .andReturn(Boolean.FALSE);
        EasyMock.expect(searchResults.next())
                .andReturn(new SearchResult("ANY RESULT", "",
                        new BasicAttributes(USER_PASSWORD_ATTR, password)))
                .times(2);
        EasyMock.replay(searchResults);
        return searchResults;
    }

    private DirContext mockDirContext(NamingEnumeration<SearchResult> namingEnumeration)
            throws NamingException {
        DirContext dirContext = EasyMock.createNiceMock(InitialDirContext.class);
        EasyMock.expect(dirContext.search(EasyMock.anyString(), EasyMock.anyString(),
                        EasyMock.anyObject(SearchControls.class)))
                .andReturn(namingEnumeration)
                .times(2);
        EasyMock.expect(dirContext.getNameParser(""))
                .andReturn(new NameParserImpl()).times(2);
        EasyMock.expect(dirContext.getNameInNamespace())
                .andReturn("ANY NAME")
                .times(2);
        EasyMock.replay(dirContext);
        return dirContext;
    }

    private String digestA1() {
        String a1 = USER + ":" + REALM + ":" + PASSWORD;
        return HexUtils.toHexString(md5Helper.digest(a1.getBytes()));
    }
}
