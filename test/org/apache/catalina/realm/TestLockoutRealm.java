/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.apache.catalina.realm;

import java.security.Principal;
import java.security.cert.X509Certificate;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;

import org.junit.Assert;
import org.junit.Before;
import org.junit.Test;

import org.apache.catalina.Context;
import org.apache.catalina.startup.TesterMapRealm;
import org.apache.tomcat.unittest.TesterContext;

public class TestLockoutRealm {

    private static final String USER_NAME = "user";
    private static final String PASSWORD = "password";

    private LockOutRealm realm;


    @Before
    public void init() throws Exception {
        Context context = new TesterContext();
        TesterMapRealm tmr = new TesterMapRealm();
        tmr.setContainer(context);
        MessageDigestCredentialHandler ch = new MessageDigestCredentialHandler();
        tmr.setCredentialHandler(ch);
        tmr.addUser(USER_NAME, PASSWORD);
        tmr.start();

        realm = new LockOutRealm();
        realm.setContainer(context);
        realm.addRealm(tmr);
        realm.setFailureCount(2);
        realm.start();
    }


    @Test
    public void testLockoutAfterFailure() {
        Principal p = realm.authenticate(USER_NAME, PASSWORD);
        Assert.assertNotNull(p);

        p = realm.authenticate(USER_NAME, "wrong");
        p = realm.authenticate(USER_NAME, "wrong");
        // Should be locked now
        p = realm.authenticate(USER_NAME, PASSWORD);
        Assert.assertNull(p);
    }


    @Test
    public void testLockoutAfterFailureCaseSensitiveDefault() {
        Principal p = realm.authenticate(USER_NAME, PASSWORD);
        Assert.assertNotNull(p);

        p = realm.authenticate(USER_NAME, "wrong");
        p = realm.authenticate(USER_NAME.toUpperCase(Locale.ENGLISH), "wrong");
        // Should be locked now
        p = realm.authenticate(USER_NAME, PASSWORD);
        Assert.assertNull(p);
    }


    @Test
    public void testLockoutAfterFailureCaseSensitiveFalse() {
        realm.setCaseSensitive(false);

        Principal p = realm.authenticate(USER_NAME, PASSWORD);
        Assert.assertNotNull(p);

        p = realm.authenticate(USER_NAME, "wrong");
        p = realm.authenticate(USER_NAME.toUpperCase(Locale.ENGLISH), "wrong");
        // Should be locked now
        p = realm.authenticate(USER_NAME, PASSWORD);
        Assert.assertNull(p);
    }


    @Test
    public void testLockoutAfterFailureCaseSensitiveTrue() {
        realm.setCaseSensitive(true);

        Principal p = realm.authenticate(USER_NAME, PASSWORD);
        Assert.assertNotNull(p);

        p = realm.authenticate(USER_NAME, "wrong");
        p = realm.authenticate(USER_NAME.toUpperCase(Locale.ENGLISH), "wrong");
        // Should not be locked yet
        p = realm.authenticate(USER_NAME, PASSWORD);
        Assert.assertNotNull(p);

        p = realm.authenticate(USER_NAME, "wrong");
        p = realm.authenticate(USER_NAME, "wrong");

        // Both should be locked now
        p = realm.authenticate(USER_NAME, PASSWORD);
        Assert.assertNull(p);
    }


    /*
     * The nested user store (e.g. a database with a case insensitive collation
     * or a directory server) matches user names in a case insensitive manner.
     * Varying the case of the user name must not allow the lock out to be
     * avoided.
     */
    @Test
    public void testLockoutCaseInsensitiveUserStore() throws Exception {
        Context context = new TesterContext();
        TesterCaseInsensitiveMapRealm cimr = new TesterCaseInsensitiveMapRealm();
        cimr.setContainer(context);
        cimr.setCredentialHandler(new MessageDigestCredentialHandler());
        cimr.addUser(USER_NAME, PASSWORD);
        cimr.start();

        LockOutRealm lor = new LockOutRealm();
        lor.setContainer(context);
        lor.addRealm(cimr);
        lor.setFailureCount(2);
        lor.start();

        String upperUserName = USER_NAME.toUpperCase(Locale.ENGLISH);

        // The user store accepts the user name in any case
        Principal p = lor.authenticate(upperUserName, PASSWORD);
        Assert.assertNotNull(p);

        // Failures using different case variants of the same user name
        p = lor.authenticate("User", "wrong");
        Assert.assertNull(p);
        p = lor.authenticate("uSER", "wrong");
        Assert.assertNull(p);

        // Should be locked now, whatever case is used for the user name
        Assert.assertTrue(lor.isLocked(USER_NAME));
        Assert.assertTrue(lor.isLocked(upperUserName));
        Assert.assertNull(lor.authenticate(USER_NAME, PASSWORD));
        Assert.assertNull(lor.authenticate(upperUserName, PASSWORD));
        Assert.assertNull(lor.authenticate("UsEr", PASSWORD));

        // Unlocking with a different case clears the lock
        lor.unlock(upperUserName);
        Assert.assertFalse(lor.isLocked(USER_NAME));
        Assert.assertNotNull(lor.authenticate(USER_NAME, PASSWORD));
    }


    @Test
    public void testNullUserName() {
        // No client certificate means no user name
        Principal p = realm.authenticate((X509Certificate[]) null);
        Assert.assertNull(p);
        Assert.assertFalse(realm.isLocked(null));
        realm.unlock(null);
    }


    private static final class TesterCaseInsensitiveMapRealm extends RealmBase {
        private final Map<String,String> users = new HashMap<>();

        public void addUser(String username, String password) {
            users.put(username.toLowerCase(Locale.ENGLISH), password);
        }

        @Override
        @Deprecated
        protected String getName() {
            return "CaseInsensitiveMapRealm";
        }

        @Override
        protected String getPassword(String username) {
            return users.get(username.toLowerCase(Locale.ENGLISH));
        }

        @Override
        protected Principal getPrincipal(String username) {
            return new GenericPrincipal(username, getPassword(username), null);
        }
    }
}
