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

import java.io.File;
import java.io.FileInputStream;
import java.io.InputStream;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.security.Principal;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.sql.Connection;
import java.util.List;

import org.ietf.jgss.GSSName;
import org.junit.Assert;
import org.junit.Test;

import org.apache.catalina.LifecycleException;
import org.apache.juli.logging.LogFactory;
import org.apache.tomcat.util.net.TesterSupport;

/*
 * Upstream runs these tests against an embedded Derby database. Derby is not
 * part of this build so TesterRealmDatabase is used instead.
 */
public class TestDataSourceRealm {

    protected static class TesterDataSourceRealm extends DataSourceRealm {
        protected final TesterRealmDatabase database;
        protected volatile boolean available = true;
        public TesterDataSourceRealm(TesterRealmDatabase database) {
            this.database = database;
        }
        @Override
        protected Connection open() {
            // Replace DataSource use and JNDI access with the tester database
            if (!available) {
                return null;
            }
            return database.getConnection();
        }
        @Override
        protected void initInternal() throws LifecycleException {
            // Avoid heavy lifecycle and JMX, however container log and the
            // X509 user name retriever are needed
            containerLog = LogFactory.getLog(TestDataSourceRealm.class);
            x509UsernameRetriever = new X509SubjectDnRetriever();
        }
    }

    private TesterDataSourceRealm db;

    private static TesterRealmDatabase createDatabase(boolean roles) {
        TesterRealmDatabase database = new TesterRealmDatabase();
        database.addUser("tomcat", "password");
        database.addUser("random", "password");
        if (roles) {
            database.addUserRole("tomcat", "admin");
            database.addUserRole("tomcat", "foo");
        }
        return database;
    }

    private static TesterDataSourceRealm createRealm(TesterRealmDatabase database) {
        TesterDataSourceRealm realm = new TesterDataSourceRealm(database);
        realm.setUserTable("users");
        realm.setUserNameCol("user_name");
        realm.setUserCredCol("user_pass");
        realm.setUserRoleTable("user_roles");
        realm.setRoleNameCol("role_name");
        return realm;
    }

    @Test
    public void testRealm() throws Exception {

        db = createRealm(createDatabase(true));

        db.start();

        Principal p = db.authenticate("tomcat", "bar");
        Assert.assertNull(p);

        p = db.authenticate("blabla", "bar");
        Assert.assertNull(p);

        p = db.authenticate("tomcat", "password");
        Assert.assertTrue(p instanceof GenericPrincipal);
        GenericPrincipal gp = (GenericPrincipal) p;
        Assert.assertTrue(gp.hasRole("foo"));
        Assert.assertTrue(gp.hasRole("admin"));
        Assert.assertFalse(gp.hasRole("manager"));

        p = db.getPrincipal("tomcat");
        Assert.assertTrue(p instanceof GenericPrincipal);
        gp = (GenericPrincipal) p;
        Assert.assertTrue(gp.hasRole("foo"));
        Assert.assertTrue(gp.hasRole("admin"));
        Assert.assertFalse(gp.hasRole("manager"));

        String pass = db.getPassword("tomcat");
        Assert.assertEquals("password", pass);

        List<String> roles = db.getRoles("tomcat");
        Assert.assertEquals(2, roles.size());

        p = db.getPrincipal("blabla");
        Assert.assertNull(p);

        p = db.getPrincipal("random");
        Assert.assertTrue(p instanceof GenericPrincipal);
        gp = (GenericPrincipal) p;
        Assert.assertEquals(0, gp.getRoles().length);

        db.stop();
    }

    @Test
    public void testRealmWithoutRoleStore() throws Exception {

        db = new TesterDataSourceRealm(createDatabase(false));
        db.setUserTable("users");
        db.setUserNameCol("user_name");
        db.setUserCredCol("user_pass");

        db.start();

        // Default strict mode with no role store. Authentication of a valid
        // user must succeed with an empty role list rather than fail.
        Principal p = db.authenticate("tomcat", "bar");
        Assert.assertNull(p);

        p = db.authenticate("tomcat", "password");
        Assert.assertTrue(p instanceof GenericPrincipal);
        GenericPrincipal gp = (GenericPrincipal) p;
        Assert.assertEquals(0, gp.getRoles().length);

        p = db.getPrincipal("tomcat");
        Assert.assertTrue(p instanceof GenericPrincipal);
        gp = (GenericPrincipal) p;
        Assert.assertEquals(0, gp.getRoles().length);

        List<String> roles = db.getRoles("tomcat");
        Assert.assertNotNull(roles);
        Assert.assertEquals(0, roles.size());

        // A user that does not exist must still not be found
        Assert.assertNull(db.getPrincipal("blabla"));

        db.stop();
    }

    @Test
    public void testRoleLookupFailure() throws Exception {

        TesterRealmDatabase database = createDatabase(true);
        db = createRealm(database);

        db.start();

        database.setFailRoleQueries(true);

        // A failed role lookup must fail authentication rather than return a
        // Principal without roles
        Assert.assertNull(db.authenticate("tomcat", "password"));
        Assert.assertNull(db.getPrincipal("tomcat"));
        Assert.assertNull(db.authenticate("tomcat"));

        database.setFailRoleQueries(false);

        Assert.assertNotNull(db.authenticate("tomcat", "password"));
        Assert.assertNotNull(db.getPrincipal("tomcat"));

        db.stop();
    }

    @Test
    public void testDatabaseUnavailable() throws Exception {

        db = createRealm(createDatabase(true));

        db.start();

        db.available = false;

        // No Principal may be returned if the database cannot be reached
        Assert.assertNull(db.authenticate("tomcat", "password"));
        Assert.assertNull(db.getPrincipal("tomcat"));
        Assert.assertNull(db.authenticate("tomcat"));

        db.stop();
    }

    @Test
    public void testClientCertUnknownUser() throws Exception {

        X509Certificate cert;
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        try (InputStream is = new FileInputStream(new File(TesterSupport.LOCALHOST_RSA_CERT_PEM))) {
            cert = (X509Certificate) cf.generateCertificate(is);
        }
        X509Certificate[] certs = new X509Certificate[] { cert };
        String certUser = new X509SubjectDnRetriever().getUsername(cert);

        TesterRealmDatabase database = createDatabase(true);
        db = createRealm(database);
        // Only the mapping of the certificate to a user is of interest
        db.setValidate(false);

        db.start();

        // CLIENT-CERT: a certificate for a user that is not in the database
        // must not authenticate
        Assert.assertNull(db.authenticate(certs));

        // ...nor if the database cannot be reached
        db.available = false;
        Assert.assertNull(db.authenticate(certs));
        db.available = true;

        // Once the user exists, the certificate authenticates
        database.addUser(certUser, "password");
        database.addUserRole(certUser, "admin");
        Principal p = db.authenticate(certs);
        Assert.assertTrue(p instanceof GenericPrincipal);
        GenericPrincipal gp = (GenericPrincipal) p;
        Assert.assertEquals(certUser, gp.getName());
        Assert.assertTrue(gp.hasRole("admin"));

        db.stop();
    }

    @Test
    public void testGssUnknownUser() throws Exception {

        db = createRealm(createDatabase(true));

        db.start();

        // SPNEGO: a Kerberos principal for a user that is not in the database
        // must not be mapped to a Principal
        Assert.assertNull(db.getPrincipal(createGssName("blabla@EXAMPLE.COM"), null));

        Principal p = db.getPrincipal(createGssName("tomcat@EXAMPLE.COM"), null);
        Assert.assertTrue(p instanceof GenericPrincipal);
        GenericPrincipal gp = (GenericPrincipal) p;
        Assert.assertEquals("tomcat", gp.getName());
        Assert.assertTrue(gp.hasRole("admin"));

        db.available = false;
        Assert.assertNull(db.getPrincipal(createGssName("tomcat@EXAMPLE.COM"), null));

        db.stop();
    }

    private static GSSName createGssName(final String name) {
        return (GSSName) Proxy.newProxyInstance(TestDataSourceRealm.class.getClassLoader(),
                new Class<?>[] { GSSName.class }, new InvocationHandler() {
                    @Override
                    public Object invoke(Object proxy, Method method, Object[] args) throws Throwable {
                        if ("toString".equals(method.getName())) {
                            return name;
                        }
                        throw new UnsupportedOperationException(method.getName());
                    }
                });
    }
}
