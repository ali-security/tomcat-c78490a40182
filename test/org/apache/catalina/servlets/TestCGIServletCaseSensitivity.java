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
package org.apache.catalina.servlets;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;

import javax.servlet.http.HttpServletResponse;

import org.junit.Assert;
import org.junit.Assume;
import org.junit.Before;
import org.junit.Test;

import org.apache.catalina.Context;
import org.apache.catalina.Wrapper;
import org.apache.catalina.authenticator.BasicAuthenticator;
import org.apache.catalina.startup.Tomcat;
import org.apache.catalina.startup.TomcatBaseTest;
import org.apache.tomcat.util.buf.ByteChunk;
import org.apache.tomcat.util.compat.JrePlatform;
import org.apache.tomcat.util.descriptor.web.LoginConfig;
import org.apache.tomcat.util.descriptor.web.SecurityCollection;
import org.apache.tomcat.util.descriptor.web.SecurityConstraint;

/*
 * CVE-2025-46701
 *
 * Security constraints are matched against the request URI case sensitively.
 * If the CGI servlet locates scripts via the file system directly, on a case
 * insensitive file system a request for a script using a different case to
 * the one used in the security constraint will locate and execute the script
 * without the constraint being applied. The CGI servlet must locate scripts
 * via the WebResourceRoot so that the same case sensitivity (and alias) checks
 * applied to static resources are applied to CGI scripts.
 *
 * On case sensitive file systems the alternative case names are created as
 * symbolic links to the real script / directory. That emulates a case
 * insensitive file system: the file system resolves both names to the same
 * file whereas the request URI (and hence the security constraint matching)
 * does not.
 */
public class TestCGIServletCaseSensitivity extends TomcatBaseTest {

    private static final String CONTEXT_PATH = "/cgi";

    private static final String SCRIPT_OUTPUT = "CGI-SCRIPT-EXECUTED";

    @Before
    public void setupWebapp() throws Exception {
        // The test scripts are executed with a POSIX shell
        Assume.assumeFalse("The test CGI scripts require a POSIX shell", JrePlatform.IS_WINDOWS);
        Assume.assumeTrue("The test CGI scripts require /bin/sh", new File("/bin/sh").canExecute());

        Tomcat tomcat = getTomcatInstance();

        File docBase = new File(getTemporaryDirectory(), "cgi-case-sensitivity");
        addDeleteOnTearDown(docBase);
        File cgiDir = new File(docBase, "WEB-INF/cgi");
        Assert.assertTrue(cgiDir.mkdirs());

        // Unprotected script - used to confirm CGI scripts can be executed
        writeScript(new File(cgiDir, "public.sh"));

        // Protected script with a case variant alias
        File secret = new File(cgiDir, "secret.sh");
        writeScript(secret);
        createCaseVariantAlias(new File(cgiDir, "SECRET.sh"), secret);

        // Protected directory with a case variant alias
        File adminDir = new File(cgiDir, "admin");
        Assert.assertTrue(adminDir.mkdirs());
        writeScript(new File(adminDir, "run.sh"));
        createCaseVariantAlias(new File(cgiDir, "ADMIN"), adminDir);

        Context ctx = tomcat.addContext(CONTEXT_PATH, docBase.getAbsolutePath());
        ctx.setPrivileged(true);

        Wrapper cgi = Tomcat.addServlet(ctx, "cgi", new CGIServlet());
        cgi.addInitParameter("cgiPathPrefix", "WEB-INF/cgi");
        cgi.addInitParameter("executable", "/bin/sh");
        ctx.addServletMappingDecoded("/cgi-bin/*", "cgi");

        SecurityCollection collection = new SecurityCollection();
        collection.addPatternDecoded("/cgi-bin/secret.sh");
        collection.addPatternDecoded("/cgi-bin/admin/*");
        SecurityConstraint constraint = new SecurityConstraint();
        constraint.addAuthRole("admin");
        constraint.addCollection(collection);
        ctx.addConstraint(constraint);

        LoginConfig lc = new LoginConfig();
        lc.setAuthMethod("BASIC");
        ctx.setLoginConfig(lc);
        ctx.getPipeline().addValve(new BasicAuthenticator());

        tomcat.start();
    }


    @Test
    public void testUnprotectedScriptIsExecuted() throws Exception {
        // Confirms that the test environment is able to execute CGI scripts
        String body = doTest("/cgi-bin/public.sh", HttpServletResponse.SC_OK);
        // SCRIPT_NAME is the full URL path to the script, including the context path
        Assert.assertTrue(body, body.contains("SCRIPT_NAME=[" + CONTEXT_PATH + "/cgi-bin/public.sh]"));
        Assert.assertTrue(body, body.contains("PATH_INFO=[]"));
    }


    @Test
    public void testUnprotectedScriptWithPathInfoIsExecuted() throws Exception {
        String body = doTest("/cgi-bin/public.sh/extra/info", HttpServletResponse.SC_OK);
        Assert.assertTrue(body, body.contains("SCRIPT_NAME=[" + CONTEXT_PATH + "/cgi-bin/public.sh]"));
        Assert.assertTrue(body, body.contains("PATH_INFO=[/extra/info]"));
    }


    @Test
    public void testProtectedScriptRequiresAuthentication() throws Exception {
        doTest("/cgi-bin/secret.sh", HttpServletResponse.SC_UNAUTHORIZED);
    }


    @Test
    public void testProtectedScriptCaseVariantNotExecuted() throws Exception {
        // Request does not match the security constraint. Script must not be found.
        doTest("/cgi-bin/SECRET.sh", HttpServletResponse.SC_NOT_FOUND);
    }


    @Test
    public void testProtectedDirectoryRequiresAuthentication() throws Exception {
        doTest("/cgi-bin/admin/run.sh", HttpServletResponse.SC_UNAUTHORIZED);
    }


    @Test
    public void testProtectedDirectoryCaseVariantNotExecuted() throws Exception {
        // Request does not match the security constraint. Script must not be found.
        doTest("/cgi-bin/ADMIN/run.sh", HttpServletResponse.SC_NOT_FOUND);
    }


    @Test
    public void testMissingScript() throws Exception {
        doTest("/cgi-bin/missing.sh", HttpServletResponse.SC_NOT_FOUND);
    }


    private String doTest(String path, int expectedStatus) throws Exception {
        ByteChunk res = new ByteChunk();
        int rc = getUrl("http://localhost:" + getPort() + CONTEXT_PATH + path, res, null);
        String body = res.toString();

        Assert.assertEquals("Unexpected status for [" + path + "]", expectedStatus, rc);
        if (expectedStatus == HttpServletResponse.SC_OK) {
            Assert.assertNotNull(body);
            Assert.assertTrue("CGI script was not executed for [" + path + "]", body.contains(SCRIPT_OUTPUT));
        } else {
            Assert.assertFalse("CGI script was executed for [" + path + "]",
                    body != null && body.contains(SCRIPT_OUTPUT));
        }
        return body;
    }


    private static void writeScript(File script) throws IOException {
        String content = "echo \"Content-Type: text/plain\"\n" +
                "echo \"\"\n" +
                "echo \"" + SCRIPT_OUTPUT + "\"\n" +
                "echo \"SCRIPT_NAME=[$SCRIPT_NAME]\"\n" +
                "echo \"PATH_INFO=[$PATH_INFO]\"\n";
        try (OutputStream os = new FileOutputStream(script)) {
            os.write(content.getBytes(StandardCharsets.ISO_8859_1));
        }
    }


    private static void createCaseVariantAlias(File alias, File target) throws IOException {
        if (alias.exists()) {
            // Case insensitive file system - the case variant already resolves to the target
            return;
        }
        Files.createSymbolicLink(alias.toPath(), target.toPath().getFileName());
        Assert.assertTrue(alias.exists());
    }
}
