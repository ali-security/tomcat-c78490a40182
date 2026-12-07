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

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.ObjectOutputStream;
import java.io.OutputStream;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import javax.servlet.ServletContext;
import javax.servlet.ServletException;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import javax.servlet.http.HttpSession;

import org.junit.Assert;
import org.junit.Test;

import static org.apache.catalina.startup.SimpleHttpClient.CRLF;
import org.apache.catalina.Context;
import org.apache.catalina.Wrapper;
import org.apache.catalina.session.FileStore;
import org.apache.catalina.session.PersistentManager;
import org.apache.catalina.startup.ExpandWar;
import org.apache.catalina.startup.SimpleHttpClient;
import org.apache.catalina.startup.Tomcat;
import org.apache.catalina.startup.TomcatBaseTest;
import org.apache.tomcat.util.buf.ByteChunk;

/*
 * CVE-2025-24813: the temporary file used to process a partial PUT must not be
 * named after the request path (path equivalence) and must not outlive the
 * request.
 */
public class TestDefaultServletPartialPut extends TomcatBaseTest {

    private static final String SESSION_ATTRIBUTE = "pwned";

    private File tempDocBase;


    @Override
    public void setUp() throws Exception {
        super.setUp();
        tempDocBase = Files.createTempDirectory(getTemporaryDirectory().toPath(), "put").toFile();
    }


    @Override
    public void tearDown() throws Exception {
        try {
            super.tearDown();
        } finally {
            ExpandWar.deleteDir(tempDocBase, false);
        }
    }


    /*
     * Remote code execution vector: with file based session persistence the
     * work directory of the web application is also the session store. A
     * partial PUT to /<id>.session used to leave a file called .<id>.session
     * there with attacker controlled content, which was then deserialized as
     * session .<id> when a request presented that session ID.
     */
    @Test
    public void testPartialPutCannotPlantSessionFile() throws Exception {
        Tomcat tomcat = getTomcatInstance();
        Context ctxt = addDefaultServlet(tomcat, null);

        PersistentManager manager = new PersistentManager();
        // Default directory of the FileStore is the work directory
        manager.setStore(new FileStore());
        ctxt.setManager(manager);

        Tomcat.addServlet(ctxt, "check", new SessionCheckServlet());
        ctxt.addServletMappingDecoded("/check", "check");

        tomcat.start();
        ctxt.getResources().setCachingAllowed(false);

        File workDir = getWorkDir(ctxt);

        String payload = createSerializedSession(".exploit");
        int len = payload.length();
        PutClient putClient = put("/exploit.session", "bytes 0-" + (len - 1) + "/" + len, payload);
        Assert.assertTrue(putClient.getResponseLine(), putClient.isResponse201());

        // Present the planted session ID
        Map<String,List<String>> reqHead = new HashMap<>();
        List<String> cookies = new ArrayList<>();
        cookies.add("JSESSIONID=.exploit");
        reqHead.put("Cookie", cookies);
        ByteChunk responseBody = new ByteChunk();
        int rc = getUrl("http://localhost:" + getPort() + "/check", responseBody, reqHead, null);

        Assert.assertEquals(HttpServletResponse.SC_OK, rc);
        Assert.assertEquals("NO-SESSION", responseBody.toString());

        Assert.assertFalse(new File(workDir, ".exploit.session").exists());
    }


    /*
     * Information disclosure vector: /secret/data.txt and /secret.data.txt
     * used to share the same temporary file so a partial PUT to the latter
     * picked up the content of the former.
     */
    @Test
    public void testPartialPutDoesNotLeakContentBetweenEquivalentPaths() throws Exception {
        Tomcat tomcat = getTomcatInstance();
        Assert.assertTrue(new File(tempDocBase, "secret").mkdirs());
        Context ctxt = addDefaultServlet(tomcat, null);
        tomcat.start();
        ctxt.getResources().setCachingAllowed(false);

        // Victim uploads a file with a full PUT followed by a partial PUT
        Assert.assertTrue(put("/secret/data.txt", null, "Starting text").isResponse201());
        Assert.assertTrue(put("/secret/data.txt", "bytes 0-7/13", "Ending *").isResponse204());
        Assert.assertEquals("Ending * text", getContent("/secret/data.txt"));

        // Attacker sends a one byte partial PUT to an equivalent path
        Assert.assertTrue(put("/secret.data.txt", "bytes 0-0/13", "X").isResponse201());

        String attackerView = getContent("/secret.data.txt");
        Assert.assertFalse(attackerView, attackerView.contains("nding * text"));
        Assert.assertEquals("X" + zeros(12), attackerView);
    }


    /*
     * Content injection vector: content uploaded by an attacker to
     * /secret.data.txt used to end up in a later partial PUT of
     * /secret/data.txt.
     */
    @Test
    public void testPartialPutDoesNotInjectContentBetweenEquivalentPaths() throws Exception {
        Tomcat tomcat = getTomcatInstance();
        Assert.assertTrue(new File(tempDocBase, "secret").mkdirs());
        Context ctxt = addDefaultServlet(tomcat, null);
        tomcat.start();
        ctxt.getResources().setCachingAllowed(false);

        // Attacker primes the temporary file of an equivalent path
        Assert.assertTrue(put("/secret.data.txt", "bytes 0-12/13", "EVIL CONTENT!").isResponse201());

        // Victim uploads the first part of a new file
        Assert.assertTrue(put("/secret/data.txt", "bytes 0-3/13", "good").isResponse201());

        String victimContent = getContent("/secret/data.txt");
        Assert.assertFalse(victimContent, victimContent.contains("CONTENT!"));
        Assert.assertEquals("good" + zeros(9), victimContent);
    }


    @Test
    public void testPartialPutRemovesTempFile() throws Exception {
        Tomcat tomcat = getTomcatInstance();
        Context ctxt = addDefaultServlet(tomcat, null);
        tomcat.start();
        ctxt.getResources().setCachingAllowed(false);

        File workDir = getWorkDir(ctxt);
        Set<String> before = listFiles(workDir);

        Assert.assertTrue(put("/test.txt", null, "Starting text").isResponse201());
        Assert.assertTrue(put("/test.txt", "bytes 0-7/13", "Ending *").isResponse204());
        Assert.assertEquals("Ending * text", getContent("/test.txt"));

        Assert.assertFalse(new File(workDir, ".test.txt").exists());
        Assert.assertEquals(before, listFiles(workDir));
    }


    @Test
    public void testAbortedPartialPutRemovesTempFile() throws Exception {
        Tomcat tomcat = getTomcatInstance();
        NotifyingDefaultServlet servlet = new NotifyingDefaultServlet();
        Context ctxt = addDefaultServlet(tomcat, servlet);
        tomcat.start();
        ctxt.getResources().setCachingAllowed(false);

        File workDir = getWorkDir(ctxt);
        Set<String> before = listFiles(workDir);

        try (Socket socket = new Socket("localhost", getPort())) {
            socket.setSoTimeout(30000);
            OutputStream os = socket.getOutputStream();
            String request = "PUT /abort.txt HTTP/1.1" + CRLF +
                    "Host: localhost:" + getPort() + CRLF +
                    "Content-Range: bytes 0-99/100" + CRLF +
                    "Content-Length: 100" + CRLF +
                    CRLF +
                    "only part of the body";
            os.write(request.getBytes(StandardCharsets.ISO_8859_1));
            os.flush();
            // Client goes away before the request body is complete
            socket.shutdownOutput();

            Assert.assertTrue(servlet.putComplete.await(30, TimeUnit.SECONDS));
        }

        Assert.assertFalse(new File(workDir, ".abort.txt").exists());
        Assert.assertEquals(before, listFiles(workDir));
    }


    private Context addDefaultServlet(Tomcat tomcat, DefaultServlet servlet) {
        Context ctxt = tomcat.addContext("", tempDocBase.getAbsolutePath());

        Wrapper w;
        if (servlet == null) {
            w = Tomcat.addServlet(ctxt, "default", DefaultServlet.class.getName());
        } else {
            w = Tomcat.addServlet(ctxt, "default", servlet);
        }
        w.addInitParameter("readonly", "false");
        w.addInitParameter("allowPartialPut", "true");
        ctxt.addServletMappingDecoded("/", "default");

        return ctxt;
    }


    private PutClient put(String path, String contentRange, String body) throws Exception {
        PutClient putClient = new PutClient(getPort());
        putClient.setRequest(new String[] {
                "PUT " + path + " HTTP/1.1" + CRLF +
                "Host: localhost:" + getPort() + CRLF +
                "Connection: close" + CRLF +
                (contentRange == null ? "" : "Content-Range: " + contentRange + CRLF) +
                "Content-Length: " + body.length() + CRLF +
                CRLF +
                body
        });
        putClient.connect();
        try {
            putClient.processRequest(false);
        } finally {
            putClient.disconnect();
        }
        return putClient;
    }


    private String getContent(String path) throws IOException {
        ByteChunk responseBody = new ByteChunk();
        int rc = getUrl("http://localhost:" + getPort() + path, responseBody, null);
        Assert.assertEquals(HttpServletResponse.SC_OK, rc);
        return new String(responseBody.getBytes(), responseBody.getStart(), responseBody.getLength(),
                StandardCharsets.ISO_8859_1);
    }


    private static File getWorkDir(Context ctxt) {
        File workDir = (File) ctxt.getServletContext().getAttribute(ServletContext.TEMPDIR);
        Assert.assertNotNull(workDir);
        Assert.assertTrue(workDir.isDirectory());
        return workDir;
    }


    private static Set<String> listFiles(File dir) {
        Set<String> result = new HashSet<>();
        String[] names = dir.list();
        if (names != null) {
            result.addAll(Arrays.asList(names));
        }
        return result;
    }


    private static String zeros(int count) {
        char[] chars = new char[count];
        return new String(chars);
    }


    /*
     * Creates the content of a FileStore session file in the format read by
     * StandardSession.readObjectData() as an ISO-8859-1 string so it can be
     * sent as a request body.
     */
    private static String createSerializedSession(String id) throws IOException {
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        try (ObjectOutputStream oos = new ObjectOutputStream(baos)) {
            long now = System.currentTimeMillis();
            // creationTime
            oos.writeObject(Long.valueOf(now));
            // lastAccessedTime
            oos.writeObject(Long.valueOf(now));
            // maxInactiveInterval
            oos.writeObject(Integer.valueOf(3600));
            // isNew
            oos.writeObject(Boolean.FALSE);
            // isValid
            oos.writeObject(Boolean.TRUE);
            // thisAccessedTime
            oos.writeObject(Long.valueOf(now));
            // id
            oos.writeObject(id);
            // attribute count, names and values
            oos.writeObject(Integer.valueOf(1));
            oos.writeObject(SESSION_ATTRIBUTE);
            oos.writeObject("true");
        }
        return new String(baos.toByteArray(), StandardCharsets.ISO_8859_1);
    }


    private static class PutClient extends SimpleHttpClient {

        PutClient(int port) {
            setPort(port);
        }


        @Override
        public boolean isResponseBodyOK() {
            return false;
        }
    }


    private static class SessionCheckServlet extends HttpServlet {

        private static final long serialVersionUID = 1L;

        @Override
        protected void doGet(HttpServletRequest req, HttpServletResponse resp)
                throws ServletException, IOException {
            resp.setContentType("text/plain");
            resp.setCharacterEncoding("UTF-8");
            HttpSession session = req.getSession(false);
            if (session == null) {
                resp.getWriter().print("NO-SESSION");
            } else {
                resp.getWriter().print("SESSION-" + session.getAttribute(SESSION_ATTRIBUTE));
            }
        }
    }


    private static class NotifyingDefaultServlet extends DefaultServlet {

        private static final long serialVersionUID = 1L;

        private final transient CountDownLatch putComplete = new CountDownLatch(1);

        @Override
        protected void doPut(HttpServletRequest req, HttpServletResponse resp)
                throws ServletException, IOException {
            try {
                super.doPut(req, resp);
            } finally {
                putComplete.countDown();
            }
        }
    }
}
