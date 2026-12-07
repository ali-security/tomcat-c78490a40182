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
package org.apache.tomcat.websocket;

import java.io.Closeable;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Proxy;
import java.net.ProxySelector;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Queue;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import javax.servlet.ServletContextEvent;
import javax.servlet.ServletException;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import javax.websocket.ClientEndpointConfig;
import javax.websocket.ContainerProvider;
import javax.websocket.DeploymentException;
import javax.websocket.HandshakeResponse;
import javax.websocket.OnMessage;
import javax.websocket.Session;
import javax.websocket.WebSocketContainer;
import javax.websocket.server.HandshakeRequest;
import javax.websocket.server.ServerContainer;
import javax.websocket.server.ServerEndpoint;
import javax.websocket.server.ServerEndpointConfig;

import org.junit.After;
import org.junit.Assert;
import org.junit.Before;
import org.junit.Test;

import org.apache.catalina.Context;
import org.apache.catalina.authenticator.AuthenticatorBase;
import org.apache.catalina.servlets.DefaultServlet;
import org.apache.catalina.startup.Tomcat;
import org.apache.tomcat.util.buf.HexUtils;
import org.apache.tomcat.util.codec.binary.Base64;
import org.apache.tomcat.util.descriptor.web.LoginConfig;
import org.apache.tomcat.util.descriptor.web.SecurityCollection;
import org.apache.tomcat.util.descriptor.web.SecurityConstraint;
import org.apache.tomcat.util.scan.StandardJarScanner;
import org.apache.tomcat.websocket.TesterMessageCountClient.BasicText;
import org.apache.tomcat.websocket.TesterMessageCountClient.TesterProgrammaticEndpoint;
import org.apache.tomcat.websocket.server.WsContextListener;

/**
 * The {@code Authorization} and {@code Proxy-Authorization} header values the WebSocket client generates in response
 * to an authentication challenge are scoped to the server end point (or proxy) that issued the challenge. Once the
 * HTTP exchange that used them has completed they must be discarded so they are never presented to a different host -
 * e.g. the target of a redirect, or the next host / proxy the same {@code ClientEndpointConfig} is used with.
 * <p>
 * Authentication with a forward proxy is performed for the proxy {@code CONNECT} request so DIGEST authentication
 * with a proxy must use that request's method and request target.
 */
public class TestWsWebSocketContainerAuthorization extends WebSocketBaseTest {

    private static final String MESSAGE_STRING = "authorization-test-message";

    private static final String CONTEXT_PROTECTED = "/protected";
    private static final String PATH_REDIRECT = "/redirect";
    private static final String PATH_TARGET = "/target";

    private static final String TOMCAT_USER = "tomcat";
    private static final String TOMCAT_PASSWORD = "tomcat-pass";
    private static final String TOMCAT_ROLE = "tomcat-role";

    private static final String PROXY_USER = "proxy";
    private static final String PROXY_PASSWORD = "proxy-pass";
    private static final String PROXY_REALM = "proxy-realm";
    private static final String PROXY_NONCE = "proxy-nonce";

    private ProxySelector originalProxySelector;


    @Before
    public void saveProxySelectorAndResetRecorders() {
        originalProxySelector = ProxySelector.getDefault();
        RecordingConfigurator.reset();
        RedirectServlet.reset();
    }


    @After
    public void restoreProxySelector() {
        ProxySelector.setDefault(originalProxySelector);
    }


    /*
     * The credentials generated for the server end point that issued the challenge must not be left in the user
     * properties once the upgrade has completed. If they are, the same ClientEndpointConfig instance will present them
     * to the next - possibly unrelated - host it is used to connect to.
     */
    @Test
    public void testAuthorizationHeaderRemovedAfterUpgrade() throws Exception {
        startServer();

        ClientEndpointConfig clientEndpointConfig = createClientEndpointConfig();
        clientEndpointConfig.getUserProperties().put(Constants.WS_AUTHENTICATION_USER_NAME, TOMCAT_USER);
        clientEndpointConfig.getUserProperties().put(Constants.WS_AUTHENTICATION_PASSWORD, TOMCAT_PASSWORD);

        WebSocketContainer wsContainer = ContainerProvider.getWebSocketContainer();
        try {
            // Connection to the protected end point. This only succeeds if the
            // client responded to the BASIC challenge with the credentials.
            doEcho(wsContainer, clientEndpointConfig, CONTEXT_PROTECTED + TesterEchoServer.Config.PATH_ASYNC);

            // The generated credentials must have been discarded
            Assert.assertNull(clientEndpointConfig.getUserProperties().get(Constants.AUTHORIZATION_HEADER_NAME));

            // Re-using the configuration for a different end point must not
            // present the credentials generated for the protected end point
            doEcho(wsContainer, clientEndpointConfig, PATH_TARGET);
            Assert.assertTrue(RecordingConfigurator.isHandshakeSeen());
            Assert.assertNull(RecordingConfigurator.getAuthorizationHeader());
        } finally {
            ((WsWebSocketContainer) wsContainer).destroy();
        }
    }


    /*
     * The credentials generated for the server end point that issued the challenge must not be presented to the
     * target of a redirect issued by that end point.
     */
    @Test
    public void testAuthorizationHeaderNotSentToRedirectTarget() throws Exception {
        startServer();

        ClientEndpointConfig clientEndpointConfig = createClientEndpointConfig();
        clientEndpointConfig.getUserProperties().put(Constants.WS_AUTHENTICATION_USER_NAME, TOMCAT_USER);
        clientEndpointConfig.getUserProperties().put(Constants.WS_AUTHENTICATION_PASSWORD, TOMCAT_PASSWORD);

        WebSocketContainer wsContainer = ContainerProvider.getWebSocketContainer();
        try {
            doEcho(wsContainer, clientEndpointConfig, CONTEXT_PROTECTED + PATH_REDIRECT);

            // Confirm the test is exercising the code under test - the
            // credentials were presented to the end point that issued the
            // challenge and the redirect it then issued was followed.
            String redirectAuthorization = RedirectServlet.getAuthorizationHeader();
            Assert.assertNotNull(redirectAuthorization);
            Assert.assertTrue(redirectAuthorization.trim().startsWith("Basic "));
            Assert.assertTrue(RecordingConfigurator.isHandshakeSeen());

            // The credentials must not have been presented to the target of
            // the redirect.
            Assert.assertNull(RecordingConfigurator.getAuthorizationHeader());
            Assert.assertNull(clientEndpointConfig.getUserProperties().get(Constants.AUTHORIZATION_HEADER_NAME));
        } finally {
            ((WsWebSocketContainer) wsContainer).destroy();
        }
    }


    /*
     * The credentials generated for the proxy that issued the challenge must not be left in the user properties once
     * the proxy CONNECT has completed. If they are, the same ClientEndpointConfig instance will present them to the
     * next - possibly unrelated - proxy it is used with.
     */
    @Test
    public void testProxyAuthorizationHeaderRemovedAfterConnect() throws Exception {
        startServer();

        ClientEndpointConfig clientEndpointConfig = createClientEndpointConfig();
        clientEndpointConfig.getUserProperties().put(Constants.WS_AUTHENTICATION_PROXY_USER_NAME, PROXY_USER);
        clientEndpointConfig.getUserProperties().put(Constants.WS_AUTHENTICATION_PROXY_PASSWORD, PROXY_PASSWORD);

        TesterForwardProxy authProxy = new TesterForwardProxy(BasicAuthenticator.schemeName);
        TesterForwardProxy otherProxy = new TesterForwardProxy(null);
        WebSocketContainer wsContainer = ContainerProvider.getWebSocketContainer();
        try {
            useProxy(authProxy);
            doEcho(wsContainer, clientEndpointConfig, PATH_TARGET);

            // Confirm the test is exercising the code under test - the proxy
            // challenged the first CONNECT and accepted the credentials
            // presented with the second.
            List<String> authProxyHeaders = authProxy.getProxyAuthorizationHeaders();
            Assert.assertEquals(2, authProxyHeaders.size());
            Assert.assertNull(authProxyHeaders.get(0));
            Assert.assertEquals(TesterForwardProxy.getExpectedBasicAuthorization(), authProxyHeaders.get(1));

            // The generated proxy credentials must have been discarded
            Assert.assertNull(clientEndpointConfig.getUserProperties().get(Constants.PROXY_AUTHORIZATION_HEADER_NAME));

            // Re-using the configuration via a different proxy must not
            // present the credentials generated for the first proxy
            useProxy(otherProxy);
            doEcho(wsContainer, clientEndpointConfig, PATH_TARGET);
            List<String> otherProxyHeaders = otherProxy.getProxyAuthorizationHeaders();
            Assert.assertEquals(1, otherProxyHeaders.size());
            Assert.assertNull(otherProxyHeaders.get(0));
        } finally {
            ((WsWebSocketContainer) wsContainer).destroy();
            authProxy.close();
            otherProxy.close();
        }
    }


    /*
     * DIGEST authentication with a proxy must be calculated for the CONNECT request (method and request target) that
     * was challenged, not for the WebSocket upgrade request that will be sent to the server end point.
     */
    @Test
    public void testProxyDigestAuthentication() throws Exception {
        startServer();

        ClientEndpointConfig clientEndpointConfig = createClientEndpointConfig();
        clientEndpointConfig.getUserProperties().put(Constants.WS_AUTHENTICATION_PROXY_USER_NAME, PROXY_USER);
        clientEndpointConfig.getUserProperties().put(Constants.WS_AUTHENTICATION_PROXY_PASSWORD, PROXY_PASSWORD);

        TesterForwardProxy digestProxy = new TesterForwardProxy(DigestAuthenticator.schemeName);
        WebSocketContainer wsContainer = ContainerProvider.getWebSocketContainer();
        try {
            useProxy(digestProxy);
            doEcho(wsContainer, clientEndpointConfig, PATH_TARGET);

            List<String> proxyHeaders = digestProxy.getProxyAuthorizationHeaders();
            Assert.assertEquals(2, proxyHeaders.size());
            Assert.assertNull(proxyHeaders.get(0));
            Assert.assertNotNull(proxyHeaders.get(1));

            Assert.assertNull(clientEndpointConfig.getUserProperties().get(Constants.PROXY_AUTHORIZATION_HEADER_NAME));
        } finally {
            ((WsWebSocketContainer) wsContainer).destroy();
            digestProxy.close();
        }
    }


    private void startServer() throws Exception {
        Tomcat tomcat = getTomcatInstance();

        // Unprotected end point that records any Authorization header
        Context rootCtx = getProgrammaticRootContext();
        rootCtx.addApplicationListener(Config.class.getName());
        Tomcat.addServlet(rootCtx, "default", new DefaultServlet());
        rootCtx.addServletMappingDecoded("/", "default");

        // Protected end points
        Context protectedCtx = tomcat.addContext(CONTEXT_PROTECTED, null);
        ((StandardJarScanner) protectedCtx.getJarScanner()).setScanClassPath(false);
        protectedCtx.addApplicationListener(TesterEchoServer.Config.class.getName());
        Tomcat.addServlet(protectedCtx, "default", new DefaultServlet());
        protectedCtx.addServletMappingDecoded("/", "default");
        Tomcat.addServlet(protectedCtx, "redirect", new RedirectServlet());
        protectedCtx.addServletMappingDecoded(PATH_REDIRECT, "redirect");

        tomcat.addUser(TOMCAT_USER, TOMCAT_PASSWORD);
        tomcat.addRole(TOMCAT_USER, TOMCAT_ROLE);

        SecurityCollection securityCollection = new SecurityCollection();
        securityCollection.addPatternDecoded("/*");
        SecurityConstraint securityConstraint = new SecurityConstraint();
        securityConstraint.addAuthRole(TOMCAT_ROLE);
        securityConstraint.addCollection(securityCollection);
        protectedCtx.addConstraint(securityConstraint);

        LoginConfig loginConfig = new LoginConfig();
        loginConfig.setAuthMethod("BASIC");
        protectedCtx.setLoginConfig(loginConfig);
        AuthenticatorBase basicAuthenticator = new org.apache.catalina.authenticator.BasicAuthenticator();
        protectedCtx.getPipeline().addValve(basicAuthenticator);

        tomcat.start();
    }


    private static ClientEndpointConfig createClientEndpointConfig() {
        ClientEndpointConfig clientEndpointConfig = ClientEndpointConfig.Builder.create().build();
        // Increase default timeout from 5s to 10s to try and reduce errors on
        // CI systems.
        clientEndpointConfig.getUserProperties().put(Constants.IO_TIMEOUT_MS_PROPERTY, "10000");
        return clientEndpointConfig;
    }


    private void doEcho(WebSocketContainer wsContainer, ClientEndpointConfig clientEndpointConfig, String path)
            throws Exception {
        Session wsSession = wsContainer.connectToServer(TesterProgrammaticEndpoint.class, clientEndpointConfig,
                new URI("ws://localhost:" + getPort() + path));
        try {
            CountDownLatch latch = new CountDownLatch(1);
            BasicText handler = new BasicText(latch);
            wsSession.addMessageHandler(handler);
            wsSession.getBasicRemote().sendText(MESSAGE_STRING);

            Assert.assertTrue(handler.getLatch().await(10, TimeUnit.SECONDS));
            Queue<String> messages = handler.getMessages();
            Assert.assertEquals(1, messages.size());
            Assert.assertEquals(MESSAGE_STRING, messages.peek());
        } finally {
            wsSession.close();
        }
    }


    private static void useProxy(final TesterForwardProxy proxy) {
        ProxySelector.setDefault(new ProxySelector() {

            @Override
            public List<Proxy> select(URI uri) {
                return Collections.singletonList(new Proxy(Proxy.Type.HTTP, proxy.getAddress()));
            }

            @Override
            public void connectFailed(URI uri, SocketAddress sa, IOException ioe) {
                // NO-OP
            }
        });
    }


    public static class Config extends WsContextListener {

        @Override
        public void contextInitialized(ServletContextEvent sce) {
            super.contextInitialized(sce);
            ServerContainer sc = (ServerContainer) sce.getServletContext()
                    .getAttribute(org.apache.tomcat.websocket.server.Constants.SERVER_CONTAINER_SERVLET_CONTEXT_ATTRIBUTE);
            try {
                sc.addEndpoint(Target.class);
            } catch (DeploymentException e) {
                throw new IllegalStateException(e);
            }
        }
    }


    @ServerEndpoint(value = PATH_TARGET, configurator = RecordingConfigurator.class)
    public static class Target {

        @OnMessage
        public void echoTextMessage(Session session, String msg) {
            try {
                session.getBasicRemote().sendText(msg);
            } catch (IOException e) {
                try {
                    session.close();
                } catch (IOException ioe) {
                    // Ignore
                }
            }
        }
    }


    /*
     * Records the Authorization header (if any) presented with the WebSocket handshake request.
     */
    public static class RecordingConfigurator extends ServerEndpointConfig.Configurator {

        private static volatile boolean handshakeSeen = false;
        private static volatile String authorizationHeader = null;

        public static void reset() {
            handshakeSeen = false;
            authorizationHeader = null;
        }

        public static boolean isHandshakeSeen() {
            return handshakeSeen;
        }

        public static String getAuthorizationHeader() {
            return authorizationHeader;
        }

        @Override
        public void modifyHandshake(ServerEndpointConfig sec, HandshakeRequest request, HandshakeResponse response) {
            List<String> values = request.getHeaders().get(Constants.AUTHORIZATION_HEADER_NAME);
            if (values != null && !values.isEmpty()) {
                authorizationHeader = values.get(0);
            }
            handshakeSeen = true;
            super.modifyHandshake(sec, request, response);
        }
    }


    /*
     * Records the Authorization header (if any) presented with the request and redirects it to the unprotected end
     * point.
     */
    public static class RedirectServlet extends HttpServlet {

        private static final long serialVersionUID = 1L;

        private static volatile String authorizationHeader = null;

        public static void reset() {
            authorizationHeader = null;
        }

        public static String getAuthorizationHeader() {
            return authorizationHeader;
        }

        @Override
        protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws ServletException, IOException {
            authorizationHeader = req.getHeader(Constants.AUTHORIZATION_HEADER_NAME);
            resp.setStatus(HttpServletResponse.SC_FOUND);
            resp.setHeader(Constants.LOCATION_HEADER_NAME, PATH_TARGET);
        }
    }


    /*
     * Minimal forward proxy that only supports CONNECT. It optionally requires BASIC or DIGEST authentication and
     * records the Proxy-Authorization header (if any) presented with each CONNECT request.
     */
    private static class TesterForwardProxy implements Runnable {

        private static final Pattern PARAMETER =
                Pattern.compile("(\\w+)\\s*=\\s*(?:\"([^\"]*)\"|([^,\\s]*))");

        private final String authScheme;
        private final ServerSocket serverSocket;
        private final List<String> proxyAuthorizationHeaders =
                Collections.synchronizedList(new ArrayList<String>());
        private volatile boolean running = true;

        TesterForwardProxy(String authScheme) throws IOException {
            this.authScheme = authScheme;
            serverSocket = new ServerSocket(0, 50, InetAddress.getLoopbackAddress());
            Thread acceptor = new Thread(this, "TesterForwardProxy-acceptor");
            acceptor.setDaemon(true);
            acceptor.start();
        }


        static String getExpectedBasicAuthorization() {
            return "Basic " +
                    Base64.encodeBase64String((PROXY_USER + ":" + PROXY_PASSWORD).getBytes(StandardCharsets.ISO_8859_1));
        }


        SocketAddress getAddress() {
            return new InetSocketAddress(InetAddress.getLoopbackAddress(), serverSocket.getLocalPort());
        }


        List<String> getProxyAuthorizationHeaders() {
            synchronized (proxyAuthorizationHeaders) {
                return new ArrayList<>(proxyAuthorizationHeaders);
            }
        }


        void close() {
            running = false;
            closeQuietly(serverSocket);
        }


        @Override
        public void run() {
            while (running) {
                final Socket client;
                try {
                    client = serverSocket.accept();
                } catch (IOException ioe) {
                    return;
                }
                Thread handler = new Thread(new Runnable() {
                    @Override
                    public void run() {
                        handle(client);
                    }
                }, "TesterForwardProxy-connection");
                handler.setDaemon(true);
                handler.start();
            }
        }


        private void handle(Socket client) {
            try {
                InputStream clientIn = client.getInputStream();
                OutputStream clientOut = client.getOutputStream();

                List<String> lines = readHeaders(clientIn);
                if (lines.isEmpty()) {
                    closeQuietly(client);
                    return;
                }

                String proxyAuthorization = null;
                for (int i = 1; i < lines.size(); i++) {
                    String line = lines.get(i);
                    int colon = line.indexOf(':');
                    if (colon > 0 && Constants.PROXY_AUTHORIZATION_HEADER_NAME
                            .equalsIgnoreCase(line.substring(0, colon).trim())) {
                        proxyAuthorization = line.substring(colon + 1).trim();
                    }
                }
                proxyAuthorizationHeaders.add(proxyAuthorization);

                String[] requestLine = lines.get(0).split(" ");
                if (requestLine.length != 3 || !"CONNECT".equals(requestLine[0])) {
                    write(clientOut, "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                    closeQuietly(client);
                    return;
                }
                String method = requestLine[0];
                String requestTarget = requestLine[1];

                if (authScheme != null && !isAuthorized(method, requestTarget, proxyAuthorization)) {
                    write(clientOut, "HTTP/1.1 407 Proxy Authentication Required\r\n" +
                            Constants.PROXY_AUTHENTICATE_HEADER_NAME + ": " + getChallenge() + "\r\n" +
                            "Content-Length: 0\r\nConnection: close\r\n\r\n");
                    closeQuietly(client);
                    return;
                }

                int colon = requestTarget.lastIndexOf(':');
                Socket server = new Socket(requestTarget.substring(0, colon),
                        Integer.parseInt(requestTarget.substring(colon + 1)));
                write(clientOut, "HTTP/1.1 200 Connection established\r\n\r\n");

                Thread serverToClient = new Thread(new Pump(server.getInputStream(), clientOut, client, server),
                        "TesterForwardProxy-pump");
                serverToClient.setDaemon(true);
                serverToClient.start();
                new Pump(clientIn, server.getOutputStream(), client, server).run();
            } catch (IOException ioe) {
                closeQuietly(client);
            }
        }


        private String getChallenge() {
            if (BasicAuthenticator.schemeName.equalsIgnoreCase(authScheme)) {
                return "Basic realm=\"" + PROXY_REALM + "\"";
            }
            return "Digest realm=\"" + PROXY_REALM + "\", nonce=\"" + PROXY_NONCE + "\", qop=\"auth\"";
        }


        private boolean isAuthorized(String method, String requestTarget, String proxyAuthorization) {
            if (proxyAuthorization == null) {
                return false;
            }
            if (BasicAuthenticator.schemeName.equalsIgnoreCase(authScheme)) {
                return getExpectedBasicAuthorization().equals(proxyAuthorization);
            }

            if (!proxyAuthorization.regionMatches(true, 0, "Digest ", 0, 7)) {
                return false;
            }
            Map<String,String> parameters = new HashMap<>();
            Matcher m = PARAMETER.matcher(proxyAuthorization.substring(7));
            while (m.find()) {
                parameters.put(m.group(1), m.group(2) != null ? m.group(2) : m.group(3));
            }

            // No opaque value was provided with the challenge so none may be returned
            if (parameters.containsKey("opaque")) {
                return false;
            }
            // The digest must be for the CONNECT request that was challenged
            if (!PROXY_USER.equals(parameters.get("username")) || !PROXY_REALM.equals(parameters.get("realm")) ||
                    !PROXY_NONCE.equals(parameters.get("nonce")) || !requestTarget.equals(parameters.get("uri")) ||
                    !"auth".equals(parameters.get("qop"))) {
                return false;
            }
            String nc = parameters.get("nc");
            String cnonce = parameters.get("cnonce");
            String response = parameters.get("response");
            if (nc == null || cnonce == null || response == null) {
                return false;
            }

            String ha1 = md5Hex(PROXY_USER + ":" + PROXY_REALM + ":" + PROXY_PASSWORD);
            String ha2 = md5Hex(method + ":" + requestTarget);
            String expected = md5Hex(ha1 + ":" + PROXY_NONCE + ":" + nc + ":" + cnonce + ":auth:" + ha2);
            return expected.equals(response);
        }


        private static String md5Hex(String value) {
            try {
                MessageDigest md = MessageDigest.getInstance("MD5");
                return HexUtils.toHexString(md.digest(value.getBytes(StandardCharsets.ISO_8859_1)));
            } catch (NoSuchAlgorithmException e) {
                throw new IllegalStateException(e);
            }
        }


        private static List<String> readHeaders(InputStream is) throws IOException {
            List<String> lines = new ArrayList<>();
            StringBuilder line = new StringBuilder();
            int b;
            while ((b = is.read()) != -1) {
                if (b == '\n') {
                    int len = line.length();
                    if (len > 0 && line.charAt(len - 1) == '\r') {
                        line.setLength(len - 1);
                    }
                    if (line.length() == 0) {
                        return lines;
                    }
                    lines.add(line.toString());
                    line.setLength(0);
                } else {
                    line.append((char) b);
                }
            }
            return lines;
        }


        private static void write(OutputStream os, String s) throws IOException {
            os.write(s.getBytes(StandardCharsets.ISO_8859_1));
            os.flush();
        }


        private static void closeQuietly(Closeable c) {
            try {
                c.close();
            } catch (IOException ioe) {
                // Ignore
            }
        }


        private static class Pump implements Runnable {

            private final InputStream in;
            private final OutputStream out;
            private final Socket socketA;
            private final Socket socketB;

            Pump(InputStream in, OutputStream out, Socket socketA, Socket socketB) {
                this.in = in;
                this.out = out;
                this.socketA = socketA;
                this.socketB = socketB;
            }

            @Override
            public void run() {
                byte[] buf = new byte[8192];
                try {
                    int n;
                    while ((n = in.read(buf)) != -1) {
                        out.write(buf, 0, n);
                        out.flush();
                    }
                } catch (IOException ioe) {
                    // Ignore
                } finally {
                    closeQuietly(socketA);
                    closeQuietly(socketB);
                }
            }
        }
    }
}
