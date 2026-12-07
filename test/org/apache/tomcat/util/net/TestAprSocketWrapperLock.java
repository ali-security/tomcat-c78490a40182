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
package org.apache.tomcat.util.net;

import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.concurrent.locks.Lock;

import org.junit.Assert;
import org.junit.Test;

import org.apache.tomcat.util.net.AprEndpoint.AprSocketWrapper;

/*
 * Closing an APR socket wrapper while another thread is using the native
 * socket to populate the remote/local address/host/port could trigger a JVM
 * crash (CVE-2025-52434). These tests use a wrapper that never calls into the
 * native library so they run with or without tomcat-native being available.
 */
public class TestAprSocketWrapperLock {

    private static final long BLOCKED_WAIT_MS = 500;
    private static final long WAIT_MS = 10000;


    @Test
    public void testCloseWaitsForPopulateRemoteAddr() throws Exception {
        doTestCloseWaitsForPopulate(new Populator() {
            @Override
            public void populate(AprSocketWrapper wrapper) {
                wrapper.getRemoteAddr();
            }
        });
    }


    @Test
    public void testCloseWaitsForPopulateRemoteHost() throws Exception {
        doTestCloseWaitsForPopulate(new Populator() {
            @Override
            public void populate(AprSocketWrapper wrapper) {
                wrapper.getRemoteHost();
            }
        });
    }


    @Test
    public void testCloseWaitsForPopulateRemotePort() throws Exception {
        doTestCloseWaitsForPopulate(new Populator() {
            @Override
            public void populate(AprSocketWrapper wrapper) {
                wrapper.getRemotePort();
            }
        });
    }


    @Test
    public void testCloseWaitsForPopulateLocalName() throws Exception {
        doTestCloseWaitsForPopulate(new Populator() {
            @Override
            public void populate(AprSocketWrapper wrapper) {
                wrapper.getLocalName();
            }
        });
    }


    @Test
    public void testCloseWaitsForPopulateLocalAddr() throws Exception {
        doTestCloseWaitsForPopulate(new Populator() {
            @Override
            public void populate(AprSocketWrapper wrapper) {
                wrapper.getLocalAddr();
            }
        });
    }


    @Test
    public void testCloseWaitsForPopulateLocalPort() throws Exception {
        doTestCloseWaitsForPopulate(new Populator() {
            @Override
            public void populate(AprSocketWrapper wrapper) {
                wrapper.getLocalPort();
            }
        });
    }


    @Test
    public void testCloseWaitsForSocketLock() throws Exception {
        final TesterAprSocketWrapper wrapper = new TesterAprSocketWrapper();

        Thread closeThread = new Thread() {
            @Override
            public void run() {
                wrapper.close();
            }
        };

        boolean closedWhileLocked;
        Lock lock = wrapper.getLock();
        lock.lock();
        try {
            closeThread.start();
            closedWhileLocked = wrapper.doCloseCalled.await(BLOCKED_WAIT_MS, TimeUnit.MILLISECONDS);
        } finally {
            lock.unlock();
        }
        closeThread.join(WAIT_MS);

        Assert.assertFalse("close() did not wait for the socket lock", closedWhileLocked);
        Assert.assertFalse(closeThread.isAlive());
        Assert.assertTrue(wrapper.isClosed());
        Assert.assertEquals(0, wrapper.doCloseCalled.getCount());
    }


    @Test
    public void testPopulateAfterCloseDoesNotUseSocket() {
        TesterAprSocketWrapper wrapper = new TesterAprSocketWrapper();
        wrapper.close();
        Assert.assertTrue(wrapper.isClosed());

        wrapper.trackSocketAccess.set(true);
        Assert.assertNull(wrapper.getRemoteAddr());
        Assert.assertNull(wrapper.getRemoteHost());
        Assert.assertEquals(-1, wrapper.getRemotePort());
        Assert.assertNull(wrapper.getLocalName());
        Assert.assertNull(wrapper.getLocalAddr());
        Assert.assertEquals(-1, wrapper.getLocalPort());

        Assert.assertEquals(0, wrapper.socketAccessCount.get());
    }


    private void doTestCloseWaitsForPopulate(final Populator populator) throws Exception {
        final TesterAprSocketWrapper wrapper = new TesterAprSocketWrapper();
        wrapper.simulateNativeCall.set(true);

        final AtomicReference<Throwable> failure = new AtomicReference<>();
        Thread populateThread = new Thread() {
            @Override
            public void run() {
                try {
                    populator.populate(wrapper);
                } catch (Throwable t) {
                    failure.set(t);
                }
            }
        };
        populateThread.start();

        // Wait until the populate thread is (in theory) using the native socket
        Assert.assertTrue(wrapper.nativeCallStarted.await(WAIT_MS, TimeUnit.MILLISECONDS));

        Thread closeThread = new Thread() {
            @Override
            public void run() {
                wrapper.close();
            }
        };
        closeThread.start();

        // close() must not complete while the native socket is in use
        boolean closedEarly = wrapper.doCloseCalled.await(BLOCKED_WAIT_MS, TimeUnit.MILLISECONDS);

        wrapper.nativeCallRelease.countDown();
        populateThread.join(WAIT_MS);
        closeThread.join(WAIT_MS);

        Assert.assertNull(failure.get());
        Assert.assertFalse("close() completed while the native socket was in use", closedEarly);
        Assert.assertFalse("Socket closed during native call", wrapper.closedDuringNativeCall);
        Assert.assertFalse(populateThread.isAlive());
        Assert.assertFalse(closeThread.isAlive());
        Assert.assertTrue(wrapper.isClosed());
        Assert.assertEquals(0, wrapper.doCloseCalled.getCount());
    }


    private interface Populator {
        void populate(AprSocketWrapper wrapper);
    }


    private static class TesterAprSocketWrapper extends AprSocketWrapper {

        // The next call to getSocket() simulates a native call that is in
        // progress until nativeCallRelease is counted down
        private final AtomicBoolean simulateNativeCall = new AtomicBoolean(false);
        private final CountDownLatch nativeCallStarted = new CountDownLatch(1);
        private final CountDownLatch nativeCallRelease = new CountDownLatch(1);
        private volatile boolean nativeCallInProgress = false;
        private volatile boolean closedDuringNativeCall = false;

        private final CountDownLatch doCloseCalled = new CountDownLatch(1);

        private final AtomicBoolean trackSocketAccess = new AtomicBoolean(false);
        private final AtomicInteger socketAccessCount = new AtomicInteger();

        TesterAprSocketWrapper() {
            super(Long.valueOf(1), new AprEndpoint());
        }

        @Override
        public Long getSocket() {
            if (trackSocketAccess.get()) {
                socketAccessCount.incrementAndGet();
                // Never let the native library see the dummy socket
                throw new IllegalStateException("Socket used after close");
            }
            if (simulateNativeCall.compareAndSet(true, false)) {
                nativeCallInProgress = true;
                nativeCallStarted.countDown();
                try {
                    nativeCallRelease.await(WAIT_MS, TimeUnit.MILLISECONDS);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
                nativeCallInProgress = false;
                // Never let the native library see the dummy socket
                throw new IllegalStateException("Simulated native call");
            }
            return super.getSocket();
        }

        @Override
        protected void doClose() {
            // Don't free anything. Just record if the close happened while the
            // native socket was in use.
            if (nativeCallInProgress) {
                closedDuringNativeCall = true;
            }
            doCloseCalled.countDown();
        }
    }
}
