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
package org.apache.log4j.net;

import java.io.IOException;
import java.io.InputStream;
import java.io.InterruptedIOException;
import java.io.ObjectOutputStream;
import java.net.ServerSocket;
import java.net.Socket;
import java.util.HashMap;
import java.util.Map;

import junit.framework.TestCase;

import org.apache.log4j.Hierarchy;
import org.apache.log4j.Level;
import org.apache.log4j.Logger;
import org.apache.log4j.VectorAppender;
import org.apache.log4j.spi.LoggingEvent;
import org.apache.log4j.spi.RootLogger;

/**
 * Tests that {@link SocketNode} refuses logging events carrying deeply
 * nested collections (CVE-2023-26464) while still accepting any number of
 * regular events on the same connection.
 */
public class SocketNodeTest extends TestCase {

    /** how long to wait for the socket node to react, in milliseconds **/
    private static final int TIMEOUT = 10000;

    /** more events than the per-event collection budget **/
    private static final int EVENT_COUNT =
        HardenedObjectInputStream.MAX_COLLECTION_COUNT + 8;

    private ServerSocket serverSocket;
    private Socket client;
    private ObjectOutputStream oos;
    private VectorAppender appender;
    private Thread nodeThread;

    public SocketNodeTest(String name) {
        super(name);
    }

    protected void setUp() throws Exception {
        final Hierarchy hierarchy = new Hierarchy(new RootLogger(Level.ALL));
        appender = new VectorAppender();
        hierarchy.getRootLogger().addAppender(appender);

        serverSocket = new ServerSocket(0);
        client = new Socket("localhost", serverSocket.getLocalPort());
        oos = new ObjectOutputStream(client.getOutputStream());
        // SocketNode reads the stream header in its constructor
        oos.flush();
        final Socket accepted = serverSocket.accept();
        nodeThread = new Thread(new SocketNode(accepted, hierarchy));
        nodeThread.setDaemon(true);
        nodeThread.start();
    }

    protected void tearDown() throws Exception {
        client.close();
        serverSocket.close();
        nodeThread.join(TIMEOUT);
    }

    /**
     * Sends the logback/SerialDOS nested HashSet payload inside the MDC of
     * an otherwise valid logging event.
     */
    public void testNestedHashSetsInEventAreRejected() throws Exception {
        assertEventRejected(createEvent("nested sets",
            "payload", NestedCollectionPayloads.nestedHashSets(20)));
    }

    /**
     * Sends nested HashMaps, each mapping many keys to the same child map,
     * inside the MDC of an otherwise valid logging event.
     */
    public void testNestedMapFanoutInEventIsRejected() throws Exception {
        assertEventRejected(createEvent("nested maps",
            "payload", NestedCollectionPayloads.hashed(
                NestedCollectionPayloads.fanoutMapChain(false, 3, 33))));
    }

    /**
     * Every event read from the connection gets its own collection budget,
     * so more events with MDC properties than that budget are all logged.
     */
    public void testManyEventsWithPropertiesAreReceived() throws Exception {
        for (int i = 0; i < EVENT_COUNT; i++) {
            oos.writeObject(createEvent("message " + i, "request", "req-" + i));
        }
        oos.flush();

        assertEquals(EVENT_COUNT, waitForEvents(EVENT_COUNT));
        final LoggingEvent last =
            (LoggingEvent) appender.getVector().elementAt(EVENT_COUNT - 1);
        assertEquals("message " + (EVENT_COUNT - 1), last.getRenderedMessage());
        assertEquals("req-" + (EVENT_COUNT - 1), last.getMDC("request"));
    }

    private void assertEventRejected(LoggingEvent event) throws IOException {
        oos.writeObject(event);
        oos.flush();
        assertTrue("SocketNode did not drop the connection", waitForServerClose());
        assertEquals(0, appender.getVector().size());
    }

    private static LoggingEvent createEvent(String message, String key,
                                            Object value) {
        final Map properties = new HashMap();
        properties.put(key, value);
        return new LoggingEvent(SocketNodeTest.class.getName(),
            Logger.getLogger(SocketNodeTest.class), System.currentTimeMillis(),
            Level.INFO, message, "main", null, null, null, properties);
    }

    /**
     * Waits until the socket node closes its end of the connection.
     *
     * @return true if the connection was closed, false on timeout
     */
    private boolean waitForServerClose() throws IOException {
        client.setSoTimeout(TIMEOUT);
        final InputStream in = client.getInputStream();
        try {
            return in.read() == -1;
        } catch (InterruptedIOException e) {
            return false;
        } catch (IOException e) {
            // connection reset by the socket node
            return true;
        }
    }

    /**
     * Waits until the appender received the expected number of events, or
     * the timeout expires.
     *
     * @return the number of events received
     */
    private int waitForEvents(int expected) throws InterruptedException {
        // VectorAppender sleeps 100ms per event
        final long end = System.currentTimeMillis() + expected * 100L + TIMEOUT;
        while (appender.getVector().size() < expected
               && System.currentTimeMillis() < end) {
            Thread.sleep(100);
        }
        return appender.getVector().size();
    }
}
