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
package org.apache.log4j.chainsaw;

import java.io.IOException;
import java.io.InputStream;
import java.io.InterruptedIOException;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.io.Serializable;
import java.net.ServerSocket;
import java.net.Socket;
import java.util.HashMap;
import java.util.Map;

import junit.framework.TestCase;

import org.apache.log4j.Level;
import org.apache.log4j.Logger;
import org.apache.log4j.MDC;
import org.apache.log4j.net.NestedCollectionPayloads;
import org.apache.log4j.spi.LoggingEvent;

/**
 * Tests that the chainsaw {@link LoggingReceiver} only deserializes
 * logging events and refuses arbitrary classes sent over the wire
 * (CVE-2022-23307).
 */
public class LoggingReceiverTest extends TestCase {

    /** how long to wait for the receiver to react, in milliseconds **/
    private static final int TIMEOUT = 10000;

    /**
     * Serializable class standing in for a deserialization gadget. It
     * records whether it has ever been deserialized.
     */
    public static class Canary implements Serializable {
        private static final long serialVersionUID = 1L;

        static volatile boolean deserialized = false;

        private void readObject(ObjectInputStream in)
            throws IOException, ClassNotFoundException {
            deserialized = true;
            in.defaultReadObject();
        }
    }

    private MyTableModel model;
    private int port;

    public LoggingReceiverTest(String name) {
        super(name);
    }

    protected void setUp() throws Exception {
        Canary.deserialized = false;
        model = new MyTableModel();
        port = findFreePort();
        final LoggingReceiver receiver = new LoggingReceiver(model, port);
        receiver.start();
    }

    protected void tearDown() {
        MDC.remove("payload");
    }

    /**
     * Sends a non-whitelisted serializable object directly to the
     * receiver: it must be rejected before being instantiated.
     */
    public void testUnauthorizedClassIsNotDeserialized() throws Exception {
        final Socket socket = new Socket("localhost", port);
        try {
            final ObjectOutputStream oos =
                new ObjectOutputStream(socket.getOutputStream());
            oos.writeObject(new Canary());
            oos.flush();

            final boolean closed = waitForServerClose(socket);
            assertFalse("Unauthorized class was deserialized by LoggingReceiver",
                        Canary.deserialized);
            assertTrue("LoggingReceiver did not drop the connection", closed);
        } finally {
            socket.close();
        }
        assertEquals(0, waitForRows(1));
    }

    /**
     * Smuggles a non-whitelisted object inside the MDC of an otherwise
     * valid logging event: it must be rejected as well.
     */
    public void testUnauthorizedClassNestedInEventIsNotDeserialized()
        throws Exception {
        final Logger logger = Logger.getLogger(LoggingReceiverTest.class);
        MDC.put("payload", new Canary());
        final LoggingEvent event = new LoggingEvent(
            LoggingReceiverTest.class.getName(), logger, Level.INFO,
            "nested payload", null);
        event.getMDCCopy();
        MDC.remove("payload");

        final Socket socket = new Socket("localhost", port);
        try {
            final ObjectOutputStream oos =
                new ObjectOutputStream(socket.getOutputStream());
            oos.writeObject(event);
            oos.flush();

            final boolean closed = waitForServerClose(socket);
            assertFalse("Unauthorized class nested in a LoggingEvent was "
                        + "deserialized by LoggingReceiver",
                        Canary.deserialized);
            assertTrue("LoggingReceiver did not drop the connection", closed);
        } finally {
            socket.close();
        }
        assertEquals(0, waitForRows(1));
    }

    /**
     * Regular logging events must still be accepted.
     */
    public void testLoggingEventIsReceived() throws Exception {
        final Logger logger = Logger.getLogger(LoggingReceiverTest.class);
        final LoggingEvent event = new LoggingEvent(
            LoggingReceiverTest.class.getName(), logger, Level.INFO,
            "hello chainsaw", null);

        final Socket socket = new Socket("localhost", port);
        try {
            final ObjectOutputStream oos =
                new ObjectOutputStream(socket.getOutputStream());
            oos.writeObject(event);
            oos.flush();

            assertEquals(1, waitForRows(1));
            final EventDetails details = model.getEventDetails(0);
            assertEquals("hello chainsaw", details.getMessage());
            assertEquals(Level.INFO, details.getPriority());
            assertEquals(LoggingReceiverTest.class.getName(),
                         details.getCategoryName());
        } finally {
            socket.close();
        }
    }

    /**
     * Sends the logback/SerialDOS nested HashSet payload inside the MDC of
     * an otherwise valid logging event (CVE-2023-26464): it must be
     * rejected.
     */
    public void testNestedHashSetsInEventAreRejected() throws Exception {
        assertEventRejected(createEvent("nested sets", "payload",
            NestedCollectionPayloads.nestedHashSets(20)));
    }

    /**
     * Sends nested HashMaps, each mapping many keys to the same child map,
     * inside the MDC of an otherwise valid logging event (CVE-2023-26464):
     * it must be rejected.
     */
    public void testNestedMapFanoutInEventIsRejected() throws Exception {
        assertEventRejected(createEvent("nested maps", "payload",
            NestedCollectionPayloads.hashed(
                NestedCollectionPayloads.fanoutMapChain(false, 3, 33))));
    }

    /**
     * More events with MDC properties than the per-event collection budget
     * must all be accepted on a single connection.
     */
    public void testManyEventsWithPropertiesAreReceived() throws Exception {
        final int count = 40;
        final Socket socket = new Socket("localhost", port);
        try {
            final ObjectOutputStream oos =
                new ObjectOutputStream(socket.getOutputStream());
            for (int i = 0; i < count; i++) {
                oos.writeObject(createEvent("message " + i, "request",
                                            "req-" + i));
            }
            oos.flush();

            assertEquals(count, waitForRows(count));
        } finally {
            socket.close();
        }
    }

    private void assertEventRejected(LoggingEvent event) throws Exception {
        final Socket socket = new Socket("localhost", port);
        try {
            final ObjectOutputStream oos =
                new ObjectOutputStream(socket.getOutputStream());
            oos.writeObject(event);
            oos.flush();

            assertTrue("LoggingReceiver did not drop the connection",
                       waitForServerClose(socket));
        } finally {
            socket.close();
        }
        assertEquals(0, waitForRows(1));
    }

    private static LoggingEvent createEvent(String message, String key,
                                            Object value) {
        final Map properties = new HashMap();
        properties.put(key, value);
        return new LoggingEvent(LoggingReceiverTest.class.getName(),
            Logger.getLogger(LoggingReceiverTest.class),
            System.currentTimeMillis(), Level.INFO, message, "main", null,
            null, null, properties);
    }

    private static int findFreePort() throws IOException {
        final ServerSocket ss = new ServerSocket(0);
        try {
            return ss.getLocalPort();
        } finally {
            ss.close();
        }
    }

    /**
     * Waits until the receiver closes its end of the connection.
     *
     * @return true if the connection was closed, false on timeout
     */
    private static boolean waitForServerClose(Socket socket)
        throws IOException {
        socket.setSoTimeout(TIMEOUT);
        final InputStream in = socket.getInputStream();
        try {
            return in.read() == -1;
        } catch (InterruptedIOException e) {
            return false;
        } catch (IOException e) {
            // connection reset by the receiver
            return true;
        }
    }

    /**
     * Waits until the model shows the expected number of rows, or the
     * timeout expires.
     *
     * @return the number of rows in the model
     */
    private int waitForRows(int expected) throws InterruptedException {
        // the model publishes pending events about once per second
        final long end = System.currentTimeMillis() + 3000;
        while (model.getRowCount() < expected
               && System.currentTimeMillis() < end) {
            Thread.sleep(100);
        }
        return model.getRowCount();
    }
}
