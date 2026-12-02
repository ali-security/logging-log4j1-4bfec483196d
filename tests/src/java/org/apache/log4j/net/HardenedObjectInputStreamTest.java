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

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InvalidObjectException;
import java.io.ObjectOutputStream;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.Hashtable;
import java.util.List;
import java.util.Set;

import junit.framework.TestCase;

/**
 * Tests for {@link HardenedObjectInputStream} collection count limiting
 * that mitigates CVE-2023-26464.
 *
 * CVE-2023-26464: Deeply nested hash-based collection structures cause
 * exponential hashCode() computation during deserialization, leading
 * to Denial of Service. The fix limits the total number of Map/Collection
 * instances that can be deserialized in a single object graph.
 */
public class HardenedObjectInputStreamTest extends TestCase {

    private byte[] serialize(Object obj) throws IOException {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        ObjectOutputStream oos = new ObjectOutputStream(bos);
        oos.writeObject(obj);
        oos.close();
        return bos.toByteArray();
    }

    /**
     * CVE-2023-26464: The exact attack payload from the logback advisory.
     * Deeply nested HashSet structures that cause exponential hashCode()
     * computation. The collection count limit must reject this before
     * the computation becomes dangerous.
     */
    public void testDeeplyNestedHashSetRejected() throws Exception {
        // Build the CVE-2023-26464 attack payload: deeply nested HashSets
        // that form a DAG causing O(2^N) hashCode() computation
        Set root = new HashSet();
        Set s1 = root;
        Set s2 = new HashSet();
        for (int i = 0; i < 100; i++) {
            Set t1 = new HashSet();
            Set t2 = new HashSet();
            t1.add("foo");
            s1.add(t1);
            s1.add(t2);
            s2.add(t1);
            s2.add(t2);
            s1 = t1;
            s2 = t2;
        }
        byte[] serialized = serialize(root);

        ByteArrayInputStream bis = new ByteArrayInputStream(serialized);
        String[] whitelist = new String[0];
        HardenedObjectInputStream hois = new HardenedObjectInputStream(bis, whitelist);

        try {
            hois.readObject();
            fail("Deeply nested HashSet should be rejected due to collection count limit");
        } catch (InvalidObjectException e) {
            // Our resolveObject-based collection count limit caught it (pre-JDK 9)
            assertTrue("Should mention collection limit",
                    e.getMessage().indexOf("collection") >= 0);
        } catch (java.io.InvalidClassException e) {
            // On JDK 9+, the built-in ObjectInputFilter may reject it first
            // with "filter status: REJECTED". Either way, the attack is blocked.
        } finally {
            hois.close();
        }
    }

    /**
     * A moderate number of nested collections (within the limit) should
     * still be allowed. This tests that normal LoggingEvent-like payloads
     * with a few Hashtables work fine.
     */
    public void testModerateCollectionsAllowed() throws Exception {
        // Simulate a LoggingEvent with MDC (Hashtable) containing a few entries
        Hashtable mdc = new Hashtable();
        mdc.put("user", "alice");
        mdc.put("session", "abc123");
        mdc.put("requestId", "req-456");
        byte[] serialized = serialize(mdc);

        ByteArrayInputStream bis = new ByteArrayInputStream(serialized);
        String[] whitelist = new String[0];
        HardenedObjectInputStream hois = new HardenedObjectInputStream(bis, whitelist);

        Object result = hois.readObject();
        assertTrue(result instanceof Hashtable);
        assertEquals("alice", ((Hashtable) result).get("user"));
        hois.close();
    }

    /**
     * Simple non-collection objects should work unaffected.
     */
    public void testStringAllowed() throws Exception {
        byte[] serialized = serialize("hello world");

        ByteArrayInputStream bis = new ByteArrayInputStream(serialized);
        String[] whitelist = new String[0];
        HardenedObjectInputStream hois = new HardenedObjectInputStream(bis, whitelist);

        assertEquals("hello world", hois.readObject());
        hois.close();
    }

    /**
     * CVE-2023-26464 with nested HashMaps: every map holds many keys that
     * all point to the same child map. Only a few distinct collections are
     * sent, but hashing the outer map visits fanout^depth nested maps.
     */
    public void testNestedHashMapFanoutRejected() throws Exception {
        Set root = NestedCollectionPayloads.hashed(
                NestedCollectionPayloads.fanoutMapChain(false, 3, 33));
        assertNestedCollectionsRejected(serialize(root));
    }

    /**
     * CVE-2023-26464 with nested Hashtables, the collection type used by
     * the MDC of a LoggingEvent.
     */
    public void testNestedHashtableFanoutRejected() throws Exception {
        Hashtable root = new Hashtable();
        root.put(NestedCollectionPayloads.fanoutMapChain(true, 3, 33), "value");
        assertNestedCollectionsRejected(serialize(root));
    }

    /**
     * CVE-2023-26464 with nested map entries: java.util.AbstractMap$SimpleEntry
     * hashes both its key and its value, so a chain of entries whose key and
     * value are the same nested entry doubles the hashing work per level.
     */
    public void testNestedMapEntryChainRejected() throws Exception {
        Class entryClass;
        try {
            entryClass = Class.forName("java.util.AbstractMap$SimpleEntry");
        } catch (ClassNotFoundException e) {
            // no such serializable entry before Java 6
            return;
        }
        java.lang.reflect.Constructor constructor = entryClass.getConstructor(
                new Class[] { Object.class, Object.class });
        Object entry = constructor.newInstance(new Object[] { "leaf", "value" });
        for (int i = 0; i < 20; i++) {
            entry = constructor.newInstance(new Object[] { entry, entry });
        }
        assertNestedCollectionsRejected(serialize(NestedCollectionPayloads.hashed(entry)));
    }

    /**
     * Collections nested as a tree within the limit are still accepted.
     */
    public void testNestedCollectionsWithinLimitAllowed() throws Exception {
        Hashtable mdc = new Hashtable();
        for (int i = 0; i < 3; i++) {
            List list = new ArrayList();
            Hashtable inner = new Hashtable();
            inner.put("index", "" + i);
            list.add(inner);
            mdc.put("list" + i, list);
        }
        HardenedObjectInputStream hois = new HardenedObjectInputStream(
                new ByteArrayInputStream(serialize(mdc)), new String[0]);
        assertEquals(mdc, hois.readAdaptedObject());
        hois.close();
    }

    /**
     * Each object read with readAdaptedObject() gets its own collection
     * budget, so a long-lived stream can carry any number of objects that
     * each hold a few collections.
     */
    public void testCollectionBudgetIsResetForEachAdaptedRead() throws Exception {
        int count = HardenedObjectInputStream.MAX_COLLECTION_COUNT * 2;
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        ObjectOutputStream oos = new ObjectOutputStream(bos);
        for (int i = 0; i < count; i++) {
            Hashtable mdc = new Hashtable();
            mdc.put("request", "req-" + i);
            oos.writeObject(mdc);
        }
        oos.close();

        HardenedObjectInputStream hois = new HardenedObjectInputStream(
                new ByteArrayInputStream(bos.toByteArray()), new String[0]);
        for (int i = 0; i < count; i++) {
            Hashtable mdc = (Hashtable) hois.readAdaptedObject();
            assertEquals("req-" + i, mdc.get("request"));
        }
        hois.close();
    }

    /**
     * A collection shared by consecutive objects of the same stream (for
     * example a list kept in the MDC) is only sent once and referenced
     * afterwards; the later objects are still accepted.
     */
    public void testCollectionSharedAcrossAdaptedReadsAllowed() throws Exception {
        List shared = new ArrayList();
        shared.add("a");
        shared.add("b");
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        ObjectOutputStream oos = new ObjectOutputStream(bos);
        for (int i = 0; i < 3; i++) {
            Hashtable mdc = new Hashtable();
            mdc.put("list", shared);
            oos.writeObject(mdc);
        }
        oos.close();

        HardenedObjectInputStream hois = new HardenedObjectInputStream(
                new ByteArrayInputStream(bos.toByteArray()), new String[0]);
        for (int i = 0; i < 3; i++) {
            Hashtable mdc = (Hashtable) hois.readAdaptedObject();
            assertEquals(shared, mdc.get("list"));
        }
        hois.close();
    }

    private static void assertNestedCollectionsRejected(byte[] serialized)
            throws Exception {
        HardenedObjectInputStream hois = new HardenedObjectInputStream(
                new ByteArrayInputStream(serialized), new String[0]);
        try {
            hois.readAdaptedObject();
            fail("Nested collections should be rejected");
        } catch (InvalidObjectException e) {
            assertTrue("Should mention collection limit",
                    e.getMessage().indexOf("collection") >= 0);
        } finally {
            hois.close();
        }
    }
}
