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

import java.util.HashMap;
import java.util.HashSet;
import java.util.Hashtable;
import java.util.Map;
import java.util.Set;

/**
 * Builds the nested collection payloads of CVE-2023-26464: object graphs
 * that are small on the wire but whose hashCode(), computed while a
 * hash-based collection is being deserialized, visits an exponential
 * number of nested collections.
 *
 * <p>The sizes used by the tests keep the hashing work small enough for a
 * vulnerable build to finish deserializing the payload (so that the test
 * fails instead of hanging), while still exceeding the limits enforced by
 * {@link HardenedObjectInputStream}.</p>
 */
public final class NestedCollectionPayloads {

    private NestedCollectionPayloads() {
    }

    /**
     * Nested HashSets forming a DAG in which every level holds the two sets
     * of the next level (the logback/SerialDOS payload). Hashing the root
     * visits about 2^depth sets.
     */
    public static Set nestedHashSets(int depth) {
        Set root = new HashSet();
        Set s1 = root;
        Set s2 = new HashSet();
        for (int i = 0; i < depth; i++) {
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
        return root;
    }

    /**
     * Chain of <code>depth + 1</code> maps in which every map holds
     * <code>fanout</code> distinct keys all mapped to the same next-level
     * map. Only a handful of collections are sent, but hashing the top map
     * visits fanout^depth nested maps.
     *
     * @param hashtable build Hashtables instead of HashMaps
     */
    public static Map fanoutMapChain(boolean hashtable, int depth, int fanout) {
        Map child = newMap(hashtable);
        child.put("leaf", "value");
        for (int level = 0; level < depth; level++) {
            Map parent = newMap(hashtable);
            for (int i = 0; i < fanout; i++) {
                parent.put("key" + i, child);
            }
            child = parent;
        }
        return child;
    }

    /**
     * Wraps <code>nested</code> in a HashSet, so that its hashCode() is
     * computed when the set is deserialized.
     */
    public static Set hashed(Object nested) {
        Set set = new HashSet();
        set.add(nested);
        return set;
    }

    private static Map newMap(boolean hashtable) {
        if (hashtable) {
            return new Hashtable();
        }
        return new HashMap();
    }
}
