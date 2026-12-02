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
import java.io.InvalidClassException;
import java.io.InvalidObjectException;
import java.io.ObjectInputStream;
import java.io.ObjectStreamClass;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Iterator;
import java.util.List;
import java.util.Map;

/**
 * HardenedObjectInputStream restricts the set of classes that can be
 * deserialized to a set of explicitly whitelisted classes. This prevents
 * certain type of attacks from being successful.
 * 
 * <p>
 * It is assumed that classes in the "java.lang" and "java.util" packages are
 * always authorized.
 * </p>
 * 
 * @author Ceki G&uuml;lc&uuml;
 * @since 1.2.18
 * 
 *        === Copied from the logback project with permission ==
 */
public class HardenedObjectInputStream extends ObjectInputStream {

	static final String ARRAY_CLASS_PREFIX = "[L";
	final List whitelistedClassNames;
	final static String[] JAVA_PACKAGES = new String[] { "java.lang", "java.util", ARRAY_CLASS_PREFIX + "java.lang" };

	/**
	 * Maximum number of Map/Collection instances allowed during deserialization
	 * of a single object graph. This mitigates CVE-2023-26464 where deeply
	 * nested hash-based collections cause exponential hashCode() computation.
	 *
	 * The same limit applies to the collections nested in any single
	 * collection, counting a shared collection once per reference: that is
	 * the number of nested hashCode() calls made when the collection is added
	 * to a hash-based collection, which a few shared collections referenced
	 * many times would otherwise make exponential.
	 * A normal LoggingEvent has 1-2 collections (MDC Hashtable, properties).
	 */
	static final int MAX_COLLECTION_COUNT = 32;

	private int collectionCount = 0;

	public HardenedObjectInputStream(InputStream in, String[] whilelist) throws IOException {
		super(in);
		enableResolveObject(true);

		this.whitelistedClassNames = new ArrayList();
		if (whilelist != null) {
			for (int i = 0; i < whilelist.length; i++) {
				this.whitelistedClassNames.add(whilelist[i]);
			}
		}
	}

	public HardenedObjectInputStream(InputStream in, List whitelist) throws IOException {
		super(in);
		enableResolveObject(true);

		this.whitelistedClassNames = new ArrayList();
		this.whitelistedClassNames.addAll(whitelist);
	}

	protected Class resolveClass(ObjectStreamClass anObjectStreamClass) throws IOException, ClassNotFoundException {

		String incomingClassName = anObjectStreamClass.getName();

		if (!isWhitelisted(incomingClassName)) {
			throw new InvalidClassException("Unauthorized deserialization attempt", incomingClassName);
		}

		return super.resolveClass(anObjectStreamClass);
	}

	private boolean isWhitelisted(String incomingClassName) {
		for (int i = 0; i < JAVA_PACKAGES.length; i++) {
			if (incomingClassName.startsWith(JAVA_PACKAGES[i]))
				return true;
		}
		for (int i = 0; i < whitelistedClassNames.size(); i++) {
			String whiteListed = (String) whitelistedClassNames.get(i);
			if (incomingClassName.equals(whiteListed))
				return true;
		}
		return false;
	}

	/**
	 * Reads an object from the stream, resetting the collection counter
	 * so that each top-level readObject call gets its own budget.
	 * Callers should use this instead of {@link #readObject()} directly
	 * when reading multiple objects from the same stream.
	 */
	public Object readAdaptedObject() throws IOException, ClassNotFoundException {
		collectionCount = 0;
		return readObject();
	}

	/**
	 * Counts Map and Collection instances during deserialization to prevent
	 * CVE-2023-26464: deeply nested hash-based collections cause exponential
	 * hashCode() computation during deserialization.
	 */
	protected Object resolveObject(Object obj) throws IOException {
		if (isCollection(obj)) {
			collectionCount++;
			if (collectionCount > MAX_COLLECTION_COUNT) {
				throw new InvalidObjectException(
					"Exceeded maximum number of collection objects during deserialization: "
					+ MAX_COLLECTION_COUNT
					+ ". Possible CVE-2023-26464 attack via nested collections.");
			}
			checkNestedCollections(obj);
		}
		return super.resolveObject(obj);
	}

	/**
	 * Map entries (such as java.util.AbstractMap$SimpleEntry) hash their key
	 * and value just like maps do, so they are treated as collections.
	 */
	private static boolean isCollection(Object obj) {
		return obj instanceof Map || obj instanceof Collection || obj instanceof Map.Entry;
	}

	/**
	 * Rejects a freshly deserialized collection whose hashCode() would visit
	 * more than {@link #MAX_COLLECTION_COUNT} nested collections. This runs
	 * before the collection is returned to the enclosing object, hence before
	 * any hash-based collection computes its hashCode().
	 */
	private static void checkNestedCollections(Object collection) throws InvalidObjectException {
		int[] budget = new int[] { MAX_COLLECTION_COUNT };
		try {
			visitNestedCollections(collection, new ArrayList(), budget);
		} catch (RuntimeException e) {
			// only a collection that is still being deserialized, i.e. part of
			// a reference cycle, can fail to be iterated
			throw new InvalidObjectException(
				"Unable to inspect nested collection objects during deserialization: " + e);
		}
	}

	private static void visitNestedCollections(Object collection, List path, int[] budget)
			throws InvalidObjectException {
		if (--budget[0] < 0) {
			throw new InvalidObjectException(
				"Exceeded maximum number of nested collection objects during deserialization: "
				+ MAX_COLLECTION_COUNT
				+ ". Possible CVE-2023-26464 attack via nested collections.");
		}
		path.add(collection);
		if (collection instanceof Map) {
			Iterator entries = ((Map) collection).entrySet().iterator();
			while (entries.hasNext()) {
				Map.Entry entry = (Map.Entry) entries.next();
				visitNestedChild(entry.getKey(), path, budget);
				visitNestedChild(entry.getValue(), path, budget);
			}
		} else if (collection instanceof Map.Entry) {
			Map.Entry entry = (Map.Entry) collection;
			visitNestedChild(entry.getKey(), path, budget);
			visitNestedChild(entry.getValue(), path, budget);
		} else {
			Iterator elements = ((Collection) collection).iterator();
			while (elements.hasNext()) {
				visitNestedChild(elements.next(), path, budget);
			}
		}
		path.remove(path.size() - 1);
	}

	private static void visitNestedChild(Object child, List path, int[] budget)
			throws InvalidObjectException {
		if (!isCollection(child)) {
			return;
		}
		// a reference cycle does not multiply the hashing work; compare by
		// identity, since equals() could itself trigger the nested hashing
		for (int i = 0; i < path.size(); i++) {
			if (path.get(i) == child) {
				return;
			}
		}
		visitNestedCollections(child, path, budget);
	}

	protected void addToWhitelist(List additionalAuthorizedClasses) {
		whitelistedClassNames.addAll(additionalAuthorizedClasses);
	}
}