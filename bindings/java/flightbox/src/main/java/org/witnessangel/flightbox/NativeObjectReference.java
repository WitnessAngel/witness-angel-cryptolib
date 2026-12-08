// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package org.witnessangel.flightbox;

import java.lang.ref.PhantomReference;
import java.lang.ref.Reference;
import java.lang.ref.ReferenceQueue;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;

/**
 * The handle of a native profile or encryptor, released exactly once: by {@code close()}, or after the garbage
 * collector has reclaimed the Java object owning it, at the next creation of a profile or encryptor (design D10).
 *
 * <p>{@code java.lang.ref.Cleaner} is API level 33 on Android, and the wrapper starts no thread: each creation
 * therefore first releases the handles whose owners have been collected, through a static {@link ReferenceQueue}.
 */
final class NativeObjectReference extends PhantomReference<Object> {
    /** The kind of a native object, which says how to release it. */
    enum Kind {
        PROFILE,
        ENCRYPTOR
    }

    private static final ReferenceQueue<Object> COLLECTED_OWNERS = new ReferenceQueue<>();
    // The references themselves must stay reachable until their owners are collected
    private static final Set<NativeObjectReference> LIVE_REFERENCES = ConcurrentHashMap.newKeySet();

    private final AtomicLong handle;
    private final Kind kind;

    private NativeObjectReference(Object owner, long handle, Kind kind) {
        super(owner, COLLECTED_OWNERS);
        this.handle = new AtomicLong(handle);
        this.kind = kind;
    }

    /** Track the handle of a new native object owned by {@code owner}. */
    static NativeObjectReference track(Object owner, long handle, Kind kind) {
        NativeObjectReference reference = new NativeObjectReference(owner, handle, kind);
        LIVE_REFERENCES.add(reference);
        return reference;
    }

    /** Release the native objects whose owners have been collected; called before each creation. */
    static void releaseCollectedObjects() {
        Reference<?> reference;
        while ((reference = COLLECTED_OWNERS.poll()) != null) {
            ((NativeObjectReference) reference).release();
        }
    }

    /** The handle, 0 once released. */
    long handle() {
        return handle.get();
    }

    /** Release the native object, once whatever the number of calls. */
    void release() {
        long released = handle.getAndSet(0);
        LIVE_REFERENCES.remove(this);
        if (released == 0) {
            return;
        }
        if (kind == Kind.PROFILE) {
            NativeBridge.releaseProfile(released);
        } else {
            NativeBridge.releaseEncryptor(released);
        }
    }
}
