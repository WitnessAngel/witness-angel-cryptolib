// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package encoding

// SecretBuffer is a byte buffer for secrets (serialized symkeys, shards and key structs): it never grows in place,
// a growth allocating a new block, copying the content and clearing the old block before dropping it, so that no
// unwiped copy is left behind by a reallocation (design D13). Wipe clears it.
type SecretBuffer struct {
	data []byte
}

// NewSecretBuffer returns an empty buffer with the given initial capacity.
func NewSecretBuffer(capacity int) *SecretBuffer {
	return &SecretBuffer{data: make([]byte, 0, capacity)}
}

// Bytes returns the content, which stays owned by the buffer.
func (buffer *SecretBuffer) Bytes() []byte {
	return buffer.data
}

// Len returns the length of the content.
func (buffer *SecretBuffer) Len() int {
	return len(buffer.data)
}

// Write appends p; it never fails.
func (buffer *SecretBuffer) Write(p []byte) (int, error) {
	needed := len(buffer.data) + len(p)
	if needed > cap(buffer.data) {
		newCapacity := max(needed, 2*cap(buffer.data), 64)
		newData := make([]byte, len(buffer.data), newCapacity)
		copy(newData, buffer.data)
		clear(buffer.data[:cap(buffer.data)])
		buffer.data = newData
	}
	buffer.data = append(buffer.data, p...)
	return len(p), nil
}

// Wipe clears the whole block and empties the buffer, keeping the block for reuse.
func (buffer *SecretBuffer) Wipe() {
	if buffer == nil {
		return
	}
	clear(buffer.data[:cap(buffer.data)])
	buffer.data = buffer.data[:0]
}

// capacityBlock returns the whole block, for white-box tests.
func (buffer *SecretBuffer) capacityBlock() []byte {
	return buffer.data[:cap(buffer.data)]
}
