// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

// Helpers of the runtime-neutral tests: no Node.js-only API, so that Node.js, the browsers, Deno and Bun run them.

import goldenCases from "../../../golden_parity_cases/cases.json" with { type: "json" };
import profileSamples from "../../../../reimplementations/rust/test_vectors/device_profile_samples.json" with { type: "json" };
import testProfiles from "../fixtures/test_profiles.json" with { type: "json" };
import { expect } from "vitest";
import {
    CryptainerEncryptor,
    DeviceProfile,
    FlightboxError,
    FlightboxUuid,
    type EncryptorOptions,
    type FinishedCryptainer,
    type FlightboxErrorKind,
    type MetadataMap,
} from "#flightbox-test-build";

export interface GoldenCase {
    name: string;
    profile_cbor_base64: string;
    payload_base64: string;
    chunk_sizes: number[];
    metadata_cbor_base64: string | null;
    metadata_name: string | null;
    document_format: "json" | "cbor";
    offloaded: boolean;
    seed: number;
    start_time: number;
    cryptainer_base64: string;
    payload_ciphertext_base64: string;
    /** The expected flightbox file, in hex, for the flightbox file cases (also offloaded WA-CBOR cases); else null. */
    flightbox_file_hex: string | null;
}

export const GOLDEN_CASES = goldenCases as GoldenCase[];

export function decodeBase64(text: string): Uint8Array {
    const binary = atob(text);
    const bytes = new Uint8Array(binary.length);
    for (let index = 0; index < binary.length; index++) {
        bytes[index] = binary.charCodeAt(index);
    }
    return bytes;
}

export function decodeHex(text: string): Uint8Array {
    const bytes = new Uint8Array(text.length / 2);
    for (let index = 0; index < bytes.length; index++) {
        bytes[index] = Number.parseInt(text.slice(2 * index, 2 * index + 2), 16);
    }
    return bytes;
}

export function concatenate(parts: readonly Uint8Array[]): Uint8Array {
    const result = new Uint8Array(parts.reduce((total, part) => total + part.length, 0));
    let offset = 0;
    for (const part of parts) {
        result.set(part, offset);
        offset += part.length;
    }
    return result;
}

export function sameBytes(left: Uint8Array, right: Uint8Array): boolean {
    if (left.length !== right.length) return false;
    for (let index = 0; index < left.length; index++) {
        if (left[index] !== right[index]) return false;
    }
    return true;
}

/** Fail with a short message (lengths and first difference) when two byte arrays differ. */
export function expectSameBytes(actual: Uint8Array, expected: Uint8Array, what: string): void {
    if (sameBytes(actual, expected)) return;
    let index = 0;
    while (index < Math.min(actual.length, expected.length) && actual[index] === expected[index]) index++;
    throw new Error(`${what}: ${actual.length} bytes against ${expected.length} expected, first difference at ${index}`);
}

/** The bytes of a device profile sample of ports/reimplementations/rust/test_vectors, by name. */
export function profileSample(name: string): Uint8Array {
    const sample = (profileSamples as { name: string; cbor: string }[]).find((candidate) => candidate.name === name);
    if (sample === undefined) throw new Error(`no device profile sample ${name}`);
    return decodeHex(sample.cbor);
}

export const SAMPLES = profileSamples as {
    name: string;
    cbor: string;
    expected_status: string;
    alternative_status: string | null;
    expected_location: string | null;
}[];

/** The profiles of tests/fixtures/test_profiles.json. */
export const TEST_PROFILES = testProfiles as Record<
    string,
    { cbor_base64: string; expected_status: string; expected_location: string }
>;

/** The profile of the golden cases whose name starts with `profileName`. */
export function goldenProfile(profileName: string): Uint8Array {
    const goldenCase = GOLDEN_CASES.find((candidate) => candidate.name.startsWith(`${profileName}/`));
    if (goldenCase === undefined) throw new Error(`no golden case for the profile ${profileName}`);
    return decodeBase64(goldenCase.profile_cbor_base64);
}

/** A corpus-derived profile with one AES_CBC payload layer and one RSA_OAEP key layer. */
export const SINGLE_LAYER_PROFILE = "cbor_key_ciphertexts_01_single_layer_cbor";
/** The profile of every payload cipher. */
export const ALL_PAYLOAD_ALGOS_PROFILE = "synthetic_all_payload_algos";

/** A deterministic payload: byte i is (i * 7 + i / 65521) mod 256, as large_payload_reference. */
export function generatedPayload(length: number, start = 0): Uint8Array {
    const payload = new Uint8Array(length);
    for (let index = 0; index < length; index++) {
        const position = start + index;
        payload[index] = (position * 7 + Math.floor(position / 65521)) & 0xff;
    }
    return payload;
}

/** The chunks of `payload` for a chunk size, 0 meaning the whole payload in one call. */
export function splitPayload(payload: Uint8Array, chunkSize: number): Uint8Array[] {
    if (chunkSize === 0) return [payload];
    const chunks = [];
    for (let offset = 0; offset < payload.length; offset += chunkSize) {
        chunks.push(payload.subarray(offset, offset + chunkSize));
    }
    return chunks;
}

export interface RunResult {
    payloadCiphertext: Uint8Array;
    finished: FinishedCryptainer;
    chunkOutputs: Uint8Array[];
}

/** Feed `chunks` to `encryptor` and finalize it, closing it in any case. */
export function runEncryptor(encryptor: CryptainerEncryptor, chunks: readonly Uint8Array[]): RunResult {
    try {
        const chunkOutputs = chunks.map((chunk) => encryptor.encryptChunk(chunk));
        const finished = encryptor.finalizeCryptainer();
        return {
            payloadCiphertext: concatenate([...chunkOutputs, finished.remainingPayloadCiphertext]),
            finished,
            chunkOutputs,
        };
    } finally {
        encryptor.close();
    }
}

/** The 12 bytes of the label of every flightbox file: tag 55800, then tag "WACS" on the byte string "BOR". */
export const FLIGHTBOX_FILE_LABEL = decodeHex("d9d9f8da5741435343424f52");

export interface FlightboxFileRunResult {
    /** The whole file: the head, the chunk outputs and the remaining file bytes, end to end. */
    file: Uint8Array;
    /** The label and the head, read before the first chunk call. */
    head: Uint8Array;
    chunkOutputs: Uint8Array[];
    finished: FinishedCryptainer;
}

/** Feed `chunks` to a flightbox file `encryptor` and finalize it, closing it in any case. */
export function runFlightboxFileEncryptor(encryptor: CryptainerEncryptor, chunks: readonly Uint8Array[]): FlightboxFileRunResult {
    try {
        const head = encryptor.flightboxFileHead;
        if (head === null) throw new Error("not a flightbox file encryptor");
        const chunkOutputs = chunks.map((chunk) => encryptor.encryptChunk(chunk));
        const finished = encryptor.finalizeCryptainer();
        if (finished.remainingFileBytes === null) throw new Error("no remaining file bytes");
        return { file: concatenate([head, ...chunkOutputs, finished.remainingFileBytes]), head, chunkOutputs, finished };
    } finally {
        encryptor.close();
    }
}

/**
 * The content of the chunk item that `bytes` holds, or null if it is empty; fails unless it is exactly one CBOR
 * byte string of definite length, in its shortest form, and not empty (design D3).
 */
export function chunkItemContent(bytes: Uint8Array): Uint8Array | null {
    if (bytes.length === 0) return null;
    const initialByte = bytes[0]!;
    if (initialByte >> 5 !== 2) throw new Error(`a chunk item starts with ${initialByte}, not a byte string`);
    const additionalInformation = initialByte & 0x1f;
    let headerLength = 1;
    let contentLength = additionalInformation;
    if (additionalInformation >= 24) {
        if (additionalInformation > 27) throw new Error(`a chunk item has the additional information ${additionalInformation}`);
        headerLength = 1 + (1 << (additionalInformation - 24));
        contentLength = 0;
        for (let index = 1; index < headerLength; index++) contentLength = contentLength * 256 + bytes[index]!;
        const shortestLimit = [24, 256, 65536, 2 ** 32][additionalInformation - 24]!;
        if (contentLength < shortestLimit) throw new Error(`a chunk item header of ${headerLength} bytes for ${contentLength} bytes`);
    }
    if (contentLength === 0) throw new Error("an empty chunk item");
    if (headerLength + contentLength !== bytes.length) {
        throw new Error(`a chunk item of ${contentLength} bytes in an output of ${bytes.length} bytes`);
    }
    return bytes.subarray(headerLength);
}

/** The error thrown by `operation`, checked to be a FlightboxError of `kind` (and of `location`, if given). */
export function expectFlightboxError(
    operation: () => unknown,
    kind: FlightboxErrorKind,
    location?: string,
): FlightboxError {
    let thrown: unknown;
    try {
        operation();
    } catch (error) {
        thrown = error;
    }
    expect(thrown, `expected the ${kind} error`).toBeInstanceOf(FlightboxError);
    const error = thrown as FlightboxError;
    expect(error.kind, error.message).toBe(kind);
    expect(error.statusName).toBe(`WA_STATUS_${kind}`);
    if (location !== undefined) expect(error.location).toBe(location);
    return error;
}

/** expectFlightboxError for a promise. */
export async function expectRejectedWith(
    promise: Promise<unknown>,
    kind: FlightboxErrorKind,
    location?: string,
): Promise<FlightboxError> {
    let thrown: unknown;
    try {
        await promise;
    } catch (error) {
        thrown = error;
    }
    return expectFlightboxError(() => {
        if (thrown !== undefined) throw thrown;
    }, kind, location);
}

/** The METADATA_SAMPLES of the interop suite as JavaScript trees, by name. */
export const METADATA_TREES: Record<string, () => MetadataMap> = {
    ascii: () => ({
        device_id: "fb-07",
        sequence: 42,
        negative: -(2n ** 40n),
        flags: [true, false, null],
        recording_uid: FlightboxUuid.fromString("12345678-1234-4234-8234-123456789abc"),
        raw: Uint8Array.of(0x00, 0x01, 0xfe, 0xff),
        empty: {},
    }),
    non_ascii: () =>
        new Map<string, never>([
            ["label", "Café — 東京 \u{1f681}" as never],
            ["été", { tags: ["ü", "π", ""], count: 0 } as never],
            ["quote\"and\\backslash\n", "\x7f\x01" as never],
        ]),
};

export { CryptainerEncryptor, DeviceProfile, type EncryptorOptions };
