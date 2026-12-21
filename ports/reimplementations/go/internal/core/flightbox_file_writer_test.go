// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package core

// The flightbox file writer (section 11.1 of docs/specifications/flightbox_file_format.md), as the Rust tests
// wa_flightbox/tests/flightbox_file_writer.rs check it: the head derived from the tail (assumption D4 of the OpenSpec
// change generalize-flightbox-file-format), the equivalence with the offloaded WA-CBOR layout, one chunk item per
// call through every layer combination, the commit points, the document format option, the size check, and the
// failed state, over a destination recording its events.
//
// The files are parsed here with a minimal CBOR item reader: wacryptolib's reader checks them in the
// interoperability suite.

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"

	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/common"
	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/encoding"
)

// Destination recording its events

// destinationEvent is a write (its bytes) or a sync.
type destinationEvent struct {
	isSync bool
	bytes  []byte
}

var errDestination = errors.New("storage device gone")

// recordingDestination records its writes and syncs; the event of index failingEventIndex (if not negative) fails,
// as every later one.
type recordingDestination struct {
	events                 []destinationEvent
	failingEventIndex      int
	eventCountAfterFailure int
	hasFailed              bool
}

func newRecordingDestination() *recordingDestination {
	return &recordingDestination{failingEventIndex: -1}
}

func failingRecordingDestination(failingEventIndex int) *recordingDestination {
	return &recordingDestination{failingEventIndex: failingEventIndex}
}

func (destination *recordingDestination) record(event destinationEvent) error {
	if destination.hasFailed {
		destination.eventCountAfterFailure++
		return errDestination
	}
	if destination.failingEventIndex == len(destination.events) {
		destination.hasFailed = true
		return errDestination
	}
	destination.events = append(destination.events, event)
	return nil
}

func (destination *recordingDestination) Write(p []byte) (int, error) {
	if err := destination.record(destinationEvent{bytes: bytes.Clone(p)}); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (destination *recordingDestination) Sync() error {
	return destination.record(destinationEvent{isSync: true})
}

func eventBytes(events []destinationEvent) []byte {
	var written []byte
	for _, event := range events {
		written = append(written, event.bytes...)
	}
	return written
}

func (destination *recordingDestination) bytes() []byte {
	return eventBytes(destination.events)
}

func (destination *recordingDestination) syncCount() int {
	count := 0
	for _, event := range destination.events {
		if event.isSync {
			count++
		}
	}
	return count
}

func (destination *recordingDestination) firstSyncIndex() int {
	for index, event := range destination.events {
		if event.isSync {
			return index
		}
	}
	return -1
}

// Minimal reader of CBOR items and flightbox files

// readCBORHead returns the major type, argument and header length of the CBOR item at the start of data (definite
// lengths only).
func readCBORHead(t testing.TB, data []byte) (byte, uint64, int) {
	t.Helper()
	majorType, additionalInformation := data[0]>>5, data[0]&0x1F
	var argumentLength int
	switch {
	case additionalInformation <= 23:
		return majorType, uint64(additionalInformation), 1
	case additionalInformation <= 27:
		argumentLength = 1 << (additionalInformation - 24)
	default:
		t.Fatalf("indefinite or reserved CBOR head %#02x", data[0])
	}
	var argument uint64
	for _, b := range data[1 : 1+argumentLength] {
		argument = argument<<8 | uint64(b)
	}
	return majorType, argument, 1 + argumentLength
}

// cborItemLength returns the encoded length of the CBOR item at the start of data.
func cborItemLength(t testing.TB, data []byte) int {
	t.Helper()
	majorType, argument, headerLength := readCBORHead(t, data)
	var nestedItemCount uint64
	switch majorType {
	case 0, 1, 7:
		return headerLength
	case 2, 3:
		return headerLength + int(argument)
	case 4:
		nestedItemCount = argument
	case 5:
		nestedItemCount = argument * 2
	default:
		nestedItemCount = 1 // A tag, around one item
	}
	offset := headerLength
	for range nestedItemCount {
		offset += cborItemLength(t, data[offset:])
	}
	return offset
}

// shortestByteStringHeader returns the shortest header of a byte string of length bytes.
func shortestByteStringHeader(length int) []byte {
	switch {
	case length <= 23:
		return []byte{0x40 | byte(length)}
	case length <= 0xFF:
		return []byte{0x58, byte(length)}
	case length <= 0xFFFF:
		return binary.BigEndian.AppendUint16([]byte{0x59}, uint16(length))
	case uint64(length) <= 0xFFFFFFFF:
		return binary.BigEndian.AppendUint32([]byte{0x5A}, uint32(length))
	}
	return binary.BigEndian.AppendUint64([]byte{0x5B}, uint64(length))
}

// parsedFlightboxFile are the items of a flightbox file written by a port: the head, the chunk contents, and the tail
// (nil if none).
type parsedFlightboxFile struct {
	head   []byte
	chunks [][]byte
	tail   []byte
}

func (file *parsedFlightboxFile) ciphertext() []byte {
	return bytes.Join(file.chunks, nil)
}

// readChunkItems reads the chunk items at the start of data, checking that their headers are in their shortest form
// and that none is empty; it returns their contents and the length read.
func readChunkItems(t testing.TB, data []byte) ([][]byte, int) {
	t.Helper()
	var chunks [][]byte
	offset := 0
	for offset < len(data) && data[offset]>>5 == 2 {
		_, contentLength, headerLength := readCBORHead(t, data[offset:])
		if !bytes.Equal(data[offset:offset+headerLength], shortestByteStringHeader(int(contentLength))) {
			t.Fatalf("chunk header not in its shortest form at offset %d", offset)
		}
		if contentLength == 0 {
			t.Fatalf("empty chunk at offset %d", offset)
		}
		contentStart := offset + headerLength
		chunks = append(chunks, data[contentStart:contentStart+int(contentLength)])
		offset = contentStart + int(contentLength)
	}
	return chunks, offset
}

// parseFlightboxFile parses a flightbox file of a port writer: the label, the head, chunk items, then at most the
// tail.
func parseFlightboxFile(t testing.TB, data []byte) *parsedFlightboxFile {
	t.Helper()
	if !bytes.HasPrefix(data, FlightboxFileLabel[:]) {
		t.Fatal("no label")
	}
	data = data[len(FlightboxFileLabel):]
	headLength := cborItemLength(t, data)
	parsed := &parsedFlightboxFile{head: data[:headLength]}
	if parsed.head[0]>>5 != 5 {
		t.Fatal("the head is not a map")
	}
	chunks, chunksLength := readChunkItems(t, data[headLength:])
	parsed.chunks = chunks
	if rest := data[headLength+chunksLength:]; len(rest) > 0 {
		if rest[0]>>5 != 5 || cborItemLength(t, rest) != len(rest) {
			t.Fatal("the rest of the file is not a tail map alone")
		}
		parsed.tail = rest
	}
	return parsed
}

// Late fields (section 7 of the format specification)

func resetSignatureEntries(signatureEntries *encoding.Value) {
	if signatureEntries == nil || signatureEntries.Kind != encoding.KindArray {
		return
	}
	for _, entry := range signatureEntries.Items {
		if entry.Kind == encoding.KindMap {
			entry.Map.Remove("payload_digest_value")
			entry.Map.Remove("payload_signature_struct")
		}
	}
}

// resetLateFields returns the cryptainer with its late fields reset, as for a head.
func resetLateFields(cryptainer *encoding.Value) *encoding.Value {
	reset := cryptainer.Clone()
	reset.Map.Set("cryptainer_state", encoding.NewText("STARTED"))
	if layers := reset.Get("payload_cipher_layers"); layers != nil && layers.Kind == encoding.KindArray {
		for _, layer := range layers.Items {
			if layer.Kind == encoding.KindMap {
				layer.Map.Set("payload_macs", encoding.NewNull())
				resetSignatureEntries(layer.Get("payload_ciphertext_signatures"))
				resetSignatureEntries(layer.Get("payload_signatures"))
			}
		}
	}
	resetSignatureEntries(reset.Get("payload_plaintext_signatures"))
	return reset
}

// Profiles, payloads and runs

func validSampleNames(t testing.TB) []string {
	t.Helper()
	var names []string
	for _, sample := range deviceProfileSamples(t) {
		if sample.ExpectedStatus == "WA_STATUS_OK" {
			names = append(names, sample.Name)
		}
	}
	return names
}

// profileWithPayloadCipherAlgos returns the nested_all_layer_kinds sample with the given payload cipher layers, each
// wrapping its key like the first layer of the sample (one ECIES_X25519 layer, quick to compute).
func profileWithPayloadCipherAlgos(t testing.TB, payloadCipherAlgos ...string) *DeviceProfile {
	t.Helper()
	limits := common.DefaultEncryptorLimits()
	tree, err := encoding.DecodeWACBORSubprofileDocument(sampleCBOR(t, "nested_all_layer_kinds"),
		limits.MaxCBORNestingDepth())
	if err != nil {
		t.Fatal(err)
	}
	layers := mustPath(t, tree, "cryptoconf.payload_cipher_layers")
	template := layers.Items[0]
	layers.Items = nil
	for _, payloadCipherAlgo := range payloadCipherAlgos {
		layer := template.Clone()
		layer.Map.Set("payload_cipher_algo", encoding.NewText(payloadCipherAlgo))
		layers.Items = append(layers.Items, layer)
	}
	profile, err := LoadDeviceProfile(encoding.SerializeToBytes(tree, common.FormatCBOR), limits)
	if err != nil {
		t.Fatal(err)
	}
	return profile
}

// splitPayload returns the chunks of payload given by chunkLengths, the last one taking what is left.
func splitPayload(payload []byte, chunkLengths ...int) [][]byte {
	var chunks [][]byte
	offset := 0
	for _, chunkLength := range chunkLengths {
		end := min(offset+chunkLength, len(payload))
		chunks = append(chunks, payload[offset:end])
		offset = end
	}
	if offset < len(payload) {
		chunks = append(chunks, payload[offset:])
	}
	return chunks
}

// offloadedRun is an offloaded WA-CBOR encryption, with the payload ciphertext length after each chunk call and
// after the finalization.
type offloadedRun struct {
	cryptainerBytes   []byte
	payloadCiphertext []byte
	outputLengths     []int
	randomCallCount   int
}

func runOffloaded(t testing.TB, profile *DeviceProfile, metadata any, sliceSize int, seed uint64,
	chunks [][]byte) *offloadedRun {
	t.Helper()
	hooks := newHooks(seed)
	var payloadCiphertext bytes.Buffer
	encryptor, err := NewEncryptor(profile, EncryptorOptions{Format: common.FormatCBOR, Metadata: metadata,
		PayloadSink: &payloadCiphertext, Hooks: hooks, PayloadProcessingSliceSize: sliceSize})
	if err != nil {
		t.Fatal(err)
	}
	defer encryptor.Close()
	run := &offloadedRun{}
	previousLength := 0
	for _, chunk := range chunks {
		if _, err := encryptor.Write(chunk); err != nil {
			t.Fatal(err)
		}
		run.outputLengths = append(run.outputLengths, payloadCiphertext.Len()-previousLength)
		previousLength = payloadCiphertext.Len()
	}
	finished, err := encryptor.FinalizeCryptainer()
	if err != nil {
		t.Fatal(err)
	}
	run.outputLengths = append(run.outputLengths, payloadCiphertext.Len()-previousLength)
	var cryptainerBytes bytes.Buffer
	if _, err := finished.WriteTo(&cryptainerBytes); err != nil {
		t.Fatal(err)
	}
	run.cryptainerBytes = cryptainerBytes.Bytes()
	run.payloadCiphertext = payloadCiphertext.Bytes()
	run.randomCallCount = hooks.CallCount
	return run
}

// flightboxFileRun is a flightbox file encryption, with the file bytes written by the creation, by each chunk call
// and by the finalization.
type flightboxFileRun struct {
	fileBytes       []byte
	bytesPerCall    [][]byte
	randomCallCount int
	finishedTail    []byte
}

func runFlightboxFile(t testing.TB, profile *DeviceProfile, metadata any, sliceSize int, seed uint64,
	chunks [][]byte) *flightboxFileRun {
	t.Helper()
	hooks := newHooks(seed)
	destination := newRecordingDestination()
	encryptor, err := NewEncryptor(profile, EncryptorOptions{Format: common.FormatCBOR, Metadata: metadata,
		FlightboxFileDestination: destination, Hooks: hooks, PayloadProcessingSliceSize: sliceSize})
	if err != nil {
		t.Fatal(err)
	}
	defer encryptor.Close()
	if !encryptor.IsFlightboxFile() || encryptor.format != common.FormatCBOR {
		t.Fatal("not a WA-CBOR flightbox file encryptor")
	}
	run := &flightboxFileRun{bytesPerCall: [][]byte{destination.bytes()}}
	previousLength := len(run.bytesPerCall[0])
	for _, chunk := range chunks {
		if _, err := encryptor.Write(chunk); err != nil {
			t.Fatal(err)
		}
		written := destination.bytes()
		run.bytesPerCall = append(run.bytesPerCall, written[previousLength:])
		previousLength = len(written)
	}
	finished, err := encryptor.FinalizeCryptainer()
	if err != nil {
		t.Fatal(err)
	}
	if !finished.IsFlightboxFile() || finished.DocumentFormat() != common.FormatCBOR {
		t.Fatal("not a WA-CBOR flightbox file cryptainer")
	}
	run.fileBytes = destination.bytes()
	run.bytesPerCall = append(run.bytesPerCall, run.fileBytes[previousLength:])
	var finishedTail bytes.Buffer
	if _, err := finished.WriteTo(&finishedTail); err != nil {
		t.Fatal(err)
	}
	run.finishedTail = finishedTail.Bytes()
	run.randomCallCount = hooks.CallCount
	return run
}

// checkAgainstOffloaded checks a flightbox file against the offloaded encryption of the same seed and chunks:
// equivalence, head derived from the tail, one chunk item per call holding all its output.
func checkAgainstOffloaded(t testing.TB, run *flightboxFileRun, offloaded *offloadedRun, context string) {
	t.Helper()
	parsed := parseFlightboxFile(t, run.fileBytes)
	tail := parsed.tail
	if tail == nil {
		t.Fatalf("%s: a finished file has a tail", context)
	}
	if !bytes.Equal(tail, offloaded.cryptainerBytes) {
		t.Fatalf("%s: the tail is not the .crypt.cbor document", context)
	}
	if !bytes.Equal(run.finishedTail, tail) {
		t.Fatalf("%s: the finished cryptainer does not write the tail", context)
	}
	if !bytes.Equal(parsed.ciphertext(), offloaded.payloadCiphertext) {
		t.Fatalf("%s: the chunks are not the .payload bytes", context)
	}
	if run.randomCallCount != offloaded.randomCallCount {
		t.Fatalf("%s: %d random draws, %d offloaded", context, run.randomCallCount, offloaded.randomCallCount)
	}
	// Assumption D4: the head is the reset tail, and the tail tree is the finished cryptainer
	tailTree := readDocument(t, common.FormatCBOR, tail)
	if textAt(t, tailTree, "cryptainer_state") != "FINISHED" {
		t.Fatalf("%s: tail state", context)
	}
	if !bytes.Equal(encoding.SerializeToBytes(resetLateFields(tailTree), common.FormatCBOR), parsed.head) {
		t.Fatalf("%s: the head is not the tail with its late fields reset", context)
	}
	headTree := readDocument(t, common.FormatCBOR, parsed.head)
	if textAt(t, headTree, "cryptainer_state") != "STARTED" ||
		textAt(t, headTree, "payload_ciphertext_struct.ciphertext_location") != "offloaded" {
		t.Fatalf("%s: head state or location", context)
	}
	if len(parsed.head) > MaximumFlightboxDocumentSize || len(tail) > MaximumFlightboxDocumentSize {
		t.Fatalf("%s: document sizes", context)
	}
	// One chunk item per call, holding all the ciphertext of the call (none when there is none)
	callCount := len(offloaded.outputLengths)
	if len(run.bytesPerCall) != callCount+1 {
		t.Fatalf("%s: %d calls", context, len(run.bytesPerCall))
	}
	if !bytes.Equal(run.bytesPerCall[0], append(bytes.Clone(FlightboxFileLabel[:]), parsed.head...)) {
		t.Fatalf("%s: the creation does not write the label and the head", context)
	}
	ciphertextOffset := 0
	for callIndex, outputLength := range offloaded.outputLengths {
		callBytes := run.bytesPerCall[callIndex+1]
		if callIndex+1 == callCount {
			callBytes = callBytes[:len(callBytes)-len(tail)] // The finalization also writes the tail
		}
		chunks, chunksLength := readChunkItems(t, callBytes)
		if chunksLength != len(callBytes) {
			t.Fatalf("%s: call %d writes more than chunk items", context, callIndex)
		}
		if outputLength == 0 {
			if len(chunks) != 0 {
				t.Fatalf("%s: call %d outputs nothing, but writes a chunk", context, callIndex)
			}
		} else if len(chunks) != 1 || !bytes.Equal(chunks[0],
			offloaded.payloadCiphertext[ciphertextOffset:ciphertextOffset+outputLength]) {
			t.Fatalf("%s: call %d does not write one chunk of its %d bytes", context, callIndex, outputLength)
		}
		ciphertextOffset += outputLength
	}
}

// Tests

func TestFlightboxFileConstantsAndOptions(t *testing.T) {
	if FlightboxFileSuffix != ".flightbox" || TemporaryFileSuffix != "~" || MaximumFlightboxDocumentSize != 16777216 {
		t.Fatal("constants")
	}
	profile := loadSample(t, "minimal_rsa_authenticator")
	// The zero format (Extended JSON, which Go cannot tell from an unset format) and WA-CBOR give WA-CBOR
	for _, format := range bothFormats {
		encryptor, err := NewEncryptor(profile, EncryptorOptions{Format: format,
			FlightboxFileDestination: newRecordingDestination(), Hooks: newHooks(3)})
		if err != nil {
			t.Fatal(err)
		}
		if encryptor.format != common.FormatCBOR || !encryptor.IsFlightboxFile() {
			t.Fatalf("%v: format %v", format, encryptor.format)
		}
		_ = encryptor.Close()
	}
	// The other layouts are not flightbox files
	for _, payloadSink := range []io.Writer{nil, &bytes.Buffer{}} {
		encryptor, err := NewEncryptor(profile, EncryptorOptions{PayloadSink: payloadSink, Hooks: newHooks(3)})
		if err != nil {
			t.Fatal(err)
		}
		finished, err := encryptor.FinalizeCryptainer()
		if err != nil || encryptor.IsFlightboxFile() || finished.IsFlightboxFile() {
			t.Fatalf("payload sink %v: %v", payloadSink, err)
		}
	}
	// Invalid options are refused before any random draw and any write: a format that is not valid, a slice size
	// that is not a multiple of 16, a payload sink with the destination
	for name, options := range map[string]EncryptorOptions{
		"invalid format":                  {Format: 2},
		"slice size 17":                   {PayloadProcessingSliceSize: 17},
		"payload sink and flightbox file": {PayloadSink: &bytes.Buffer{}},
	} {
		hooks := newHooks(3)
		destination := newRecordingDestination()
		options.Hooks, options.FlightboxFileDestination = hooks, destination
		encryptor, err := NewEncryptor(profile, options)
		if encryptor != nil || common.KindOf(err) != common.ErrInvalidArgument || hooks.CallCount != 0 ||
			len(destination.events) != 0 {
			t.Fatalf("%s: %v, %d random draws, %d events", name, err, hooks.CallCount, len(destination.events))
		}
	}
}

// Task 2.1 (assumption D4) and the equivalence with the offloaded layout, over every valid sample profile, with and
// without metadata.
func TestFlightboxFileHeadIsTheResetTailForEverySample(t *testing.T) {
	payload := buildPayload(10000)
	chunks := splitPayload(payload, 4096, 4096)
	sampleNames := validSampleNames(t)
	corpusCount := 0
	for _, name := range sampleNames {
		if strings.HasPrefix(name, "corpus_") {
			corpusCount++
		}
	}
	if corpusCount < 8 {
		t.Fatalf("%d corpus samples", corpusCount)
	}
	for _, name := range sampleNames {
		profile := loadSample(t, name)
		for seed, metadata := range map[uint64]any{11: nil, 12: sampleMetadata()} {
			run := runFlightboxFile(t, profile, metadata, 0, seed, chunks)
			offloaded := runOffloaded(t, profile, metadata, 0, seed, chunks)
			checkAgainstOffloaded(t, run, offloaded, fmt.Sprintf("%s, seed %d", name, seed))
		}
	}
}

func TestFlightboxFileBlockCipherOutputs(t *testing.T) {
	profile := profileWithPayloadCipherAlgos(t, "AES_CBC")
	chunks := splitPayload(buildPayload(1+15+16+17), 1, 15, 16, 17)
	run := runFlightboxFile(t, profile, nil, 4096, 5, chunks)
	parsed := parseFlightboxFile(t, run.fileBytes)
	if len(parsed.chunks) != 4 {
		t.Fatalf("%d chunks", len(parsed.chunks))
	}
	for _, chunk := range parsed.chunks {
		if len(chunk) != 16 {
			t.Fatalf("chunk of %d bytes", len(chunk))
		}
	}
	// The call of 1 byte gives no chunk, the next three one each
	for callIndex, expectedCount := range []int{0, 1, 1, 1} {
		if chunks, _ := readChunkItems(t, run.bytesPerCall[callIndex+1]); len(chunks) != expectedCount {
			t.Fatalf("call %d: %d chunks", callIndex, len(chunks))
		}
	}
	if !bytes.HasPrefix(run.bytesPerCall[5], append([]byte{0x50}, parsed.chunks[3]...)) {
		t.Fatal("the finalization does not start with the last chunk")
	}
	checkAgainstOffloaded(t, run, runOffloaded(t, profile, nil, 4096, 5, chunks), "block cipher outputs")
}

// Chunk calls of 0 to 64 bytes, then of pseudo-random sizes, through one or two layers of each payload cipher.
func TestFlightboxFileEveryLayerCombinationGivesOneChunkPerCall(t *testing.T) {
	algos := []string{"AES_CBC", "AES_EAX", "CHACHA20_POLY1305"}
	var combinations [][]string
	for _, algo := range algos {
		combinations = append(combinations, []string{algo})
	}
	for _, first := range algos {
		for _, second := range algos {
			combinations = append(combinations, []string{first, second})
		}
	}
	var chunkLengths []int
	for length := range 65 {
		chunkLengths = append(chunkLengths, length)
	}
	state := uint64(0x2545_f491_4f6c_dd1d)
	for range 40 {
		state ^= state << 13
		state ^= state >> 7
		state ^= state << 17
		chunkLengths = append(chunkLengths, int(state%9000))
	}
	payloadLength := 0
	for _, length := range chunkLengths {
		payloadLength += length
	}
	chunks := splitPayload(buildPayload(payloadLength), chunkLengths...)
	if len(chunks) != len(chunkLengths) {
		t.Fatalf("%d chunks", len(chunks))
	}
	for _, combination := range combinations {
		profile := profileWithPayloadCipherAlgos(t, combination...)
		context := fmt.Sprintf("layers %v", combination)
		run := runFlightboxFile(t, profile, nil, 4096, 21, chunks)
		checkAgainstOffloaded(t, run, runOffloaded(t, profile, nil, 4096, 21, chunks), context)
		// The processing slice size does not change a byte of the file
		for _, sliceSize := range []int{16, 48, 65536} {
			if other := runFlightboxFile(t, profile, nil, sliceSize, 21, chunks); !bytes.Equal(other.fileBytes,
				run.fileBytes) {
				t.Fatalf("%s: slice size %d gives another file", context, sliceSize)
			}
		}
	}
}

// writeAll encrypts the chunks with a flightbox file encryptor of the profile into destination, then finalizes it.
func writeAll(t testing.TB, profile *DeviceProfile, seed uint64, sliceSize int, destination FlightboxFileDestination,
	chunks [][]byte) {
	t.Helper()
	encryptor, err := NewEncryptor(profile, EncryptorOptions{FlightboxFileDestination: destination,
		Hooks: newHooks(seed), PayloadProcessingSliceSize: sliceSize})
	if err != nil {
		t.Fatal(err)
	}
	defer encryptor.Close()
	for _, chunk := range chunks {
		if _, err := encryptor.Write(chunk); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := encryptor.FinalizeCryptainer(); err != nil {
		t.Fatal(err)
	}
}

func TestFlightboxFileDestinationEventsOfARecording(t *testing.T) {
	profile := loadSample(t, "nested_all_layer_kinds")
	chunks := splitPayload(buildPayload(10000), 4096, 4096)
	if len(chunks) != 3 {
		t.Fatal("three chunks")
	}
	destination := newRecordingDestination()
	writeAll(t, profile, 8, 4096, destination, chunks)
	events := destination.events
	parsed := parseFlightboxFile(t, destination.bytes())
	if !bytes.Equal(eventBytes(events[:destination.firstSyncIndex()]),
		append(bytes.Clone(FlightboxFileLabel[:]), parsed.head...)) {
		t.Fatal("not the label and the head, then a sync")
	}
	if destination.syncCount() != 2 {
		t.Fatalf("%d syncs: one after the head, one after the tail", destination.syncCount())
	}
	if !events[len(events)-1].isSync {
		t.Fatal("the sync of the tail is not the last event")
	}
	// AES_EAX then CHACHA20_POLY1305: stream ciphers, whose finalization outputs no ciphertext, hence no chunk
	if len(parsed.chunks) != 3 {
		t.Fatalf("%d chunks for 3 chunk calls", len(parsed.chunks))
	}
}

func TestFlightboxFileHeadSyncedBeforeTheCreationReturns(t *testing.T) {
	profile := loadSample(t, "corpus_2026_current_01")
	destination := newRecordingDestination()
	encryptor, err := NewEncryptor(profile, EncryptorOptions{FlightboxFileDestination: destination,
		Hooks: newHooks(8)})
	if err != nil {
		t.Fatal(err)
	}
	_ = encryptor.Close()
	if !destination.events[len(destination.events)-1].isSync || destination.syncCount() != 1 {
		t.Fatal("the creation does not end with the sync of the head")
	}
	if parsed := parseFlightboxFile(t, destination.bytes()); len(parsed.chunks) != 0 || parsed.tail != nil {
		t.Fatal("chunks or a tail after the creation")
	}
}

// A failure at each write and sync of a recording: the call fails with the sink-write-failure kind, nothing is
// written afterwards, and every later call fails with the wrong-state kind.
func TestFlightboxFileDestinationFailureAtAnyEventStopsTheRecording(t *testing.T) {
	profile := loadSample(t, "nested_all_layer_kinds")
	chunks := splitPayload(buildPayload(10000), 4096, 4096)
	reference := newRecordingDestination()
	writeAll(t, profile, 9, 4096, reference, chunks)
	eventCount := len(reference.events)
	firstSyncIndex := reference.firstSyncIndex()
	for failingEventIndex := range eventCount {
		context := fmt.Sprintf("failure at event %d of %d", failingEventIndex, eventCount)
		destination := failingRecordingDestination(failingEventIndex)
		encryptor, err := NewEncryptor(profile, EncryptorOptions{FlightboxFileDestination: destination,
			Hooks: newHooks(9), PayloadProcessingSliceSize: 4096})
		if err != nil {
			if failingEventIndex > firstSyncIndex || common.KindOf(err) != common.ErrSinkWriteFailure ||
				!errors.Is(err, errDestination) || encryptor != nil {
				t.Fatalf("%s: creation %v", context, err)
			}
		} else {
			if failingEventIndex <= firstSyncIndex {
				t.Fatalf("%s: the creation succeeded", context)
			}
			var failure error
			for _, chunk := range chunks {
				_, err := encryptor.Write(chunk)
				if failure == nil {
					failure = err
				} else if common.KindOf(err) != common.ErrWrongState {
					t.Fatalf("%s: Write after the failure: %v", context, err)
				}
			}
			_, err := encryptor.FinalizeCryptainer()
			if failure == nil {
				if common.KindOf(err) != common.ErrSinkWriteFailure {
					t.Fatalf("%s: FinalizeCryptainer: %v", context, err)
				}
			} else if common.KindOf(failure) != common.ErrSinkWriteFailure ||
				common.KindOf(err) != common.ErrWrongState {
				t.Fatalf("%s: %v, then %v", context, failure, err)
			}
			_ = encryptor.Close()
		}
		if destination.eventCountAfterFailure != 0 {
			t.Fatalf("%s: %d events after the failure", context, destination.eventCountAfterFailure)
		}
		if !bytes.Equal(destination.bytes(), eventBytes(reference.events[:failingEventIndex])) ||
			len(destination.events) != failingEventIndex {
			t.Fatalf("%s: not a prefix of the file", context)
		}
	}
}

func TestFlightboxFileSyncFailureAtCreation(t *testing.T) {
	profile := loadSample(t, "corpus_2026_current_01")
	reference := newRecordingDestination()
	encryptor, err := NewEncryptor(profile, EncryptorOptions{FlightboxFileDestination: reference, Hooks: newHooks(4)})
	if err != nil {
		t.Fatal(err)
	}
	_ = encryptor.Close()
	destination := failingRecordingDestination(len(reference.events) - 1)
	encryptor, err = NewEncryptor(profile, EncryptorOptions{FlightboxFileDestination: destination, Hooks: newHooks(4)})
	if encryptor != nil || common.KindOf(err) != common.ErrSinkWriteFailure || destination.eventCountAfterFailure != 0 {
		t.Fatalf("%v", err)
	}
}

func TestFlightboxFileDestinationFailingMidRecording(t *testing.T) {
	profile := loadSample(t, "corpus_2026_cbor_key_ciphertexts_03")
	chunks := splitPayload(buildPayload(5*1000), 1000, 1000, 1000, 1000, 1000)
	options := func(destination FlightboxFileDestination) EncryptorOptions {
		return EncryptorOptions{FlightboxFileDestination: destination, Hooks: newHooks(10),
			PayloadProcessingSliceSize: 4096}
	}
	// The events of the creation and of the first two chunk calls
	reference := newRecordingDestination()
	encryptor, err := NewEncryptor(profile, options(reference))
	if err != nil {
		t.Fatal(err)
	}
	for _, chunk := range chunks[:2] {
		if _, err := encryptor.Write(chunk); err != nil {
			t.Fatal(err)
		}
	}
	_ = encryptor.Close()

	destination := failingRecordingDestination(len(reference.events))
	encryptor, err = NewEncryptor(profile, options(destination))
	if err != nil {
		t.Fatal(err)
	}
	defer encryptor.Close()
	for _, chunk := range chunks[:2] {
		if _, err := encryptor.Write(chunk); err != nil {
			t.Fatal(err)
		}
	}
	if written, err := encryptor.Write(chunks[2]); written != 0 || common.KindOf(err) != common.ErrSinkWriteFailure {
		t.Fatalf("third chunk: %d, %v", written, err)
	}
	if _, err := encryptor.FinalizeCryptainer(); common.KindOf(err) != common.ErrWrongState {
		t.Fatalf("FinalizeCryptainer: %v", err)
	}
	if destination.eventCountAfterFailure != 0 || destination.syncCount() != 1 {
		t.Fatalf("%d events after the failure, %d syncs", destination.eventCountAfterFailure,
			destination.syncCount())
	}
}

// An encryptor closed mid-recording writes nothing more; the bytes so far are a file without a tail, whose
// ciphertext is a prefix of the offloaded ciphertext.
func TestFlightboxFileInterruptedRecording(t *testing.T) {
	profile := loadSample(t, "corpus_2026_cbor_key_ciphertexts_05")
	chunks := splitPayload(buildPayload(5*777+100), 777, 777, 777, 777, 777)
	offloaded := runOffloaded(t, profile, nil, 4096, 13, chunks)
	for _, chunkCallCount := range []int{2, 5} {
		destination := newRecordingDestination()
		encryptor, err := NewEncryptor(profile, EncryptorOptions{FlightboxFileDestination: destination,
			Hooks: newHooks(13), PayloadProcessingSliceSize: 4096})
		if err != nil {
			t.Fatal(err)
		}
		for _, chunk := range chunks[:chunkCallCount] {
			if _, err := encryptor.Write(chunk); err != nil {
				t.Fatal(err)
			}
		}
		eventCount := len(destination.events)
		if err := encryptor.Close(); err != nil || len(destination.events) != eventCount {
			t.Fatalf("Close wrote: %v", err)
		}
		parsed := parseFlightboxFile(t, destination.bytes())
		if parsed.tail != nil || destination.syncCount() != 1 {
			t.Fatal("a tail, or a sync other than the one of the head")
		}
		ciphertext := parsed.ciphertext()
		if len(ciphertext) == 0 || !bytes.HasPrefix(offloaded.payloadCiphertext, ciphertext) {
			t.Fatalf("%d calls: not a prefix of the offloaded ciphertext", chunkCallCount)
		}
		if _, err := encryptor.Write(chunks[0]); common.KindOf(err) != common.ErrWrongState ||
			len(destination.events) != eventCount {
			t.Fatalf("Write after Close: %v", err)
		}
	}
}

func TestFlightboxFileOversizedMetadataIsRefusedBeforeAnyWrite(t *testing.T) {
	profile := profileWithPayloadCipherAlgos(t, "AES_EAX")
	destination := newRecordingDestination()
	encryptor, err := NewEncryptor(profile, EncryptorOptions{FlightboxFileDestination: destination,
		Hooks: newHooks(14), Metadata: map[string]any{"blob": bytes.Repeat([]byte{0x5A}, MaximumFlightboxDocumentSize)}})
	if encryptor != nil || common.KindOf(err) != common.ErrInvalidProfile || len(destination.events) != 0 {
		t.Fatalf("%v, %d events", err, len(destination.events))
	}
	// Under the limit, the same metadata gives a file
	destination = newRecordingDestination()
	encryptor, err = NewEncryptor(profile, EncryptorOptions{FlightboxFileDestination: destination,
		Hooks: newHooks(14), Metadata: map[string]any{"blob": bytes.Repeat([]byte{0x5A}, 1<<20)}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := encryptor.FinalizeCryptainer(); err != nil {
		t.Fatal(err)
	}
	if parsed := parseFlightboxFile(t, destination.bytes()); len(parsed.head) <= 1<<20 || parsed.tail == nil {
		t.Fatal("head size or tail")
	}
}

// The tail size announced at creation bounds the tail written: one more byte for "FINISHED" against "STARTED", and
// the MAC tag of each layer that has one.
func TestFlightboxFileTailSize(t *testing.T) {
	for _, combination := range [][]string{{"AES_CBC"}, {"AES_EAX"}, {"CHACHA20_POLY1305", "AES_CBC"},
		{"AES_EAX", "CHACHA20_POLY1305"}} {
		profile := profileWithPayloadCipherAlgos(t, combination...)
		run := runFlightboxFile(t, profile, nil, 0, 3, splitPayload(buildPayload(100)))
		parsed := parseFlightboxFile(t, run.fileBytes)
		encryptor, err := NewEncryptor(profile, EncryptorOptions{FlightboxFileDestination: newRecordingDestination(),
			Hooks: newHooks(3)})
		if err != nil {
			t.Fatal(err)
		}
		if predicted := flightboxFileTailSize(int64(len(parsed.head)), encryptor.payloadCipherAlgos); predicted !=
			int64(len(parsed.tail)) {
			t.Fatalf("%v: tail of %d bytes, %d predicted", combination, len(parsed.tail), predicted)
		}
		_ = encryptor.Close()
	}
}

// ReadFrom gives one chunk item per read that returns bytes, and the same file as the writes of these reads.
func TestFlightboxFileReadFromGivesOneChunkPerRead(t *testing.T) {
	profile := profileWithPayloadCipherAlgos(t, "AES_EAX")
	payload := buildPayload(100)
	reads := splitPayload(payload, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10)
	reference := newRecordingDestination()
	writeAll(t, profile, 6, 0, reference, reads)

	destination := newRecordingDestination()
	encryptor, err := NewEncryptor(profile, EncryptorOptions{FlightboxFileDestination: destination,
		Hooks: newHooks(6)})
	if err != nil {
		t.Fatal(err)
	}
	defer encryptor.Close()
	readers := make([]io.Reader, len(reads))
	for index, read := range reads {
		readers[index] = bytes.NewReader(read)
	}
	// io.MultiReader gives each reader's bytes in a read of their own
	if read, err := encryptor.ReadFrom(io.MultiReader(readers...)); err != nil ||
		read != int64(len(payload)) {
		t.Fatalf("ReadFrom: %d, %v", read, err)
	}
	if _, err := encryptor.FinalizeCryptainer(); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(destination.bytes(), reference.bytes()) {
		t.Fatal("ReadFrom does not give the file of the writes of its reads")
	}
	if parsed := parseFlightboxFile(t, destination.bytes()); len(parsed.chunks) != len(reads) {
		t.Fatalf("%d chunks for %d reads", len(parsed.chunks), len(reads))
	}
}
