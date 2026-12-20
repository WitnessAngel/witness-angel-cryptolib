# This file is part of Witness Angel Cryptolib
# SPDX-FileCopyrightText: Copyright Prolifik SARL
# SPDX-License-Identifier: GPL-2.0-or-later

"""
Tests of the retired flightbox API name check (scripts/flightbox/check_retired_api_names.py), on small declaration
samples of each language: the names retired by the change unify-flightbox-encryptor-apis are reported, the new names
pass, and finalizing operations of other types (PayloadEncryptionPipeline.finalize) are not flagged.
"""

import io
import sys
from pathlib import Path

import pytest

REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPOSITORY_ROOT / "scripts" / "flightbox"))

import check_retired_api_names as checker  # noqa: E402

RETIRED_SAMPLES = [
    ("c", "wa_status_t wa_cryptainer_encryptor_finalize(wa_cryptainer_encryptor_t *encryptor);"),
    ("c", "wa_status_t wa_cryptainer_encryptor_encrypt_payload_chunk(wa_cryptainer_encryptor_t *e, const uint8_t *c);"),
    ("c", "wa_status_t wa_cryptainer_encryptor_create(const wa_device_profile_t *profile,"),
    ("c", "typedef struct { wa_ciphertext_location_t ciphertext_location; } wa_cryptainer_encryptor_options_t;"),
    ("c", "    const wa_output_sink_t *payload_ciphertext_sink;"),
    ("c", "int32_t wa_ffi_encryptor_finish(const wa_ffi_encryptor_t *encryptor);"),
    ("rust", "impl<B: CryptoBackend> CryptainerEncryptor<B, NoPayloadSink> {\n    pub fn create(\n"),
    ("rust", "impl<B: CryptoBackend, S: OutputSink> CryptainerEncryptor<B, S> {\n"
             "    pub fn finalize(mut self) -> Result<FinishedCryptainer> {\n"),
    ("rust", "impl<B, S> CryptainerEncryptor<B, S>\nwhere\n    B: CryptoBackend,\n{\n    pub fn finish(self) {}\n}\n"),
    ("rust", "impl FinishedCryptainer {\n    pub fn write_cryptainer<W: OutputSink>(&self, sink: &mut W) {}\n}\n"),
    ("rust", "impl<B, S> CryptainerEncryptor<B, S> {\n    pub fn encrypt_payload_chunk(&mut self, c: &[u8]) {}\n}\n"),
    ("go", "func NewEncryptor(profile *DeviceProfile, options EncryptorOptions) (*Encryptor, error) {"),
    ("go", "func (encryptor *Encryptor) Finalize() (*FinishedCryptainer, error) {"),
    ("go", "func (encryptor *Encryptor) Finish() (*FinishedCryptainer, error) {"),
    ("go", "func (finished *FinishedCryptainer) Format() DocumentFormat {"),
    ("go", "type Limits = common.Limits"),
    ("go", "func DefaultLimits() EncryptorLimits {"),
    ("go", "func NewLimits(a, b, c int) (EncryptorLimits, error) {"),
    ("go", "type EncryptorOptions struct {\n\tPayloadSink io.Writer\n}\n"),
    ("go", "type EncryptorOptions struct {\n\tMetadata any\n}\n"),
    ("go", "type EncryptorOptions struct {\n\tFormat DocumentFormat\n}\n"),
    ("typescript", "export declare class CryptainerEncryptor {\n    finalize(): FinishedCryptainer;\n}\n"),
    ("typescript", "export declare class CryptainerEncryptor {\n    finish(): FinishedCryptainer;\n}\n"),
    ("typescript", "export declare class CryptainerEncryptor {\n    static create(p: DeviceProfile): CryptainerEncryptor;\n}\n"),
    ("typescript", "export interface EncryptorOptions {\n    ciphertextLocation?: \"inline\" | \"offloaded\";\n}\n"),
    ("typescript", "export interface EncryptorOptions {\n    metadataCbor?: Uint8Array;\n}\n"),
    ("typescript", "export interface FlightboxLimits {\n    readonly x?: number;\n}\n"),
    ("typescript", "export interface EncryptorLimits {\n    keyCipherNestingDepth?: number;\n}\n"),
    ("typescript", "export interface EncryptorLimits {\n    rsaModulusMaxBits?: number;\n}\n"),
    ("typescript", "export declare const DEFAULT_LIMITS: Readonly<EncryptorLimits>;"),
    ("typescript", "export declare function encryptFileToCryptainer(o: EncryptToFilesOptions): Promise<void>;"),
    ("typescript", "export interface FinishedCryptainer {\n    readonly cryptainer: Uint8Array;\n}\n"),
    ("typescript", "export declare class EncryptorHandle {\n  finalize(): Uint8Array;\n}\n"),
    ("java", "public final class CryptainerEncryptor implements AutoCloseable {\n"
             "    public synchronized FinishedCryptainer finish() throws FlightboxException {\n"),
    ("java", "public final class CryptainerEncryptor implements AutoCloseable {\n"
             "    public FinishedCryptainer finalize() {\n"),
    ("java", "public final class CryptainerEncryptor {\n    public static byte[] encryptInOneCall(\n"),
    ("swift", "public final class CryptainerEncryptor {\n    public func finish() throws -> FinishedCryptainer {\n"),
    ("swift", "public final class CryptainerEncryptor {\n    public func finalize() throws -> FinishedCryptainer {\n"),
    ("swift", "public enum CryptainerFiles {\n    public static func normalizedBasename(_ b: String) -> String {\n"),
    ("swift", "extension CryptainerEncryptor {\n    public static func encryptInOneCall(\n"),
]

ACCEPTED_SAMPLES = [
    ("c", "wa_status_t wa_cryptainer_encryptor_finalize_cryptainer(wa_cryptainer_encryptor_t *encryptor);\n"
          "wa_status_t wa_cryptainer_encryptor_encrypt_chunk(wa_cryptainer_encryptor_t *e, const uint8_t *c);\n"
          "wa_status_t wa_cryptainer_encryptor_create_inline(const wa_device_profile_t *profile,\n"
          "wa_status_t wa_cryptainer_encryptor_write_cryptainer(const wa_cryptainer_encryptor_t *e,\n"
          "/* The former wa_cryptainer_encryptor_finalize() is now wa_cryptainer_encryptor_finalize_cryptainer(). */\n"
          "int32_t wa_ffi_encryptor_finalize_cryptainer(const wa_ffi_encryptor_t *encryptor);\n"),
    ("rust", "impl<B: CryptoBackend> CryptainerEncryptor<B, NoPayloadSink> {\n    pub fn create_inline(\n    }\n}\n"
             "impl<B, S> CryptainerEncryptor<B, S> {\n    pub fn encrypt_chunk(&mut self) {}\n"
             "    pub fn finalize_cryptainer(mut self) -> Result<FinishedCryptainer> {}\n"
             "    /// Unlike finalize(), ...\n}\n"
             "impl FinishedCryptainer {\n    pub fn write_to<W: OutputSink>(&self, sink: &mut W) {}\n}\n"
             "impl PayloadEncryptionPipeline {\n    pub fn finalize(self) -> Result<()> {}\n}\n"
             "pub struct NoPayloadSink;\n"),
    ("go", "func NewInlineEncryptor(profile *DeviceProfile, metadata map[string]any, options EncryptorOptions) "
           "(*Encryptor, error) {\n"
           "func (encryptor *Encryptor) FinalizeCryptainer() (*FinishedCryptainer, error) {\n"
           "func (finished *FinishedCryptainer) DocumentFormat() DocumentFormat {\n"
           "func (profile *DeviceProfile) Limits() EncryptorLimits {\n"
           "func DefaultEncryptorLimits() EncryptorLimits {\n"
           "func (pipeline *PayloadEncryptionPipeline) Finalize() error {\n"
           "type EncryptorOptions struct {\n\tDocumentFormat DocumentFormat\n}\n"
           "// Limits, NewEncryptor and Finalize were renamed.\n"),
    ("typescript", "export declare class CryptainerEncryptor {\n"
                   "    static createInline(p: DeviceProfile, m?: CryptainerMetadata): CryptainerEncryptor;\n"
                   "    finalizeCryptainer(): FinishedCryptainer;\n    private finalize;\n}\n"
                   "export interface EncryptorLimits {\n    readonly maxKeyCipherNestingDepth?: number;\n"
                   "    readonly maxCborNestingDepth?: number;\n    readonly maxRsaModulusBits?: number;\n}\n"
                   "export interface FinishedCryptainer {\n    readonly document: Uint8Array;\n}\n"
                   "export declare const DEFAULT_ENCRYPTOR_LIMITS: Readonly<EncryptorLimits>;\n"
                   "export declare class PayloadEncryptionPipeline {\n    finalize(): void;\n}\n"),
    ("java", "public final class CryptainerEncryptor implements AutoCloseable {\n"
             "    public synchronized FinishedCryptainer finalizeCryptainer() throws FlightboxException {\n"
             "    }\n"
             "    public static byte[] encryptPayloadInOneCall(\n"
             "    private void finish() {}\n"
             "}\n"
             "public final class PayloadEncryptionPipeline {\n    public void finalize() {}\n}\n"),
    ("swift", "public final class CryptainerEncryptor {\n"
              "    public func finalizeCryptainer() throws -> FinishedCryptainer {\n    }\n"
              "    func finish() {}\n}\n"
              "public enum CryptainerFiles {\n"
              "    public static func normalizedCryptainerBasename(_ b: String) -> String {\n    }\n}\n"
              "public struct PayloadEncryptionPipeline {\n    public func finalize() {}\n}\n"),
]


@pytest.mark.parametrize("language, sample", RETIRED_SAMPLES)
def test_retired_names_are_reported(language, sample):
    findings = checker.find_retired_names(language, sample)
    assert findings, sample


@pytest.mark.parametrize("language, sample", ACCEPTED_SAMPLES)
def test_new_names_pass(language, sample):
    assert checker.find_retired_names(language, sample) == []


def test_findings_name_the_line():
    sample = "public final class CryptainerEncryptor {\n    // finish() is gone\n    public void finish() {}\n}\n"
    [(line_number, message, line)] = checker.find_retired_names("java", sample)
    assert line_number == 3
    assert "finalizeCryptainer" in message
    assert line == "public void finish() {}"


def test_tree_selection_and_exit_status(tmp_path):
    swift_dir = tmp_path / "ports" / "bindings" / "swift" / "Sources" / "WAFlightbox"
    swift_dir.mkdir(parents=True)
    (swift_dir / "CryptainerEncryptor.swift").write_text(
        "public final class CryptainerEncryptor {\n    public func finish() {}\n}\n", encoding="utf-8"
    )
    output = io.StringIO()
    assert checker.check_trees(["swift"], tmp_path, output) == 1
    assert "CryptainerEncryptor.swift:2:" in output.getvalue()

    (swift_dir / "CryptainerEncryptor.swift").write_text(
        "public final class CryptainerEncryptor {\n    public func finalizeCryptainer() {}\n}\n", encoding="utf-8"
    )
    assert checker.check_trees(["swift"], tmp_path, io.StringIO()) == 0

    output = io.StringIO()
    assert checker.check_trees(["typescript"], tmp_path, output) == 2  # no generated .d.ts
    assert "build the TypeScript package first" in output.getvalue()
