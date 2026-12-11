// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package testsupport

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
)

// TestVectorsDirectoryVariable names the environment variable that overrides the vector directory.
const TestVectorsDirectoryVariable = "WA_FLIGHTBOX_TEST_VECTORS_DIR"

// ModulePath is the path of the Go module, looked for in go.mod files.
const ModulePath = "github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go"

// ModuleRoot returns the directory of the module's go.mod, searched from the current directory upwards (go test runs
// tests in their package directory).
func ModuleRoot() (string, error) {
	directory, err := os.Getwd()
	if err != nil {
		return "", err
	}
	for {
		content, err := os.ReadFile(filepath.Join(directory, "go.mod"))
		if err == nil && len(content) > 0 && containsModuleLine(string(content)) {
			return directory, nil
		}
		parent := filepath.Dir(directory)
		if parent == directory {
			return "", errors.New("the go.mod of " + ModulePath + " was not found above the current directory")
		}
		directory = parent
	}
}

func containsModuleLine(content string) bool {
	needle := "module " + ModulePath
	for index := 0; index+len(needle) <= len(content); index++ {
		if content[index:index+len(needle)] == needle &&
			(index+len(needle) == len(content) || content[index+len(needle)] == '\n' || content[index+len(needle)] == '\r') {
			return true
		}
	}
	return false
}

// TestVectorsDirectory returns ports/reimplementations/rust/test_vectors/, read in place (not copied into the Go tree),
// or the directory named by WA_FLIGHTBOX_TEST_VECTORS_DIR.
func TestVectorsDirectory() (string, error) {
	if directory := os.Getenv(TestVectorsDirectoryVariable); directory != "" {
		return directory, nil
	}
	root, err := ModuleRoot()
	if err != nil {
		return "", err
	}
	return filepath.Join(root, "..", "rust", "test_vectors"), nil
}

// RepositoryRoot returns the root of the repository (three levels above the module, ports/reimplementations/go).
func RepositoryRoot() (string, error) {
	root, err := ModuleRoot()
	if err != nil {
		return "", err
	}
	return filepath.Clean(filepath.Join(root, "..", "..", "..")), nil
}

// LoadVectorFile decodes a JSON file of the vector directory into target.
func LoadVectorFile(name string, target any) error {
	directory, err := TestVectorsDirectory()
	if err != nil {
		return err
	}
	content, err := os.ReadFile(filepath.Join(directory, name))
	if err != nil {
		return err
	}
	return json.Unmarshal(content, target)
}

// HexBytes is a byte string written in hex in the vector files.
type HexBytes []byte

// UnmarshalJSON decodes a hex string.
func (value *HexBytes) UnmarshalJSON(data []byte) error {
	var text string
	if err := json.Unmarshal(data, &text); err != nil {
		return err
	}
	decoded, err := hex.DecodeString(text)
	if err != nil {
		return err
	}
	*value = decoded
	return nil
}

// WACBORSpecificationVector is an entry of wacbor_specification_vectors.json: a CBOR item from section 10 of the
// WA-CBOR specification, the class the sub-profile decoder gives it, and its Extended JSON form when accepted.
type WACBORSpecificationVector struct {
	Name            string   `json:"name"`
	CBOR            HexBytes `json:"cbor"`
	Expectation     string   `json:"expectation"`
	IsDeterministic bool     `json:"is_deterministic"`
	ExtJSON         *string  `json:"extjson"`
}

// WriterExpectedOutput is an entry of writer_expected_outputs.json: a tree given in unsorted CBOR, and its expected
// serializations by wacryptolib's default writers.
type WriterExpectedOutput struct {
	Name                 string   `json:"name"`
	UnsortedInputCBOR    HexBytes `json:"unsorted_input_cbor"`
	ExpectedExtendedJSON string   `json:"expected_extended_json"`
	ExpectedWACBOR       HexBytes `json:"expected_wacbor"`
}

// DeviceProfileSample is an entry of device_profile_samples.json: a device profile in WA-CBOR, and the expected
// loading verdict (status, accepted alternative status, location, number of key entries).
type DeviceProfileSample struct {
	Name              string   `json:"name"`
	CBOR              HexBytes `json:"cbor"`
	ExpectedStatus    string   `json:"expected_status"`
	AlternativeStatus *string  `json:"alternative_status"`
	// ExpectedLocation is nil when the location is not checked (several are acceptable)
	ExpectedLocation      *string `json:"expected_location"`
	ExpectedKeyEntryCount int     `json:"expected_key_entry_count"`
}

// LoadWACBORSpecificationVectors loads wacbor_specification_vectors.json.
func LoadWACBORSpecificationVectors() ([]WACBORSpecificationVector, error) {
	var vectors []WACBORSpecificationVector
	err := LoadVectorFile("wacbor_specification_vectors.json", &vectors)
	return vectors, err
}

// LoadWriterExpectedOutputs loads writer_expected_outputs.json.
func LoadWriterExpectedOutputs() ([]WriterExpectedOutput, error) {
	var vectors []WriterExpectedOutput
	err := LoadVectorFile("writer_expected_outputs.json", &vectors)
	return vectors, err
}

// LoadDeviceProfileSamples loads device_profile_samples.json.
func LoadDeviceProfileSamples() ([]DeviceProfileSample, error) {
	var samples []DeviceProfileSample
	err := LoadVectorFile("device_profile_samples.json", &samples)
	return samples, err
}

// BackendConformanceVectors are the contents of backend_conformance_vectors.json.
type BackendConformanceVectors struct {
	SP80038A struct {
		Key           HexBytes `json:"key"`
		Plaintext     HexBytes `json:"plaintext"`
		CBCIV         HexBytes `json:"cbc_iv"`
		CBCCiphertext HexBytes `json:"cbc_ciphertext"`
		CTRCounter    HexBytes `json:"ctr_counter"`
		CTRCiphertext HexBytes `json:"ctr_ciphertext"`
	} `json:"sp800_38a"`
	CTRWraparound struct {
		Key         HexBytes `json:"key"`
		Counter     HexBytes `json:"counter"`
		Plaintext   HexBytes `json:"plaintext"`
		Ciphertext  HexBytes `json:"ciphertext"`
		NextCounter HexBytes `json:"next_counter"`
	} `json:"ctr_wraparound"`
	RFC8439 struct {
		Key             HexBytes `json:"key"`
		Nonce           HexBytes `json:"nonce"`
		AAD             HexBytes `json:"aad"`
		Plaintext       HexBytes `json:"plaintext"`
		Ciphertext      HexBytes `json:"ciphertext"`
		Tag             HexBytes `json:"tag"`
		EmptyMessageTag HexBytes `json:"empty_message_tag"`
	} `json:"rfc8439"`
	SHA []struct {
		Message HexBytes `json:"message"`
		SHA256  HexBytes `json:"sha256"`
		SHA512  HexBytes `json:"sha512"`
	} `json:"sha"`
	HMACSHA256 []struct {
		Key  HexBytes `json:"key"`
		Data HexBytes `json:"data"`
		MAC  HexBytes `json:"mac"`
	} `json:"hmac_sha256"`
	RFC7748 struct {
		Scalar       HexBytes `json:"scalar"`
		U            HexBytes `json:"u"`
		Output       HexBytes `json:"output"`
		AlicePrivate HexBytes `json:"alice_private"`
		AlicePublic  HexBytes `json:"alice_public"`
		BobPublic    HexBytes `json:"bob_public"`
		Shared       HexBytes `json:"shared"`
	} `json:"rfc7748"`
	RawRSA []struct {
		Modulus        HexBytes `json:"modulus"`
		PublicExponent HexBytes `json:"public_exponent"`
		Input          HexBytes `json:"input"`
		Output         HexBytes `json:"output"`
	} `json:"raw_rsa"`
	MLKEM768 struct {
		PublicKey    HexBytes `json:"public_key"`
		Coins        HexBytes `json:"coins"`
		Ciphertext   HexBytes `json:"ciphertext"`
		SharedSecret HexBytes `json:"shared_secret"`
	} `json:"ml_kem_768"`
}

// LoadBackendConformanceVectors loads backend_conformance_vectors.json.
func LoadBackendConformanceVectors() (*BackendConformanceVectors, error) {
	var vectors BackendConformanceVectors
	err := LoadVectorFile("backend_conformance_vectors.json", &vectors)
	return &vectors, err
}

// PrimitiveVectors are the contents of primitive_vectors.json.
type PrimitiveVectors struct {
	CMAC struct {
		Key         HexBytes `json:"key"`
		Subkey1     HexBytes `json:"subkey_1"`
		Subkey2     HexBytes `json:"subkey_2"`
		FullMessage HexBytes `json:"full_message"`
		Cases       []struct {
			MessageLength int      `json:"message_length"`
			MAC           HexBytes `json:"mac"`
		} `json:"cases"`
	} `json:"cmac"`
	EAX []struct {
		Key        HexBytes `json:"key"`
		Nonce      HexBytes `json:"nonce"`
		Message    HexBytes `json:"message"`
		Ciphertext HexBytes `json:"ciphertext"`
		Tag        HexBytes `json:"tag"`
	} `json:"eax"`
	SymmetricCipherdicts []struct {
		CipherAlgo string   `json:"cipher_algo"`
		Key        HexBytes `json:"key"`
		IVOrNonce  HexBytes `json:"iv_or_nonce"`
		Plaintext  HexBytes `json:"plaintext"`
		Ciphertext HexBytes `json:"ciphertext"`
		Tag        HexBytes `json:"tag"`
	} `json:"symmetric_cipherdicts"`
	HKDFSHA256 []struct {
		IKM    HexBytes `json:"ikm"`
		Salt   HexBytes `json:"salt"`
		Info   HexBytes `json:"info"`
		Length int      `json:"length"`
		PRK    HexBytes `json:"prk"`
		OKM    HexBytes `json:"okm"`
	} `json:"hkdf_sha256"`
	RFC9180 struct {
		Info         HexBytes `json:"info"`
		SKEm         HexBytes `json:"skem"`
		PKRm         HexBytes `json:"pkrm"`
		Enc          HexBytes `json:"enc"`
		SharedSecret HexBytes `json:"shared_secret"`
		Key          HexBytes `json:"key"`
		BaseNonce    HexBytes `json:"base_nonce"`
		Plaintext    HexBytes `json:"plaintext"`
		AAD          HexBytes `json:"aad"`
		Ciphertext   HexBytes `json:"ciphertext"`
	} `json:"rfc9180"`
	HPKEX25519 struct {
		PublicKey       HexBytes `json:"public_key"`
		EphemeralScalar HexBytes `json:"ephemeral_scalar"`
		Plaintext       HexBytes `json:"plaintext"`
		Enc             HexBytes `json:"enc"`
		Sealed          HexBytes `json:"sealed"`
	} `json:"hpke_x25519"`
	HPKEMLKEM768 struct {
		PublicKey HexBytes `json:"public_key"`
		Coins     HexBytes `json:"coins"`
		Plaintext HexBytes `json:"plaintext"`
		Enc       HexBytes `json:"enc"`
		Sealed    HexBytes `json:"sealed"`
	} `json:"hpke_ml_kem_768"`
	RSAOAEP struct {
		Modulus        HexBytes `json:"modulus"`
		PublicExponent HexBytes `json:"public_exponent"`
		Message        HexBytes `json:"message"`
		Seed           HexBytes `json:"seed"`
		EncodedMessage HexBytes `json:"encoded_message"`
		Ciphertext     HexBytes `json:"ciphertext"`
	} `json:"rsa_oaep"`
	Shamir struct {
		ThresholdCount int        `json:"threshold_count"`
		ShardCount     int        `json:"shard_count"`
		Secret         HexBytes   `json:"secret"`
		Coefficients   HexBytes   `json:"coefficients"`
		Shards         []HexBytes `json:"shards"`
	} `json:"shamir"`
}

// LoadPrimitiveVectors loads primitive_vectors.json.
func LoadPrimitiveVectors() (*PrimitiveVectors, error) {
	var vectors PrimitiveVectors
	err := LoadVectorFile("primitive_vectors.json", &vectors)
	return &vectors, err
}
