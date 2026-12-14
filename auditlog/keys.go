// Copyright 2026 Tamás Gulácsi
//
//
//    Licensed under the Apache License, Version 2.0 (the "License");
//    you may not use this file except in compliance with the License.
//    You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
//    Unless required by applicable law or agreed to in writing, software
//    distributed under the License is distributed on an "AS IS" BASIS,
//    WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
//    See the License for the specific language governing permissions and
//    limitations under the License.

package auditlog

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"errors"
	"fmt"
	"strings"
)

// ErrUnknownAlgorithm is returned for an unknown signing algorithm.
var ErrUnknownAlgorithm = errors.New("unknown signing algorithm")

// Signing algorithm identifiers stored in the log's public key record.
//
// AlgorithmEd25519 is the default: logs without an "algorithm" field (all logs
// written before ML-DSA support) are ed25519-signed.
const (
	AlgorithmEd25519 = "ed25519"
	AlgorithmMLDSA44 = "mldsa44"
	AlgorithmMLDSA65 = "mldsa65"
	AlgorithmMLDSA87 = "mldsa87"
)

// SigningKey signs the running hash at each stamping period.
type SigningKey interface {
	Algorithm() string
	PublicKey() []byte
	// PrivateKey returns the serialized private key (the ed25519 private key,
	// or the ML-DSA seed).
	PrivateKey() []byte
	Sign(message []byte) ([]byte, error)
}

// VerifyingKey verifies the signature of the running hash.
type VerifyingKey interface {
	Algorithm() string
	PublicKey() []byte
	Verify(message, signature []byte) error
}

// PrivateKeySize returns the expected length of the serialized private key for
// algorithm. It does not generate a key.
func PrivateKeySize(algorithm string) (int, error) {
	switch alg := normalizeAlgorithm(algorithm); alg {
	case AlgorithmEd25519:
		return ed25519.PrivateKeySize, nil
	case AlgorithmMLDSA44, AlgorithmMLDSA65, AlgorithmMLDSA87:
		return mldsa.PrivateKeySize, nil
	default:
		return 0, fmt.Errorf("%q: %w", algorithm, ErrUnknownAlgorithm)
	}
}

// GenerateSigningKey generates a new key for algorithm.
func GenerateSigningKey(algorithm string) (SigningKey, error) {
	alg := normalizeAlgorithm(algorithm)
	switch alg {
	case AlgorithmEd25519:
		_, privateKey, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, fmt.Errorf("generate ed25519 key: %w", err)
		}
		return ed25519SigningKey(privateKey), nil

	case AlgorithmMLDSA44, AlgorithmMLDSA65, AlgorithmMLDSA87:
		privateKey, err := mldsa.GenerateKey(mldsaParameters(alg))
		if err != nil {
			return nil, fmt.Errorf("generate %s key: %w", alg, err)
		}
		return mldsaSigningKey{algorithm: alg, key: privateKey}, nil

	default:
		return nil, fmt.Errorf("%q: %w", algorithm, ErrUnknownAlgorithm)
	}
}

// NewSigningKey parses a serialized private key (ed25519 private key, or
// ML-DSA seed) for algorithm.
func NewSigningKey(algorithm string, privateKey []byte) (SigningKey, error) {
	alg := normalizeAlgorithm(algorithm)
	switch alg {
	case AlgorithmEd25519:
		if len(privateKey) != ed25519.PrivateKeySize {
			return nil, fmt.Errorf("ed25519 private key: got %d bytes, want %d", len(privateKey), ed25519.PrivateKeySize)
		}
		return ed25519SigningKey(append(ed25519.PrivateKey(nil), privateKey...)), nil

	case AlgorithmMLDSA44, AlgorithmMLDSA65, AlgorithmMLDSA87:
		key, err := mldsa.NewPrivateKey(mldsaParameters(alg), privateKey)
		if err != nil {
			return nil, fmt.Errorf("parse %s private key: %w", alg, err)
		}
		return mldsaSigningKey{algorithm: alg, key: key}, nil

	default:
		return nil, fmt.Errorf("%q: %w", algorithm, ErrUnknownAlgorithm)
	}
}

// NewVerifyingKey parses a serialized public key for algorithm. An empty
// algorithm means ed25519, matching logs written before algorithm metadata.
func NewVerifyingKey(algorithm string, publicKey []byte) (VerifyingKey, error) {
	alg := normalizeAlgorithm(algorithm)
	switch alg {
	case AlgorithmEd25519:
		if len(publicKey) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("ed25519 public key: got %d bytes, want %d", len(publicKey), ed25519.PublicKeySize)
		}
		return ed25519VerifyingKey(append(ed25519.PublicKey(nil), publicKey...)), nil

	case AlgorithmMLDSA44, AlgorithmMLDSA65, AlgorithmMLDSA87:
		key, err := mldsa.NewPublicKey(mldsaParameters(alg), publicKey)
		if err != nil {
			return nil, fmt.Errorf("parse %s public key: %w", alg, err)
		}
		return mldsaVerifyingKey{algorithm: alg, key: key}, nil

	default:
		return nil, fmt.Errorf("%q: %w", algorithm, ErrUnknownAlgorithm)
	}
}

func normalizeAlgorithm(algorithm string) string {
	alg := strings.ToLower(strings.TrimSpace(algorithm))
	if alg == "" {
		return AlgorithmEd25519
	}
	return alg
}

func mldsaParameters(algorithm string) mldsa.Parameters {
	switch algorithm {
	case AlgorithmMLDSA44:
		return mldsa.MLDSA44()
	case AlgorithmMLDSA65:
		return mldsa.MLDSA65()
	case AlgorithmMLDSA87:
		return mldsa.MLDSA87()
	default:
		return mldsa.Parameters{}
	}
}

type ed25519SigningKey ed25519.PrivateKey

func (k ed25519SigningKey) Algorithm() string { return AlgorithmEd25519 }
func (k ed25519SigningKey) PublicKey() []byte {
	return append([]byte(nil), ed25519.PrivateKey(k).Public().(ed25519.PublicKey)...)
}
func (k ed25519SigningKey) PrivateKey() []byte { return append([]byte(nil), k...) }
func (k ed25519SigningKey) Sign(message []byte) ([]byte, error) {
	return ed25519.Sign(ed25519.PrivateKey(k), message), nil
}

type ed25519VerifyingKey ed25519.PublicKey

func (k ed25519VerifyingKey) Algorithm() string { return AlgorithmEd25519 }
func (k ed25519VerifyingKey) PublicKey() []byte { return append([]byte(nil), k...) }
func (k ed25519VerifyingKey) Verify(message, signature []byte) error {
	if !ed25519.Verify(ed25519.PublicKey(k), message, signature) {
		return ErrSigMismatch
	}
	return nil
}

type mldsaSigningKey struct {
	algorithm string
	key       *mldsa.PrivateKey
}

func (k mldsaSigningKey) Algorithm() string { return k.algorithm }
func (k mldsaSigningKey) PublicKey() []byte {
	return append([]byte(nil), k.key.PublicKey().Bytes()...)
}
func (k mldsaSigningKey) PrivateKey() []byte { return append([]byte(nil), k.key.Bytes()...) }
func (k mldsaSigningKey) Sign(message []byte) ([]byte, error) {
	return k.key.SignDeterministic(message, nil)
}

type mldsaVerifyingKey struct {
	algorithm string
	key       *mldsa.PublicKey
}

func (k mldsaVerifyingKey) Algorithm() string { return k.algorithm }
func (k mldsaVerifyingKey) PublicKey() []byte { return append([]byte(nil), k.key.Bytes()...) }
func (k mldsaVerifyingKey) Verify(message, signature []byte) error {
	if err := mldsa.Verify(k.key, message, signature, nil); err != nil {
		return fmt.Errorf("%w: %w", ErrSigMismatch, err)
	}
	return nil
}

// vim: set fileencoding=utf-8 noet:
