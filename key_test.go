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

package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/tgulacsi/audit-log/auditlog"
)

func TestLoadSigningKey(t *testing.T) {
	for _, alg := range []string{auditlog.AlgorithmEd25519, auditlog.AlgorithmMLDSA44} {
		t.Run(alg, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "audit.key")
			first, err := loadSigningKey(alg, path)
			if err != nil {
				t.Fatal(err)
			}
			info, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			keySize, err := auditlog.PrivateKeySize(alg)
			if err != nil {
				t.Fatal(err)
			}
			if info.Size() != int64(keySize) {
				t.Errorf("key size: got %d, want %d", info.Size(), keySize)
			}
			if got := info.Mode().Perm(); got != 0400 {
				t.Errorf("key mode: got %04o, want 0400", got)
			}
			contents, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			second, err := loadSigningKey(alg, path)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(first.PublicKey(), second.PublicKey()) {
				t.Error("public key changed after reload")
			}
			after, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(contents, after) {
				t.Error("key file changed after reload")
			}
		})
	}
}

func TestLoadSigningKeyErrors(t *testing.T) {
	t.Run("unknown algorithm", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "audit.key")
		if _, err := loadSigningKey("rsa", path); !errors.Is(err, auditlog.ErrUnknownAlgorithm) {
			t.Fatalf("got %v, want %v", err, auditlog.ErrUnknownAlgorithm)
		}
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("key file created for unknown algorithm: %v", err)
		}
	})

	t.Run("wrong size", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "audit.key")
		contents := []byte("not a key")
		if err := os.WriteFile(path, contents, 0400); err != nil {
			t.Fatal(err)
		}
		if _, err := loadSigningKey(auditlog.AlgorithmMLDSA44, path); err == nil {
			t.Fatal("wrong-sized key accepted")
		}
		after, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(contents, after) {
			t.Error("wrong-sized key was overwritten")
		}
	})

	t.Run("read error", func(t *testing.T) {
		if _, err := loadSigningKey(auditlog.AlgorithmEd25519, t.TempDir()); err == nil {
			t.Fatal("directory accepted as a key file")
		}
	})
}
