// Copyright 2017, 2023 Tamás Gulácsi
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

package auditlog_test

import (
	"bytes"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/UNO-SOFT/zlog/v2"
	"github.com/tgulacsi/audit-log/auditlog"
	"golang.org/x/crypto/ed25519"
)

func TestAudit(t *testing.T) {
	for _, alg := range []string{
		auditlog.AlgorithmEd25519,
		auditlog.AlgorithmMLDSA44,
		auditlog.AlgorithmMLDSA65,
		auditlog.AlgorithmMLDSA87,
	} {
		t.Run(alg, func(t *testing.T) {
			key, err := auditlog.GenerateSigningKey(alg)
			if err != nil {
				t.Fatal(err)
			}
			dumpLog(t, writeLog(t, key), key)
		})
	}
}

func TestAuditFormat(t *testing.T) {
	edKey, err := auditlog.GenerateSigningKey(auditlog.AlgorithmEd25519)
	if err != nil {
		t.Fatal(err)
	}
	if b := readFile(t, writeLog(t, edKey)); bytes.Contains(b, []byte(`"algorithm"`)) {
		t.Error("ed25519 log has an algorithm field; it must stay compatible with logs written before algorithm metadata existed")
	}

	mlKey, err := auditlog.GenerateSigningKey(auditlog.AlgorithmMLDSA44)
	if err != nil {
		t.Fatal(err)
	}
	if b := readFile(t, writeLog(t, mlKey)); !bytes.Contains(b, []byte(`"algorithm":"mldsa44"`)) {
		t.Error("ML-DSA log is missing the algorithm field")
	}
}

func TestAuditMismatch(t *testing.T) {
	logger := zlog.NewT(t).SLog()
	key, err := auditlog.GenerateSigningKey(auditlog.AlgorithmEd25519)
	if err != nil {
		t.Fatal(err)
	}
	name := writeLog(t, key)

	otherKey, err := auditlog.GenerateSigningKey(auditlog.AlgorithmEd25519)
	if err != nil {
		t.Fatal(err)
	}
	other, err := auditlog.NewVerifyingKey(otherKey.Algorithm(), otherKey.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	if err := dumpLogWith(t, name, other, logger); !errors.Is(err, auditlog.ErrPubKeyMismatch) {
		t.Errorf("wrong key: got %v, want %v", err, auditlog.ErrPubKeyMismatch)
	}

	algMismatch := bogusVerifyingKey{algorithm: auditlog.AlgorithmMLDSA65, publicKey: key.PublicKey()}
	if err := dumpLogWith(t, name, algMismatch, logger); !errors.Is(err, auditlog.ErrAlgorithmMismatch) {
		t.Errorf("algorithm mismatch: got %v, want %v", err, auditlog.ErrAlgorithmMismatch)
	}

	if err := dumpLogWith(t, name, nil, logger); !errors.Is(err, auditlog.ErrAlgorithmMismatch) {
		t.Errorf("nil key: got %v, want %v", err, auditlog.ErrAlgorithmMismatch)
	}
}

func TestKeys(t *testing.T) {
	if n, err := auditlog.PrivateKeySize(""); err != nil || n != 64 {
		t.Errorf("ed25519 private key size: got %d, %v; want 64, nil", n, err)
	}
	if n, err := auditlog.PrivateKeySize(auditlog.AlgorithmMLDSA87); err != nil || n != 32 {
		t.Errorf("ML-DSA private key size: got %d, %v; want 32, nil", n, err)
	}
	if _, err := auditlog.PrivateKeySize("rsa"); !errors.Is(err, auditlog.ErrUnknownAlgorithm) {
		t.Errorf("unknown algorithm: got %v, want %v", err, auditlog.ErrUnknownAlgorithm)
	}
	if _, err := auditlog.NewSigningKey(auditlog.AlgorithmEd25519, make([]byte, 32)); err == nil {
		t.Error("short ed25519 private key accepted")
	}
	if _, err := auditlog.NewSigningKey(auditlog.AlgorithmMLDSA44, make([]byte, 64)); err == nil {
		t.Error("oversized ML-DSA seed accepted")
	}
	key, err := auditlog.GenerateSigningKey(auditlog.AlgorithmMLDSA65)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := auditlog.NewSigningKey(key.Algorithm(), key.PrivateKey()); err != nil {
		t.Errorf("round-trip ML-DSA private key: %v", err)
	}
	if _, err := auditlog.NewVerifyingKey("", key.PublicKey()); err == nil {
		t.Error("ML-DSA public key accepted as legacy ed25519")
	}
	if _, err := auditlog.NewVerifyingKey(key.Algorithm(), key.PublicKey()[:2]); err == nil {
		t.Error("short ML-DSA public key accepted")
	}
}

func TestLegacyEd25519(t *testing.T) {
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = byte(i)
	}
	privateKey := ed25519.NewKeyFromSeed(seed)
	publicKey := privateKey.Public().(ed25519.PublicKey)
	logger := zlog.NewT(t).SLog()

	fh, err := os.CreateTemp("", "audit-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Remove(fh.Name()) })
	aw, err := auditlog.NewAuthenticatingWriter(fh, privateKey, time.Hour, logger)
	if err != nil {
		t.Fatal(err)
	}
	if err := aw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := fh.Close(); err != nil {
		t.Fatal(err)
	}
	if fh, err = os.Open(fh.Name()); err != nil {
		t.Fatal(err)
	}
	if err := auditlog.Dump(io.Discard, fh, publicKey, logger); err != nil {
		t.Fatal(err)
	}
	if err := fh.Close(); err != nil {
		t.Fatal(err)
	}

	for _, name := range []string{"legacy.log", "legacy.log.gz"} {
		t.Run(name, func(t *testing.T) {
			fh, err := os.Open("testdata/" + name)
			if err != nil {
				t.Fatal(err)
			}
			defer fh.Close()
			var out bytes.Buffer
			if err := auditlog.Dump(&out, fh, publicKey, logger); err != nil {
				t.Fatal(err)
			}
			if !bytes.Contains(out.Bytes(), []byte("map[legacy:[yes]]")) {
				t.Errorf("missing legacy message in %q", out.String())
			}
		})
	}
}

func TestSignVerify(t *testing.T) {
	for _, alg := range []string{
		auditlog.AlgorithmEd25519,
		auditlog.AlgorithmMLDSA44,
		auditlog.AlgorithmMLDSA65,
		auditlog.AlgorithmMLDSA87,
	} {
		t.Run(alg, func(t *testing.T) {
			key, err := auditlog.GenerateSigningKey(alg)
			if err != nil {
				t.Fatal(err)
			}
			message := []byte("message")
			signature, err := key.Sign(message)
			if err != nil {
				t.Fatal(err)
			}
			verifyingKey, err := auditlog.NewVerifyingKey(key.Algorithm(), key.PublicKey())
			if err != nil {
				t.Fatal(err)
			}
			if err := verifyingKey.Verify(message, signature); err != nil {
				t.Fatal(err)
			}
			tampered := bytes.Clone(signature)
			tampered[0] ^= 1
			if err := verifyingKey.Verify(message, tampered); !errors.Is(err, auditlog.ErrSigMismatch) {
				t.Errorf("tampered signature: got %v, want %v", err, auditlog.ErrSigMismatch)
			}
		})
	}
}

func TestSigningKeyCopiesInput(t *testing.T) {
	for _, alg := range []string{
		auditlog.AlgorithmEd25519,
		auditlog.AlgorithmMLDSA44,
		auditlog.AlgorithmMLDSA65,
		auditlog.AlgorithmMLDSA87,
	} {
		t.Run(alg, func(t *testing.T) {
			original, err := auditlog.GenerateSigningKey(alg)
			if err != nil {
				t.Fatal(err)
			}
			serialized := original.PrivateKey()
			key, err := auditlog.NewSigningKey(alg, serialized)
			if err != nil {
				t.Fatal(err)
			}
			want := key.PublicKey()
			serialized[len(serialized)-1] ^= 1
			if got := key.PublicKey(); !bytes.Equal(got, want) {
				t.Error("parsed key changed after the input buffer was modified")
			}
		})
	}
}

func TestWriteAfterClose(t *testing.T) {
	key, err := auditlog.GenerateSigningKey(auditlog.AlgorithmMLDSA44)
	if err != nil {
		t.Fatal(err)
	}
	fh, err := os.CreateTemp("", "audit-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Remove(fh.Name()) })
	t.Cleanup(func() { fh.Close() })
	aw, err := auditlog.NewAuthenticatingWriterWithKey(fh, key, time.Hour, zlog.NewT(t).SLog())
	if err != nil {
		t.Fatal(err)
	}
	if err := aw.Close(); err != nil {
		t.Fatal(err)
	}
	before := readFile(t, fh.Name())
	if err := aw.WriteMessage(auditlog.Message{}); !errors.Is(err, auditlog.ErrClosed) {
		t.Errorf("post-close write: got %v, want %v", err, auditlog.ErrClosed)
	}
	if after := readFile(t, fh.Name()); !bytes.Equal(after, before) {
		t.Error("post-close write changed the log")
	}
	if err := aw.Close(); err != nil {
		t.Errorf("second Close: %v", err)
	}
}

func TestFileWriterCloseFinishesGzip(t *testing.T) {
	for _, name := range []string{"audit.log", "audit.log.gz"} {
		t.Run(name, func(t *testing.T) {
			key, err := auditlog.GenerateSigningKey(auditlog.AlgorithmEd25519)
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(t.TempDir(), name)
			logger := zlog.NewT(t).SLog()
			aw, err := auditlog.NewAuthenticatingFileWriterWithKey(path, key, time.Hour, logger)
			if err != nil {
				t.Fatal(err)
			}
			if err := aw.WriteMessage(auditlog.Message{
				Time:   time.Now(),
				Source: "test",
				Values: map[string][]string{"foo": {"bar"}},
			}); err != nil {
				t.Fatal(err)
			}
			// Close is all the server does before exiting (it calls log.Fatalf
			// right after), so the file must be complete without any further
			// close of the underlying file.
			if err := aw.Close(); err != nil {
				t.Fatal(err)
			}
			verifyingKey, err := auditlog.NewVerifyingKey(key.Algorithm(), key.PublicKey())
			if err != nil {
				t.Fatal(err)
			}
			fh, err := os.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer fh.Close()
			var out bytes.Buffer
			if err := auditlog.DumpWithKey(&out, fh, verifyingKey, logger); err != nil {
				t.Fatalf("dump after Close: %v", err)
			}
			if !bytes.Contains(out.Bytes(), []byte("map[foo:[bar]]")) {
				t.Errorf("missing message in %q", out.String())
			}
		})
	}
}

func TestCloseTimeout(t *testing.T) {
	base, err := auditlog.GenerateSigningKey(auditlog.AlgorithmEd25519)
	if err != nil {
		t.Fatal(err)
	}
	key := &blockingSigningKey{
		SigningKey: base,
		started:    make(chan struct{}),
		release:    make(chan struct{}),
	}
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(key.release) }) }
	t.Cleanup(release)

	fh, err := os.CreateTemp("", "audit-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Remove(fh.Name()) })
	t.Cleanup(func() { fh.Close() })
	aw, err := auditlog.NewAuthenticatingWriterWithKey(fh, key, time.Hour, zlog.NewT(t).SLog())
	if err != nil {
		t.Fatal(err)
	}
	closeResult := make(chan error, 1)
	go func() { closeResult <- aw.Close() }()
	select {
	case <-key.started:
	case <-time.After(5 * time.Second):
		t.Fatal("final signing did not start")
	}
	select {
	case err := <-closeResult:
		if !errors.Is(err, auditlog.ErrCloseTimeout) {
			t.Errorf("Close: got %v, want %v", err, auditlog.ErrCloseTimeout)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Close did not time out")
	}
	if err := aw.WriteMessage(auditlog.Message{}); !errors.Is(err, auditlog.ErrClosed) {
		t.Errorf("write after timeout: got %v, want %v", err, auditlog.ErrClosed)
	}
	release()
	if err := aw.Close(); err != nil {
		t.Errorf("Close after releasing signer: %v", err)
	}
}

func TestSigningErrors(t *testing.T) {
	for _, tc := range []struct {
		name      string
		failAfter int32
		periodic  bool
	}{
		{name: "initial", failAfter: 0},
		{name: "periodic", failAfter: 1, periodic: true},
		{name: "close", failAfter: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base, err := auditlog.GenerateSigningKey(auditlog.AlgorithmEd25519)
			if err != nil {
				t.Fatal(err)
			}
			want := errors.New("test signing failure")
			var failed chan struct{}
			if tc.periodic {
				failed = make(chan struct{})
			}
			key := &failingSigningKey{
				SigningKey: base,
				err:        want,
				failAfter:  tc.failAfter,
				failed:     failed,
			}
			fh, err := os.CreateTemp("", "audit-")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { os.Remove(fh.Name()) })
			t.Cleanup(func() { fh.Close() })

			period := time.Hour
			if tc.periodic {
				period = time.Millisecond
			}
			aw, err := auditlog.NewAuthenticatingWriterWithKey(fh, key, period, zlog.NewT(t).SLog())
			if tc.failAfter == 0 {
				if !errors.Is(err, want) {
					t.Fatalf("constructor: got %v, want %v", err, want)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if failed != nil {
				select {
				case <-failed:
				case <-time.After(5 * time.Second):
					t.Fatal("signing did not fail")
				}
				if err := aw.WriteMessage(auditlog.Message{}); !errors.Is(err, want) {
					t.Errorf("write during signing failure: got %v, want %v", err, want)
				}
			}
			if err := aw.Close(); !errors.Is(err, want) {
				t.Errorf("Close: got %v, want %v", err, want)
			}
			if err := aw.Err(); !errors.Is(err, want) {
				t.Errorf("Err: got %v, want %v", err, want)
			}
			if err := aw.Close(); !errors.Is(err, want) {
				t.Errorf("second Close: got %v, want %v", err, want)
			}
		})
	}
}

type blockingSigningKey struct {
	auditlog.SigningKey
	calls   atomic.Int32
	started chan struct{}
	release chan struct{}
	once    sync.Once
}

func (k *blockingSigningKey) Sign(message []byte) ([]byte, error) {
	if k.calls.Add(1) > 1 {
		k.once.Do(func() { close(k.started) })
		<-k.release
	}
	return k.SigningKey.Sign(message)
}

type failingSigningKey struct {
	auditlog.SigningKey
	err       error
	failAfter int32
	calls     atomic.Int32
	failed    chan struct{}
	once      sync.Once
}

func (k *failingSigningKey) Sign(message []byte) ([]byte, error) {
	if k.calls.Add(1) > k.failAfter {
		if k.failed != nil {
			k.once.Do(func() { close(k.failed) })
		}
		return nil, k.err
	}
	return k.SigningKey.Sign(message)
}

type bogusVerifyingKey struct {
	algorithm string
	publicKey []byte
}

func (v bogusVerifyingKey) Algorithm() string        { return v.algorithm }
func (v bogusVerifyingKey) PublicKey() []byte        { return v.publicKey }
func (v bogusVerifyingKey) Verify(_, _ []byte) error { return nil }

func writeLog(t *testing.T, key auditlog.SigningKey) string {
	t.Helper()
	fh, err := os.CreateTemp("", "audit-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Remove(fh.Name()) })

	aw, err := auditlog.NewAuthenticatingWriterWithKey(fh, key, time.Hour, zlog.NewT(t).SLog())
	if err != nil {
		fh.Close()
		t.Fatal(err)
	}
	if err := aw.WriteMessage(auditlog.Message{
		Time:   time.Now(),
		Source: "test",
		Values: map[string][]string{"foo": {"bar"}},
	}); err != nil {
		t.Fatal(err)
	}
	if err := aw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := fh.Close(); err != nil {
		t.Fatal(err)
	}
	return fh.Name()
}

func dumpLog(t *testing.T, name string, key auditlog.SigningKey) {
	t.Helper()
	verifyingKey, err := auditlog.NewVerifyingKey(key.Algorithm(), key.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	if err := dumpLogWith(t, name, verifyingKey, zlog.NewT(t).SLog()); err != nil {
		t.Fatal(err)
	}
}

func dumpLogWith(t *testing.T, name string, key auditlog.VerifyingKey, logger *slog.Logger) error {
	t.Helper()
	fh, err := os.Open(name)
	if err != nil {
		t.Fatal(err)
	}
	defer fh.Close()
	return auditlog.DumpWithKey(io.Discard, fh, key, logger)
}

func readFile(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
