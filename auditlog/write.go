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

package auditlog

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"log/slog"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ed25519"
)

const (
	DefaultStampingPeriod = 10 * time.Second
	closeTimeout          = 6 * time.Second
)

var (
	ErrClosed       = errors.New("writer closed")
	ErrCloseTimeout = errors.New("close timeout")
)

type writeSyncer interface {
	io.Writer
	Sync() error
}
type framedWriter struct {
	hash.Hash
	w writeSyncer
	*slog.Logger
}

func (w *framedWriter) Sync() error { return w.w.Sync() }

func (w *framedWriter) Write(p []byte) (int, error) {
	if _, err := fmt.Fprintf(w.w, "%05d:", len(p)); err != nil {
		return 0, err
	}
	n, err := w.w.Write(p)
	if n > 0 {
		w.Hash.Write(p[:n])
	}
	return n, err
}

type authenticatingWriter struct {
	*framedWriter
	buf *bytes.Buffer
	err error

	done       chan struct{}
	stopped    chan struct{}
	closeOnce  sync.Once
	finishOnce sync.Once
	closed     atomic.Bool
	closer     io.Closer
	closeErr   error
	sync.Mutex

	Sign func([]byte) ([]byte, error)
	*slog.Logger
}

func (aw *authenticatingWriter) Err() error {
	aw.Lock()
	defer aw.Unlock()
	return aw.err
}

func (aw *authenticatingWriter) WriteMessage(msg Message) error {
	if aw.closed.Load() {
		return ErrClosed
	}
	aw.Lock()
	defer aw.Unlock()
	if aw.err != nil {
		return aw.err
	}
	if aw.closed.Load() {
		return ErrClosed
	}
	aw.buf.Reset()
	if err := json.NewEncoder(aw.buf).Encode(WrappedMessage{Message: msg}); err != nil {
		return err
	}

	if _, err := aw.framedWriter.Write(aw.buf.Bytes()); err != nil {
		return err
	}
	return nil
}

func (aw *authenticatingWriter) Close() error {
	aw.closeOnce.Do(func() {
		aw.closed.Store(true)
		close(aw.done)
	})
	select {
	case <-aw.stopped:
	case <-time.After(closeTimeout):
		return fmt.Errorf("%w after %s", ErrCloseTimeout, closeTimeout)
	}
	// The final stamp only flushes the writer (for a gzip file that means
	// the deflate stream); the gzip trailer is written by Close, so an
	// owned file must be closed here or readers end with unexpected EOF.
	aw.finishOnce.Do(func() {
		aw.closeErr = aw.Err()
		if aw.closer != nil {
			if err := aw.closer.Close(); err != nil && aw.closeErr == nil {
				aw.closeErr = err
			}
		}
	})
	return aw.closeErr
}

func NewAuthenticatingFileWriter(fn string, privateKey ed25519.PrivateKey, stampingPeriod time.Duration, logger *slog.Logger) (*authenticatingWriter, error) {
	key, err := NewSigningKey(AlgorithmEd25519, privateKey)
	if err != nil {
		return nil, err
	}
	return NewAuthenticatingFileWriterWithKey(fn, key, stampingPeriod, logger)
}

func NewAuthenticatingFileWriterWithKey(fn string, key SigningKey, stampingPeriod time.Duration, logger *slog.Logger) (*authenticatingWriter, error) {
	fh, err := os.OpenFile(fn, os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0600)
	if err != nil {
		return nil, fmt.Errorf("%q: %w", fn, err)
	}
	w := writeSyncer(fh)
	if strings.HasSuffix(fn, ".gz") {
		w = gzipWriteSyncer{fh: fh, gw: gzip.NewWriter(fh)}
	}

	aw, err := NewAuthenticatingWriterWithKey(w, key, stampingPeriod, logger)
	if err != nil {
		if closer, ok := w.(io.Closer); ok {
			_ = closer.Close()
		} else {
			_ = fh.Close()
		}
		return nil, err
	}
	aw.closer, _ = w.(io.Closer)
	return aw, nil
}

func NewAuthenticatingWriter(w writeSyncer, privateKey ed25519.PrivateKey, stampingPeriod time.Duration, logger *slog.Logger) (*authenticatingWriter, error) {
	key, err := NewSigningKey(AlgorithmEd25519, privateKey)
	if err != nil {
		return nil, err
	}
	return NewAuthenticatingWriterWithKey(w, key, stampingPeriod, logger)
}

func NewAuthenticatingWriterWithKey(w writeSyncer, key SigningKey, stampingPeriod time.Duration, logger *slog.Logger) (*authenticatingWriter, error) {
	if key == nil {
		return nil, errors.New("nil signing key")
	}
	if stampingPeriod == 0 {
		stampingPeriod = DefaultStampingPeriod
	}

	aw := &authenticatingWriter{
		framedWriter: &framedWriter{w: w, Hash: newHash(), Logger: logger},
		buf:          bytes.NewBuffer(make([]byte, 0, 1024)),
		done:         make(chan struct{}),
		stopped:      make(chan struct{}),

		Sign:   key.Sign,
		Logger: logger,
	}
	if _, err := aw.framedWriter.Write([]byte(Preamble)); err != nil {
		return nil, fmt.Errorf("write preamble: %w", err)
	}
	pubKey := PubKey{
		PublicKey:      key.PublicKey(),
		StampingPeriod: stampingPeriod,
	}
	if alg := key.Algorithm(); alg != AlgorithmEd25519 {
		pubKey.Algorithm = alg
	}
	aw.buf.Reset()
	if err := json.NewEncoder(aw.buf).Encode(pubKey); err != nil {
		return nil, fmt.Errorf("marshal public key: %w", err)
	}
	_, err := aw.framedWriter.Write(aw.buf.Bytes())
	if err != nil {
		return nil, err
	}

	var stamp Stamp
	if err := aw.stamp(&stamp, time.Now()); err != nil {
		return nil, fmt.Errorf("initial stamp: %w", err)
	}
	go aw.periodicStamper(stampingPeriod)

	return aw, nil
}
func (aw *authenticatingWriter) periodicStamper(period time.Duration) {
	defer close(aw.stopped)
	var stamp Stamp
	ticks := time.NewTicker(period)
	defer ticks.Stop()
	for {
		select {
		case <-aw.done:
			_ = aw.stamp(&stamp, time.Time{})
			return

		case t := <-ticks.C:
			if err := aw.stamp(&stamp, t); err != nil {
				return
			}
		}
	}
}

func (aw *authenticatingWriter) stamp(s *Stamp, t time.Time) (retErr error) {
	if s == nil {
		s = new(Stamp)
	}
	aw.Lock()
	defer func() {
		if retErr != nil && aw.err == nil {
			aw.err = retErr
		}
		aw.Unlock()
	}()

	// timestamp
	if !t.IsZero() {
		aw.buf.Reset()
		if err := json.NewEncoder(aw.buf).Encode(TimeStamp{Time: t}); err != nil {
			return err
		}
		if _, err := aw.framedWriter.Write(aw.buf.Bytes()); err != nil {
			return err
		}
	}

	// signature
	s.Hash = aw.framedWriter.Hash.Sum(s.Hash[:0])
	aw.framedWriter.Hash.Reset()
	signature, err := aw.Sign(s.Hash)
	if err != nil {
		return fmt.Errorf("sign %#v: %w", s.Hash, err)
	}
	s.Signature = signature
	aw.buf.Reset()
	if err := json.NewEncoder(aw.buf).Encode(WrappedStamp{Stamp: *s}); err != nil {
		return fmt.Errorf("encode %#v: %w", *s, err)
	}
	if _, err := aw.framedWriter.Write(aw.buf.Bytes()); err != nil {
		return err
	}
	if err := aw.framedWriter.Sync(); err != nil {
		return err
	}
	return nil
}

type PubKey struct {
	PublicKey      ed25519.PublicKey `json:"publicKey"`
	StampingPeriod time.Duration     `json:"stampingPeriod"`
	// Algorithm is empty for ed25519 (the default, matching logs written
	// before algorithm metadata existed).
	Algorithm string `json:"algorithm,omitempty"`
}

type WrappedMessage struct {
	Message Message `json:"message"`
}
type Message struct {
	Time   time.Time           `json:"time"`
	Source string              `json:"source"`
	Values map[string][]string `json:"values"`
}

type TimeStamp struct {
	Time time.Time `json:"time"`
}

type WrappedStamp struct {
	Stamp Stamp `json:"stamp"`
}
type Stamp struct {
	Hash      []byte `json:"hash"`
	Signature []byte `json:"signature"`
}

var _ = writeSyncer(gzipWriteSyncer{})

type gzipWriteSyncer struct {
	fh writeSyncCloser
	gw *gzip.Writer
}

type writeSyncCloser interface {
	writeSyncer
	io.Closer
}

func (gws gzipWriteSyncer) Write(p []byte) (int, error) {
	return gws.gw.Write(p)
}
func (gws gzipWriteSyncer) Close() error {
	err := gws.gw.Close()
	if closeErr := gws.fh.Close(); closeErr != nil && err == nil {
		err = closeErr
	}
	return err
}
func (gws gzipWriteSyncer) Sync() error {
	if err := gws.gw.Flush(); err != nil {
		return err
	}
	return gws.fh.Sync()
}

// vim: set fileencoding=utf-8 noet:
