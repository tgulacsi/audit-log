// Copyright 2017, 2021 Tamás Gulácsi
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

package main_test

import (
	"io"
	"os"
	"testing"
	"time"

	"github.com/UNO-SOFT/zlog/v2"
	"github.com/tgulacsi/audit-log/auditlog"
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
			verifyingKey, err := auditlog.NewVerifyingKey(key.Algorithm(), key.PublicKey())
			if err != nil {
				t.Fatal(err)
			}

			fh, err := os.CreateTemp("", "audit-")
			if err != nil {
				t.Fatal(err)
			}
			defer os.Remove(fh.Name())

			logger := zlog.NewT(t).SLog()
			aw, err := auditlog.NewAuthenticatingWriterWithKey(fh, key, time.Hour, logger)
			if err != nil {
				fh.Close()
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
			defer fh.Close()
			if err := auditlog.DumpWithKey(io.Discard, fh, verifyingKey, logger); err != nil {
				t.Fatal(err)
			}
		})
	}
}
