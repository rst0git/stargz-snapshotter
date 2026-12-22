/*
   Copyright The containerd Authors.

   Licensed under the Apache License, Version 2.0 (the "License");
   you may not use this file except in compliance with the License.
   You may obtain a copy of the License at

       http://www.apache.org/licenses/LICENSE-2.0

   Unless required by applicable law or agreed to in writing, software
   distributed under the License is distributed on an "AS IS" BASIS,
   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
   See the License for the specific language governing permissions and
   limitations under the License.
*/

package readtrace

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"

	digest "github.com/opencontainers/go-digest"
)

func TestIncompleteTrace(t *testing.T) {
	for _, test := range []string{"error", "pending", "limit"} {
		t.Run(test, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "trace")
			id := digest.FromString("run")
			r, err := New(path, id)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := New(path, id); !errors.Is(err, os.ErrExist) {
				t.Fatalf("overwrote output: %v", err)
			}
			start := r.Begin()
			switch test {
			case "error":
				r.End(start, Event{}, io.ErrUnexpectedEOF)
			case "limit":
				r.remaining = 1
				r.End(start, Event{}, nil)
			}
			if err := r.Close(); err == nil {
				t.Fatal("closed an incomplete trace without an error")
			}
			if test == "pending" {
				r.End(start, Event{}, nil)
			}
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if bytes.Contains(data, []byte(`"kind":"end"`)) {
				t.Fatalf("sealed incomplete trace: %s", data)
			}
		})
	}
}
