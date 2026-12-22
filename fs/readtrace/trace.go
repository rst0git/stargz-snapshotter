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

// Package readtrace traces FUSE reads and compressed cache misses in an isolated filesystem.
package readtrace

import (
	"bufio"
	_ "crypto/sha256" // Register SHA-256 for digest validation.
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sync"
	"time"
	"unicode/utf8"

	digest "github.com/opencontainers/go-digest"
)

// A Range is a half-open byte interval in a compressed blob.
type Range struct {
	Offset int64 `json:"offset"`
	Size   int64 `json:"size"`
}

// Event describes one completed file read or one fetch, possibly multipart.
// Offsets for file reads are relative to the uncompressed file.
type Event struct {
	Kind      string        `json:"kind"`
	Layer     digest.Digest `json:"layer"`
	Start     int64         `json:"startNs"`
	Duration  int64         `json:"durationNs"`
	Path      string        `json:"path,omitempty"`
	Offset    int64         `json:"offset"`
	Size      int64         `json:"size"`
	ChunkSize int64         `json:"chunkSize,omitempty"`
	Misses    int           `json:"misses,omitempty"`
	Ranges    []Range       `json:"ranges,omitempty"`
}

// Recorder belongs to one filesystem. Trace errors invalidate the recording,
// but must never turn a successful file read into an error.
type Recorder struct {
	mu        sync.Mutex
	file      *os.File
	out       *bufio.Writer
	start     time.Time
	remaining int
	events    int
	active    int
	err       error
}

// New opens a private, bounded JSONL file. The caller supplies an opaque
// digest identifying the run and closes the recorder after unmounting.
func New(path string, id digest.Digest) (*Recorder, error) {
	if err := id.Validate(); err != nil {
		return nil, fmt.Errorf("invalid read trace ID: %w", err)
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return nil, err
	}
	r := &Recorder{file: file, out: bufio.NewWriterSize(file, 64<<10), start: time.Now(), remaining: 256 << 20}
	r.write(map[string]any{"kind": "start", "version": 1, "id": id, "unixNs": r.start.UnixNano()})
	if r.err != nil {
		file.Close()
		return nil, r.err
	}
	return r, nil
}

func (r *Recorder) write(v any) {
	if r.err != nil {
		return
	}
	line, err := json.Marshal(v)
	if err != nil {
		r.err = err
		return
	}
	r.remaining -= len(line) + 1
	if r.remaining < 0 {
		r.err = errors.New("read trace size limit exceeded")
		return
	}
	_, r.err = r.out.Write(append(line, '\n'))
}

// Begin marks an operation in flight so Close cannot seal an incomplete trace.
func (r *Recorder) Begin() time.Time {
	r.mu.Lock()
	r.active++
	r.mu.Unlock()
	return time.Now()
}

// End saves the actual byte count. Failed operations invalidate the run.
func (r *Recorder) End(start time.Time, e Event, err error) {
	e.Start = start.Sub(r.start).Nanoseconds()
	e.Duration = time.Since(start).Nanoseconds()
	r.mu.Lock()
	defer r.mu.Unlock()
	r.active--
	if r.file == nil || r.err != nil {
		return
	}
	if err != nil || !utf8.ValidString(e.Path) {
		r.err = errors.New("failed read or unrepresentable path during trace")
		return
	}
	r.write(e)
	r.events++
}

// Close writes a completion record only if all operations succeeded.
func (r *Recorder) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.file == nil {
		return os.ErrClosed
	}
	if r.active != 0 && r.err == nil {
		r.err = errors.New("read trace has operations in flight")
	}
	r.write(map[string]any{"kind": "end", "events": r.events, "durationNs": time.Since(r.start).Nanoseconds()})
	err := errors.Join(r.err, r.out.Flush(), r.file.Close())
	r.file = nil
	return err
}
