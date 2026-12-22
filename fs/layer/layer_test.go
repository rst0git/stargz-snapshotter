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

/*
   Copyright 2019 The Go Authors. All rights reserved.
   Use of this source code is governed by a BSD-style
   license that can be found in the NOTICE.md file.
*/

package layer

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/containerd/stargz-snapshotter/cache"
	"github.com/containerd/stargz-snapshotter/fs/reader"
	"github.com/containerd/stargz-snapshotter/fs/readtrace"
	"github.com/containerd/stargz-snapshotter/metadata"
	memorymetadata "github.com/containerd/stargz-snapshotter/metadata/memory"
	tutil "github.com/containerd/stargz-snapshotter/util/testutil"
	digest "github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
)

func TestLayer(t *testing.T) {
	testRunner := &TestRunner{
		TestingT: t,
		Runner: func(testingT TestingT, name string, run func(t TestingT)) {
			tt, ok := testingT.(*testing.T)
			if !ok {
				testingT.Fatal("TestingT is not a *testing.T")
				return
			}

			tt.Run(name, func(t *testing.T) {
				run(t)
			})
		},
	}

	TestSuiteLayer(testRunner, memorymetadata.NewReader)
}

func TestWaiter(t *testing.T) {
	var (
		w         = newWaiter()
		waitTime  = time.Second
		startTime = time.Now()
		doneTime  time.Time
		done      = make(chan struct{})
	)

	go func() {
		defer close(done)
		if err := w.wait(10 * time.Second); err != nil {
			t.Errorf("failed to wait: %v", err)
			return
		}
		doneTime = time.Now()
	}()

	time.Sleep(waitTime)
	w.done()
	<-done

	if doneTime.Sub(startTime) < waitTime {
		t.Errorf("wait time is too short: %v; want %v", doneTime.Sub(startTime), waitTime)
	}
}

func TestTraceShortRead(t *testing.T) {
	path := filepath.Join(t.TempDir(), "trace")
	recorder, err := readtrace.New(path, digest.FromString("run"))
	if err != nil {
		t.Fatal(err)
	}
	f, closeFile := makeNodeReader(t, []byte("abcde"), 3, memorymetadata.NewReader, srcCompressions["gzip-bestspeed"](), layerConfig{trace: recorder})
	defer closeFile()
	rr, errno := f.Read(t.Context(), make([]byte, 16), 3)
	if errno != 0 || rr.Size() != 2 {
		t.Fatalf("unexpected read result: %v, %v", rr, errno)
	}
	if err := recorder.Close(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	rows := bytes.Split(bytes.TrimSpace(raw), []byte("\n"))
	if len(rows) != 3 {
		t.Fatalf("expected one read: %s", raw)
	}
	var event readtrace.Event
	if err := json.Unmarshal(rows[1], &event); err != nil {
		t.Fatal(err)
	}
	if event.Kind != "read" || event.Layer != testStateLayerDigest || event.Path != "test" || event.Offset != 3 || event.Size != 2 {
		t.Fatalf("unexpected read: %+v", event)
	}
}

type withoutLandmarks struct{ metadata.Reader }

func (withoutLandmarks) GetChild(uint32, string) (uint32, metadata.Attr, error) {
	return 0, metadata.Attr{}, os.ErrNotExist
}

func TestEmptyPrefetch(t *testing.T) {
	sr, toc, err := tutil.BuildEStargz([]tutil.TarEntry{tutil.File("module", "data")})
	if err != nil {
		t.Fatal(err)
	}
	meta, err := memorymetadata.NewReader(sr)
	if err != nil {
		t.Fatal(err)
	}
	vr, err := reader.NewReader(withoutLandmarks{meta}, cache.NewMemoryCache(), testStateLayerDigest)
	if err != nil {
		t.Fatal(err)
	}
	defer vr.Close()
	blob := newBlob(t, sr)
	blob.calledPrefetchSize = -1
	l := newLayer(&Resolver{prefetchTimeout: time.Second}, ocispec.Descriptor{Digest: testStateLayerDigest}, &blobRef{blob, func(bool) {}}, vr, passThroughConfig{}, false)
	if err := l.Verify(toc); err != nil {
		t.Fatal(err)
	}
	if err := l.prefetch(t.Context(), 0); err != nil {
		t.Fatal(err)
	}
	if blob.calledPrefetchSize != -1 {
		t.Fatal("empty prefix requested blob data")
	}
	if err := l.WaitForPrefetchCompletion(); err != nil {
		t.Fatal(err)
	}
}
