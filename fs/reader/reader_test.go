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

package reader

import (
	"bytes"
	"compress/gzip"
	"testing"

	"github.com/containerd/stargz-snapshotter/cache"
	memorymetadata "github.com/containerd/stargz-snapshotter/metadata/memory"
	tutil "github.com/containerd/stargz-snapshotter/util/testutil"
	digest "github.com/opencontainers/go-digest"
)

func TestReader(t *testing.T) {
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

	TestSuiteReader(testRunner, memorymetadata.NewReader)
}

func TestCacheGzipChunkVerification(t *testing.T) {
	sr, toc, err := tutil.BuildEStargz([]tutil.TarEntry{tutil.File("module", "worker")})
	if err != nil {
		t.Fatal(err)
	}
	meta, err := memorymetadata.NewReader(sr)
	if err != nil {
		t.Fatal(err)
	}
	id, _, err := meta.GetChild(meta.RootID(), "module")
	if err != nil {
		t.Fatal(err)
	}
	dst := cache.NewMemoryCache()
	vr, err := NewReader(meta, dst, digest.FromString("layer"))
	if err != nil {
		t.Fatal(err)
	}
	defer vr.Close()
	var src bytes.Buffer
	w := gzip.NewWriter(&src)
	if _, err := w.Write([]byte("broken")); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if err := vr.CacheGzipChunk(id, 0, 6, &src); err == nil {
		t.Fatal("used unverified TOC")
	}
	verified, err := vr.VerifyTOC(toc)
	if err != nil {
		t.Fatal(err)
	}
	if err := vr.CacheGzipChunk(id, 0, 6, &src); err == nil || len(dst.(*cache.MemoryCache).Membuf) != 0 {
		t.Fatal("published a chunk with a mismatched digest")
	}
	if err := vr.CacheGzipChunk(id, 0, 6, bytes.NewBufferString("bad header")); err == nil {
		t.Fatal("expected a gzip error")
	}
	f, err := verified.OpenFile(id)
	if err != nil {
		t.Fatal(err)
	}
	var data [6]byte
	if _, err := f.ReadAt(data[:], 0); err != nil || string(data[:]) != "worker" {
		t.Fatalf("lazy read after failure: %q %v", data, err)
	}
}
