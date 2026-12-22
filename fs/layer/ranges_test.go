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

package layer

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/containerd/stargz-snapshotter/cache"
	"github.com/containerd/stargz-snapshotter/fs/config"
	"github.com/containerd/stargz-snapshotter/fs/reader"
	"github.com/containerd/stargz-snapshotter/fs/readtrace"
	memorymetadata "github.com/containerd/stargz-snapshotter/metadata/memory"
	tutil "github.com/containerd/stargz-snapshotter/util/testutil"
	digest "github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
)

func testRangePlan() rangePlan {
	d := digest.FromString
	return rangePlan{
		Version: 1, Source: d("image"), Workload: d("worker"), Tool: d("tool"), Launch: d("launch"),
		Profiles: []digest.Digest{d("profile1"), d("profile2")}, Traces: []digest.Digest{d("trace1"), d("trace2")},
		ChunkSize: 10, Bytes: 13,
		Layers: []rangeLayer{{Digest: d("layer"), TOC: d("toc"), Size: 33,
			Ranges: []readtrace.Range{{Offset: 0, Size: 10}, {Offset: 30, Size: 3}}}},
	}
}

func TestRangePlanValidation(t *testing.T) {
	p := testRangePlan()
	if err := p.validate(p.ChunkSize, p.Bytes, 0); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*rangePlan){
		"version":     func(p *rangePlan) { p.Version++ },
		"tag":         func(p *rangePlan) { p.Source = "example:latest" },
		"trace":       func(p *rangePlan) { p.Traces[1] = p.Traces[0] },
		"markers":     func(p *rangePlan) { p.Until = []int64{1} },
		"chunk":       func(p *rangePlan) { p.ChunkSize++ },
		"over budget": func(p *rangePlan) { p.Bytes++ },
		"wrong total": func(p *rangePlan) { p.Bytes-- },
		"duplicate":   func(p *rangePlan) { p.Layers = append(p.Layers, p.Layers[0]) },
		"overlap":     func(p *rangePlan) { p.Layers[0].Ranges[1].Offset = 0 },
		"overflow":    func(p *rangePlan) { p.Layers[0].Ranges[0].Offset = math.MaxInt64 - 7 },
		"unaligned":   func(p *rangePlan) { p.Layers[0].Ranges[0].Offset = 1 },
		"partial":     func(p *rangePlan) { p.Layers[0].Size++ },
	} {
		t.Run(name, func(t *testing.T) {
			bad := testRangePlan()
			change(&bad)
			if bad.validate(p.ChunkSize, p.Bytes, 0) == nil {
				t.Fatal("accepted invalid plan")
			}
		})
	}
}

func TestDecodePlan(t *testing.T) {
	plan := testRangePlan()
	plan.Version, plan.DecodedBytes = 2, 6
	spec := &plan.Layers[0]
	good := decodeChunk{Path: "bin/app", Size: 6, CompressedOffset: 1, CompressedSize: 9}
	spec.Decode = []decodeChunk{good}
	if err := plan.validate(plan.ChunkSize, plan.Bytes, plan.DecodedBytes); err != nil {
		t.Fatal(err)
	}
	if plan.validate(plan.ChunkSize, plan.Bytes, 0) == nil {
		t.Fatal("decoded without opt-in")
	}
	for name, change := range map[string]func(*decodeChunk){
		"path":      func(c *decodeChunk) { c.Path = "../other" },
		"length":    func(c *decodeChunk) { c.Size-- },
		"cross gap": func(c *decodeChunk) { c.CompressedSize++ },
		"overflow":  func(c *decodeChunk) { c.CompressedOffset = math.MaxInt64 },
	} {
		t.Run(name, func(t *testing.T) {
			bad := good
			change(&bad)
			spec.Decode = []decodeChunk{bad}
			if plan.validate(plan.ChunkSize, plan.Bytes, plan.DecodedBytes) == nil {
				t.Fatal("accepted invalid chunk")
			}
		})
	}
}

func TestPrefetchRangesVerifiedTarget(t *testing.T) {
	sr, toc, err := tutil.BuildEStargz([]tutil.TarEntry{tutil.File("module", "worker")})
	if err != nil {
		t.Fatal(err)
	}
	mr, err := memorymetadata.NewReader(sr)
	if err != nil {
		t.Fatal(err)
	}
	p := testRangePlan()
	spec := &p.Layers[0]
	spec.TOC, spec.Size = toc, sr.Size()
	spec.Ranges = []readtrace.Range{{Offset: 10, Size: 10}}
	p.Bytes = 10
	data, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "plan")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	cfg := config.Config{RangePrefetch: config.RangePrefetchConfig{Plans: []string{path}, MaxBytes: p.Bytes}}
	cfg.ChunkSize = p.ChunkSize
	cfg.NoPrefetch = true
	if loadRangePlans(cfg) != nil {
		t.Fatal("ignored noprefetch")
	}
	cfg.NoPrefetch = false
	r := &Resolver{rangePlans: loadRangePlans(cfg), prefetchTimeout: time.Second}
	if got := r.rangePlans.images[p.Source][spec.Digest].planDigest; got != digest.FromBytes(data) {
		t.Fatalf("wrong plan digest %s", got)
	}
	decoded := cache.NewMemoryCache()
	vr, err := reader.NewReader(mr, decoded, spec.Digest)
	if err != nil {
		t.Fatal(err)
	}
	defer vr.Close()
	blob := newBlob(t, sr)
	l := newLayer(r, ocispec.Descriptor{Digest: spec.Digest}, &blobRef{blob, func(bool) {}}, vr, passThroughConfig{}, false)
	ref := &layerRef{layer: l}
	l.manifest = p.Source
	if PrefetchRanges(t.Context(), ref) == nil || blob.calledPrefetchSize != 0 {
		t.Fatal("unverified layer fetched")
	}
	if err := l.Verify(toc); err != nil {
		t.Fatal(err)
	}
	for _, manifest := range []digest.Digest{"", digest.FromString("another image")} {
		l.manifest = manifest
		if err := PrefetchRanges(t.Context(), ref); err != nil || blob.calledPrefetchSize != 0 {
			t.Fatalf("non-matching reference fetched: %v", err)
		}
	}
	l.manifest = p.Source
	if err := PrefetchRanges(t.Context(), ref); err != nil || blob.calledPrefetchOffset != 10 || blob.calledPrefetchSize != 10 {
		t.Fatalf("missing planned fetch: %v", err)
	}
	id, _, err := mr.GetChild(mr.RootID(), "module")
	if err != nil {
		t.Fatal(err)
	}
	off, err := mr.GetOffset(id)
	if err != nil {
		t.Fatal(err)
	}
	p.Version, p.Bytes, p.DecodedBytes = 2, sr.Size(), 6
	spec.Ranges = []readtrace.Range{{Size: sr.Size()}}
	spec.Decode = []decodeChunk{{Path: "module", Size: p.DecodedBytes, CompressedOffset: off, CompressedSize: sr.Size() - off}}
	data, err = json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	cfg.RangePrefetch.MaxBytes, cfg.RangePrefetch.MaxDecodedBytes = p.Bytes, p.DecodedBytes
	r.rangePlans = loadRangePlans(cfg)
	if err := PrefetchRanges(t.Context(), ref); err != nil {
		t.Fatal(err)
	}
	contents := decoded.(*cache.MemoryCache).Membuf
	if len(contents) != 1 {
		t.Fatalf("cached %d chunks", len(contents))
	}
	for _, b := range contents {
		if b.String() != "worker" {
			t.Fatalf("unexpected cached bytes %q", b)
		}
	}
	blob.calledPrefetchSize = 0
	cfg.RangePrefetch.Plans = append(cfg.RangePrefetch.Plans, path)
	r.rangePlans = loadRangePlans(cfg)
	if err := PrefetchRanges(t.Context(), ref); err != nil || blob.calledPrefetchSize != 0 {
		t.Fatal("conflicting plans enabled")
	}
}

func TestRangePrefetchBoundsAndCancellation(t *testing.T) {
	p := rangePlans{slots: make(chan struct{}, 2)}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	started := make(chan struct{})
	failure := errors.New("fetch failed")
	spans := []readtrace.Range{{Offset: 10}, {Offset: 20}, {Offset: 30}}
	err := prefetchAll(ctx, &p, spans, func(ctx context.Context, r readtrace.Range) error {
		switch r.Offset {
		case 10:
			select {
			case <-started:
				return failure
			case <-ctx.Done():
				return ctx.Err()
			}
		case 20:
			close(started)
			<-ctx.Done()
			return ctx.Err()
		default:
			t.Error("queued a range after failure")
			return nil
		}
	})
	if !errors.Is(err, failure) || len(p.slots) != 0 {
		t.Fatalf("lost error or leaked slot: %v", err)
	}
}
