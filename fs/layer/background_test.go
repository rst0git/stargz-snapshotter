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
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/containerd/containerd/v2/pkg/reference"
	"github.com/containerd/stargz-snapshotter/cache"
	"github.com/containerd/stargz-snapshotter/fs/config"
	"github.com/containerd/stargz-snapshotter/fs/remote"
	memorymetadata "github.com/containerd/stargz-snapshotter/metadata/memory"
	"github.com/containerd/stargz-snapshotter/task"
	tutil "github.com/containerd/stargz-snapshotter/util/testutil"
	digest "github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
)

var errRegistryDown = errors.New("registry unavailable")

type fetchRange struct{ off, size int64 }

// fakeRegistry serves one blob through the remote.Handler interface.
type fakeRegistry struct {
	data []byte

	mu       sync.Mutex
	down     bool
	failNext int   // fail this many requests before sending data
	breakAt  int64 // if positive, the next response breaks after this many bytes
	block    bool  // requests wait until their context is done
	started  chan struct{}
	fetches  []fetchRange
}

func (r *fakeRegistry) Handle(context.Context, ocispec.Descriptor) (remote.Fetcher, int64, error) {
	return r, int64(len(r.data)), nil
}

func (r *fakeRegistry) setDown(down bool) {
	r.mu.Lock()
	r.down = down
	r.mu.Unlock()
}

func (r *fakeRegistry) requests() []fetchRange {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.fetches)
}

func (r *fakeRegistry) Fetch(ctx context.Context, off, size int64) (io.ReadCloser, error) {
	r.mu.Lock()
	r.fetches = append(r.fetches, fetchRange{off, size})
	down, block, started := r.down, r.block, r.started
	if r.failNext > 0 {
		r.failNext--
		down = true
	}
	var breakAt int64
	if !down {
		breakAt, r.breakAt = r.breakAt, 0
	}
	r.mu.Unlock()
	if block {
		if started != nil {
			select {
			case started <- struct{}{}:
			default:
			}
		}
		<-ctx.Done()
		return nil, ctx.Err()
	}
	if down {
		return nil, errRegistryDown
	}
	body := io.Reader(bytes.NewReader(r.data[off : off+size]))
	if breakAt > 0 {
		body = io.MultiReader(io.LimitReader(body, breakAt), errReader{io.ErrUnexpectedEOF})
	}
	return io.NopCloser(body), nil
}

func (r *fakeRegistry) Check() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.down {
		return errRegistryDown
	}
	return nil
}

func (r *fakeRegistry) GenID(off, size int64) string { return fmt.Sprintf("%d-%d", off, size) }

type errReader struct{ err error }

func (e errReader) Read([]byte) (int, error) { return 0, e.err }

// fakeClock advances only when a caller sleeps. Use it with one worker.
type fakeClock struct {
	mu     sync.Mutex
	now    time.Time
	sleeps []time.Duration
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Sleep(ctx context.Context, d time.Duration) error {
	if d > 0 {
		c.mu.Lock()
		c.now = c.now.Add(d)
		c.sleeps = append(c.sleeps, d)
		c.mu.Unlock()
	}
	return ctx.Err()
}

func newTestRegistry(size int) *fakeRegistry {
	data := make([]byte, size)
	for i := range data {
		data[i] = byte(i * 7)
	}
	return &fakeRegistry{data: data}
}

func resolveTestBlob(t *testing.T, reg *fakeRegistry, chunk int64) remote.Blob {
	t.Helper()
	r := remote.NewResolver(config.BlobConfig{ChunkSize: chunk}, map[string]remote.Handler{"fake": reg})
	b, err := r.Resolve(t.Context(), nil, reference.Spec{}, ocispec.Descriptor{Digest: digest.FromBytes(reg.data)}, cache.NewMemoryCache())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { b.Close() })
	return b
}

func testCompressedFetcher(t *testing.T, cfg config.BackgroundFetchConfig, chunk int64) *compressedFetcher {
	t.Helper()
	cfg.Mode = config.BackgroundFetchCompressed
	c := config.Config{BackgroundFetch: cfg}
	c.ChunkSize = chunk
	f := newCompressedFetcher(c)
	if f == nil {
		t.Fatal("compressed fetch not enabled")
	}
	f.retryFirst, f.retryLimit = time.Millisecond, 4*time.Millisecond
	return f
}

func fetchedBytes(fs []fetchRange) (n int64) {
	for _, f := range fs {
		n += f.size
	}
	return n
}

func TestCompressedFetchConfig(t *testing.T) {
	cfg := config.Config{}
	if newCompressedFetcher(cfg) != nil {
		t.Fatal("default configuration changed the background fetch")
	}
	cfg.BackgroundFetch.Mode = config.BackgroundFetchCompressed
	cfg.ChunkSize = 1000
	cfg.BackgroundFetch.SpanBytes = 4500
	f := newCompressedFetcher(cfg)
	if f == nil || f.span != 4000 || f.workers != defaultBackgroundConcurrency || f.limit != nil || f.delay != 0 {
		t.Fatalf("unexpected defaults %+v", f)
	}
	cfg.BackgroundFetch.SpanBytes = 10
	if f := newCompressedFetcher(cfg); f.span != 1000 {
		t.Fatalf("span %d is smaller than a chunk", f.span)
	}
	for _, bad := range []config.Config{
		{NoBackgroundFetch: true, BackgroundFetch: config.BackgroundFetchConfig{Mode: config.BackgroundFetchCompressed}},
		{BackgroundFetch: config.BackgroundFetchConfig{Mode: "decoded"}},
		{BackgroundFetch: config.BackgroundFetchConfig{Mode: config.BackgroundFetchCompressed, MaxConcurrency: 17}},
		{BackgroundFetch: config.BackgroundFetchConfig{Mode: config.BackgroundFetchCompressed, MaxBytesPerSec: -1}},
	} {
		if newCompressedFetcher(bad) != nil {
			t.Fatalf("accepted %+v", bad.BackgroundFetch)
		}
	}
}

func TestCompressedFetchCompletes(t *testing.T) {
	reg := newTestRegistry(100_003)
	b := resolveTestBlob(t, reg, 1000)
	f := testCompressedFetcher(t, config.BackgroundFetchConfig{SpanBytes: 8000, MaxConcurrency: 3}, 1000)
	if err := f.run(t.Context(), b, fetchPriority{}); err != nil {
		t.Fatal(err)
	}
	if b.FetchedSize() != b.Size() {
		t.Fatalf("fetched %d of %d bytes", b.FetchedSize(), b.Size())
	}
	fs := reg.requests()
	if got := fetchedBytes(fs); got != b.Size() {
		t.Fatalf("requested %d bytes for a %d byte blob", got, b.Size())
	}
	for _, r := range fs {
		if r.off%8000 != 0 || r.size > 8000 {
			t.Fatalf("request %+v crosses a span", r)
		}
	}
}

func TestCompressedFetchSkipsCachedChunks(t *testing.T) {
	reg := newTestRegistry(50_000)
	b := resolveTestBlob(t, reg, 1000)
	if _, err := b.ReadAt(make([]byte, 12_000), 20_000); err != nil {
		t.Fatal(err)
	}
	f := testCompressedFetcher(t, config.BackgroundFetchConfig{SpanBytes: 8000, MaxConcurrency: 2}, 1000)
	if err := f.run(t.Context(), b, fetchPriority{}); err != nil {
		t.Fatal(err)
	}
	fs := reg.requests()[1:]
	for _, r := range fs {
		if r.off < 32_000 && r.off+r.size > 20_000 {
			t.Fatalf("refetched cached bytes with %+v", r)
		}
	}
	if got := fetchedBytes(fs); got != 50_000-12_000 || b.FetchedSize() != b.Size() {
		t.Fatalf("requested %d bytes; fetched %d", got, b.FetchedSize())
	}
	// Resuming a complete layer sends nothing.
	if err := f.run(t.Context(), b, fetchPriority{}); err != nil || len(reg.requests()) != len(fs)+1 {
		t.Fatalf("resume sent requests: %v", err)
	}
}

func TestCompressedFetchRetriesTransientErrors(t *testing.T) {
	reg := newTestRegistry(20_000)
	b := resolveTestBlob(t, reg, 1000)
	f := testCompressedFetcher(t, config.BackgroundFetchConfig{SpanBytes: 10_000, MaxConcurrency: 1}, 1000)
	clk := &fakeClock{}
	f.clock = clk
	f.retryFirst, f.retryLimit = time.Second, 4*time.Second
	// Five failed requests, then a body that breaks after 3.5 chunks.
	reg.failNext, reg.breakAt = 5, 3500
	if err := f.run(t.Context(), b, fetchPriority{}); err != nil {
		t.Fatal(err)
	}
	if b.FetchedSize() != b.Size() {
		t.Fatalf("fetched %d of %d bytes", b.FetchedSize(), b.Size())
	}
	fs := reg.requests()
	// The retry after the broken body resumes at the first missing chunk.
	if want := (fetchRange{3000, 7000}); fs[6] != want {
		t.Fatalf("resumed with %+v; want %+v (all: %v)", fs[6], want, fs)
	}
	if len(clk.sleeps) != 6 {
		t.Fatalf("slept %d times; want 6", len(clk.sleeps))
	}
	for i, d := range clk.sleeps {
		limit := min(time.Second<<i, 4*time.Second)
		if d < limit/2 || d > limit {
			t.Fatalf("retry %d waited %v; want [%v, %v]", i+1, d, limit/2, limit)
		}
	}
}

func TestCompressedFetchRateLimit(t *testing.T) {
	const rate = 10_000
	reg := newTestRegistry(100_000)
	b := resolveTestBlob(t, reg, 1000)
	f := testCompressedFetcher(t, config.BackgroundFetchConfig{SpanBytes: 10_000, MaxConcurrency: 1, MaxBytesPerSec: rate}, 1000)
	clk := &fakeClock{}
	f.clock, f.limit.clock = clk, clk
	if err := f.run(t.Context(), b, fetchPriority{}); err != nil {
		t.Fatal(err)
	}
	// Each span waits for the bytes reserved before it.
	if elapsed := clk.Now().Sub(time.Time{}); elapsed != 9*time.Second {
		t.Fatalf("fetching 100 kB at 10 kB/s took %v; want 9s", elapsed)
	}
	// Cached spans are refunded and do not wait.
	start := clk.Now()
	if err := f.run(t.Context(), b, fetchPriority{}); err != nil {
		t.Fatal(err)
	}
	if elapsed := clk.Now().Sub(start); elapsed > time.Second {
		t.Fatalf("resuming a cached layer waited %v", elapsed)
	}
}

func TestCompressedFetchDelay(t *testing.T) {
	reg := newTestRegistry(1000)
	b := resolveTestBlob(t, reg, 1000)
	f := testCompressedFetcher(t, config.BackgroundFetchConfig{DelaySec: 30}, 1000)
	clk := &fakeClock{}
	f.clock = clk
	if err := f.run(t.Context(), b, fetchPriority{}); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(clk.sleeps, []time.Duration{30 * time.Second}) {
		t.Fatalf("slept %v", clk.sleeps)
	}
}

func TestFetchSlotsPriority(t *testing.T) {
	s := newFetchSlots(1)
	if err := s.acquire(t.Context(), fetchPriority{}); err != nil {
		t.Fatal(err)
	}
	waiters := []fetchPriority{{size: 10}, {size: 30}, {planned: true, size: 1}, {size: 30}, {size: 20}}
	order := make(chan int, len(waiters))
	cancelled, cancel := context.WithCancel(t.Context())
	cancelledDone := make(chan error)
	for i, p := range waiters {
		go func() {
			if err := s.acquire(t.Context(), p); err != nil {
				t.Error(err)
				return
			}
			order <- i
		}()
		waitForWaiters(t, s, i+1)
	}
	// A cancelled waiter neither blocks nor takes a slot.
	go func() { cancelledDone <- s.acquire(cancelled, fetchPriority{planned: true, size: 99}) }()
	waitForWaiters(t, s, len(waiters)+1)
	cancel()
	if err := <-cancelledDone; !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled acquire returned %v", err)
	}
	var got []int
	for range waiters {
		s.release()
		got = append(got, <-order)
	}
	if want := []int{2, 1, 3, 4, 0}; !slices.Equal(got, want) {
		t.Fatalf("slots granted in order %v; want %v", got, want)
	}
	s.release()
	if s.free != 1 || len(s.waiters) != 0 {
		t.Fatalf("leaked slots: free %d, waiters %d", s.free, len(s.waiters))
	}
}

func waitForWaiters(t *testing.T, s *fetchSlots, n int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		s.mu.Lock()
		got := len(s.waiters)
		s.mu.Unlock()
		if got == n {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d waiters; want %d", got, n)
		}
		time.Sleep(time.Millisecond)
	}
}

// resolveTestLayer mounts a verified eStargz layer served by reg.
func resolveTestLayer(t *testing.T, reg *fakeRegistry, files map[string]string, cfg config.Config) (*layerRef, *Resolver) {
	t.Helper()
	var entries []tutil.TarEntry
	for _, name := range slices.Sorted(func(yield func(string) bool) {
		for name := range files {
			if !yield(name) {
				return
			}
		}
	}) {
		entries = append(entries, tutil.File(name, files[name]))
	}
	sr, toc, err := tutil.BuildEStargz(entries)
	if err != nil {
		t.Fatal(err)
	}
	reg.data, err = io.ReadAll(io.NewSectionReader(sr, 0, sr.Size()))
	if err != nil {
		t.Fatal(err)
	}
	cfg.HTTPCacheType, cfg.FSCacheType = memoryCacheType, memoryCacheType
	r, err := NewResolver(t.TempDir(), task.NewBackgroundTaskManager(1, time.Millisecond), cfg,
		map[string]remote.Handler{"fake": reg}, memorymetadata.NewReader, OverlayOpaqueAll, nil)
	if err != nil {
		t.Fatal(err)
	}
	refspec, err := reference.Parse("example.com/test:latest")
	if err != nil {
		t.Fatal(err)
	}
	desc := ocispec.Descriptor{Digest: digest.FromBytes(reg.data), Size: int64(len(reg.data))}
	l, err := r.Resolve(t.Context(), nil, refspec, desc)
	if err != nil {
		t.Fatal(err)
	}
	ref := l.(*layerRef)
	t.Cleanup(func() { ref.close() })
	if err := ref.Verify(toc); err != nil {
		t.Fatal(err)
	}
	return ref, r
}

func readLayerFile(l *layerRef, name string) ([]byte, error) {
	id, err := lookup(l.r.Metadata(), name)
	if err != nil {
		return nil, err
	}
	attr, err := l.r.Metadata().GetAttr(id)
	if err != nil {
		return nil, err
	}
	f, err := l.r.OpenFile(id)
	if err != nil {
		return nil, err
	}
	p := make([]byte, attr.Size)
	n, err := f.ReadAt(p, 0)
	if err != nil && err != io.EOF {
		return nil, err
	}
	return p[:n], nil
}

// randomText does not compress, so its gzip chunks span many cache blocks.
func randomText(seed uint64, n int) string {
	r := rand.New(rand.NewPCG(seed, seed))
	b := make([]byte, n)
	for i := range b {
		b[i] = byte('!' + r.IntN(94))
	}
	return string(b)
}

func compressedFetchConfig() config.Config {
	cfg := config.Config{BackgroundFetch: config.BackgroundFetchConfig{
		Mode: config.BackgroundFetchCompressed, SpanBytes: 512, MaxConcurrency: 2,
	}}
	cfg.ChunkSize = 64
	return cfg
}

// After a compressed background fetch, reads decode and verify cached chunks
// without contacting the registry.
func TestCompressedFetchRegistryIndependence(t *testing.T) {
	files := map[string]string{
		"a.txt":        randomText(1, 3000),
		"lib/b.so":     randomText(2, 9000),
		"lib/c/d.json": randomText(3, 5000),
	}
	reg := &fakeRegistry{}
	l, _ := resolveTestLayer(t, reg, files, compressedFetchConfig())

	reg.setDown(true)
	if _, err := readLayerFile(l, "lib/b.so"); err == nil {
		t.Fatal("read an unfetched file while the registry was down")
	}
	reg.setDown(false)
	if err := l.BackgroundFetch(); err != nil {
		t.Fatal(err)
	}
	if info := l.Info(); info.FetchedSize != info.Size {
		t.Fatalf("fetched %d of %d bytes", info.FetchedSize, info.Size)
	}

	reg.setDown(true)
	before := len(reg.requests())
	for name, want := range files {
		got, err := readLayerFile(l, name)
		if err != nil {
			t.Fatalf("read %s with the registry down: %v", name, err)
		}
		if string(got) != want {
			t.Fatalf("read wrong contents of %s", name)
		}
	}
	if n := len(reg.requests()); n != before {
		t.Fatalf("reads sent %d requests", n-before)
	}
}

func TestCompressedFetchStopsOnClose(t *testing.T) {
	reg := &fakeRegistry{started: make(chan struct{}, 1)}
	l, _ := resolveTestLayer(t, reg, map[string]string{"a": randomText(4, 5000)}, compressedFetchConfig())
	reg.mu.Lock()
	reg.block = true
	reg.mu.Unlock()
	done := make(chan error, 1)
	go func() { done <- l.BackgroundFetch() }()
	select {
	case <-reg.started:
	case <-time.After(5 * time.Second):
		t.Fatal("background fetch did not start")
	}
	if err := l.close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("background fetch returned %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("background fetch continued after close")
	}
	n := len(reg.requests())
	time.Sleep(20 * time.Millisecond)
	if len(reg.requests()) != n {
		t.Fatal("requests continued after close")
	}
}
