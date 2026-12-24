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

package remote

import (
	"context"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/containerd/containerd/v2/pkg/reference"
	"github.com/containerd/log"
	"github.com/containerd/stargz-snapshotter/cache"
	"github.com/containerd/stargz-snapshotter/fs/readtrace"
	"github.com/containerd/stargz-snapshotter/fs/source"
	digest "github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"golang.org/x/sync/errgroup"
	"golang.org/x/sync/singleflight"
)

var contentRangeRegexp = regexp.MustCompile(`bytes ([0-9]+)-([0-9]+)/([0-9]+|\\*)`)

type Blob interface {
	Check() error
	Size() int64
	FetchedSize() int64
	ReadAt(p []byte, offset int64, opts ...Option) (int, error)
	Cache(offset int64, size int64, opts ...Option) error
	Refresh(ctx context.Context, host source.RegistryHosts, refspec reference.Spec, desc ocispec.Descriptor) error
	Close() error
}

type blob struct {
	digest    digest.Digest
	trace     *readtrace.Recorder
	fetcher   fetcher
	fetcherMu sync.Mutex

	size              int64
	chunkSize         int64
	prefetchChunkSize int64
	cache             cache.BlobCache
	lastCheck         time.Time
	lastCheckMu       sync.Mutex
	checkInterval     time.Duration
	fetchTimeout      time.Duration

	fetchedRegionSet    regionSet
	fetchedRegionSetMu  sync.Mutex
	fetchedRegionGroup  singleflight.Group
	fetchedRegionCopyMu sync.Mutex

	resolver *Resolver

	closed   bool
	closedMu sync.Mutex
}

func makeBlob(fetcher fetcher, size int64, chunkSize int64, prefetchChunkSize int64,
	blobCache cache.BlobCache, lastCheck time.Time, checkInterval time.Duration,
	r *Resolver, fetchTimeout time.Duration) *blob {
	return &blob{
		fetcher:           fetcher,
		size:              size,
		chunkSize:         chunkSize,
		prefetchChunkSize: prefetchChunkSize,
		cache:             blobCache,
		lastCheck:         lastCheck,
		checkInterval:     checkInterval,
		resolver:          r,
		fetchTimeout:      fetchTimeout,
	}
}

func (b *blob) Close() error {
	b.closedMu.Lock()
	defer b.closedMu.Unlock()
	if b.closed {
		return nil
	}
	b.closed = true
	return b.cache.Close()
}

func (b *blob) isClosed() bool {
	b.closedMu.Lock()
	closed := b.closed
	b.closedMu.Unlock()
	return closed
}

func (b *blob) Refresh(ctx context.Context, hosts source.RegistryHosts, refspec reference.Spec, desc ocispec.Descriptor) error {
	if b.isClosed() {
		return fmt.Errorf("blob is already closed")
	}

	// refresh the fetcher
	f, newSize, err := b.resolver.resolveFetcher(ctx, hosts, refspec, desc)
	if err != nil {
		return err
	}
	if newSize != b.size {
		return fmt.Errorf("invalid size of new blob %d; want %d", newSize, b.size)
	}

	// update the blob's fetcher with new one
	b.fetcherMu.Lock()
	b.fetcher = f
	b.fetcherMu.Unlock()
	b.lastCheckMu.Lock()
	b.lastCheck = time.Now()
	b.lastCheckMu.Unlock()

	return nil
}

func (b *blob) Check() error {
	if b.isClosed() {
		return fmt.Errorf("blob is already closed")
	}

	now := time.Now()
	b.lastCheckMu.Lock()
	lastCheck := b.lastCheck
	b.lastCheckMu.Unlock()
	if now.Sub(lastCheck) < b.checkInterval {
		// do nothing if not expired
		return nil
	}
	b.fetcherMu.Lock()
	fr := b.fetcher
	b.fetcherMu.Unlock()
	err := fr.check()
	if err == nil {
		// update lastCheck only if check succeeded.
		// on failure, we should check this layer next time again.
		b.lastCheckMu.Lock()
		b.lastCheck = now
		b.lastCheckMu.Unlock()
	}

	return err
}

func (b *blob) Size() int64 {
	return b.size
}

func (b *blob) FetchedSize() int64 {
	b.fetchedRegionSetMu.Lock()
	sz := b.fetchedRegionSet.totalSize()
	b.fetchedRegionSetMu.Unlock()
	return sz
}

func makeSyncKey(allData map[region]io.Writer) string {
	keys := make([]string, len(allData))
	keysIndex := 0
	for key := range allData {
		keys[keysIndex] = fmt.Sprintf("[%d,%d]", key.b, key.e)
		keysIndex++
	}
	sort.Strings(keys)
	return strings.Join(keys, ",")
}

func (b *blob) cacheAt(offset int64, size int64, fr fetcher, cacheOpts *options) error {
	fetchReg := region{floor(offset, b.chunkSize), ceil(offset+size-1, b.chunkSize) - 1}
	discard := make(map[region]io.Writer)

	err := b.walkChunks(fetchReg, func(reg region) error {
		if r, err := b.cache.Get(fr.genID(reg), cacheOpts.cacheOpts...); err == nil {
			return r.Close() // nop if the cache hits
		}
		discard[reg] = io.Discard
		return nil
	})
	if err != nil {
		return err
	}

	return b.fetchRange(discard, cacheOpts)
}

// cacheRange skips cached chunks and sends only contiguous misses. Even on
// single-range registries this avoids transferring gaps between misses.
func (b *blob) cacheRange(offset, size int64, fr fetcher, opts *options) error {
	missing := make(map[region]io.Writer)
	flush := func() error {
		if len(missing) == 0 {
			return nil
		}
		if opts.observeFetch != nil {
			var size int64
			for reg := range missing {
				size += reg.size()
			}
			opts.observeFetch(size)
		}
		err := b.fetchRegions(missing, make(map[region]bool), opts)
		clear(missing)
		return err
	}
	err := b.walkChunks(region{offset, offset + size - 1}, func(reg region) error {
		if err := opts.ctx.Err(); err != nil {
			return err
		}
		if r, err := b.cache.Get(fr.genID(reg), opts.cacheOpts...); err == nil {
			if err := r.Close(); err != nil {
				return err
			}
			return flush()
		}
		missing[reg] = io.Discard
		if len(missing) >= 1024 { // bound bookkeeping for very large files
			return flush()
		}
		return nil
	})
	if err != nil {
		return err
	}
	return flush()
}

func (b *blob) Cache(offset int64, size int64, opts ...Option) error {
	if b.isClosed() {
		return fmt.Errorf("blob is already closed")
	}

	var cacheOpts options
	for _, o := range opts {
		o(&cacheOpts)
	}

	b.fetcherMu.Lock()
	fr := b.fetcher
	b.fetcherMu.Unlock()

	if cacheOpts.rangePrefetch {
		if offset < 0 || size <= 0 || offset > b.size-size || offset%b.chunkSize != 0 ||
			(offset+size != b.size && size%b.chunkSize != 0) {
			return fmt.Errorf("invalid prefetch range")
		}
		// The plan scheduler owns concurrency. Do not fan out again, or use an
		// on-demand singleflight whose cancellation could affect other callers.
		return b.cacheRange(offset, size, fr, &cacheOpts)
	}
	if b.prefetchChunkSize <= b.chunkSize {
		return b.cacheAt(offset, size, fr, &cacheOpts)
	}

	eg, _ := errgroup.WithContext(context.Background())

	fetchSize := b.chunkSize * (b.prefetchChunkSize / b.chunkSize)

	end := offset + size
	for i := offset; i < end; i += fetchSize {
		i, l := i, fetchSize
		if i+l > end {
			l = end - i
		}
		eg.Go(func() error {
			return b.cacheAt(i, l, fr, &cacheOpts)
		})
	}

	return eg.Wait()
}

// ReadAt reads remote chunks from specified offset for the buffer size.
// It tries to fetch as many chunks as possible from local cache.
// We can configure this function with options.
func (b *blob) ReadAt(p []byte, offset int64, opts ...Option) (int, error) {
	if b.isClosed() {
		return 0, fmt.Errorf("blob is already closed")
	}

	if len(p) == 0 || offset > b.size {
		return 0, nil
	}

	// Make the buffer chunk aligned
	allRegion := region{floor(offset, b.chunkSize), ceil(offset+int64(len(p))-1, b.chunkSize) - 1}
	allData := make(map[region]io.Writer)

	var readAtOpts options
	for _, o := range opts {
		o(&readAtOpts)
	}

	fr := b.getFetcher()

	if err := b.prepareChunksForRead(allRegion, offset, p, fr, allData, &readAtOpts); err != nil {
		return 0, err
	}

	// Read required data
	if err := b.fetchRange(allData, &readAtOpts); err != nil {
		return 0, err
	}

	return b.adjustBufferSize(p, offset), nil
}

// prepareChunksForRead prepares chunks for reading by checking cache and setting up writers
func (b *blob) prepareChunksForRead(allRegion region, offset int64, p []byte, fr fetcher, allData map[region]io.Writer, opts *options) error {
	return b.walkChunks(allRegion, func(chunk region) error {
		var (
			base         = positive(chunk.b - offset)
			lowerUnread  = positive(offset - chunk.b)
			upperUnread  = positive(chunk.e + 1 - (offset + int64(len(p))))
			expectedSize = chunk.size() - upperUnread - lowerUnread
		)

		// Try to read from cache first
		if err := b.readFromCache(chunk, p[base:base+expectedSize], lowerUnread, fr, opts); err == nil || opts.cacheOnly {
			return err
		}

		// We missed cache. Take it from remote registry.
		// We get the whole chunk here and add it to the cache so that following
		// reads against neighboring chunks can take the data without making HTTP requests.
		allData[chunk] = newBytesWriter(p[base:base+expectedSize], lowerUnread)
		return nil
	})
}

// readFromCache attempts to read chunk data from cache
func (b *blob) readFromCache(chunk region, dest []byte, offset int64, fr fetcher, opts *options) error {
	r, err := b.cache.Get(fr.genID(chunk), opts.cacheOpts...)
	if err != nil {
		return err
	}
	defer r.Close()
	n, err := r.ReadAt(dest, offset)
	if err != nil && err != io.EOF {
		return err
	}
	if n != len(dest) {
		return fmt.Errorf("incomplete read from cache: read %d bytes, expected %d bytes", n, len(dest))
	}
	return nil
}

// fetchRegions fetches all specified chunks from remote blob and puts it in the local cache.
// Callers share on-demand requests via singleflight. Speculative ranges have their own deadline.
// bodyRetries bounds how often an on-demand read requests again the chunks
// whose response body broke off. Errors before the response headers are
// already retried by the registry client.
const bodyRetries = 3

// bodyRetryWait is the first wait before such a retry; it doubles each time.
var bodyRetryWait = 500 * time.Millisecond

func (b *blob) fetchRegions(allData map[region]io.Writer, fetched map[region]bool, opts *options) (retErr error) {
	if len(allData) == 0 {
		return nil
	}

	fr := b.getFetcher()

	// request missed regions
	var req []region
	for reg := range allData {
		req = append(req, reg)
		fetched[reg] = false
	}

	fetchCtx, cancel := context.WithTimeout(context.Background(), b.fetchTimeout)
	defer cancel()
	if opts.ctx != nil {
		fetchCtx = opts.ctx
	}
	// Count the response once inside singleflight. A registry may coalesce
	// misses, or return the entire blob instead of the ranges requested.
	trace := b.trace
	var event readtrace.Event
	if trace != nil {
		start := trace.Begin()
		event = readtrace.Event{Kind: "fetch", Layer: b.digest, Misses: len(req), ChunkSize: b.chunkSize}
		for _, reg := range req {
			event.Size += reg.size()
		}
		defer func() { trace.End(start, event, retErr) }()
	}
	for attempt := 0; ; attempt++ {
		mr, err := fr.fetch(fetchCtx, req, true)
		if err != nil {
			return err
		}
		err = b.readRegions(fetchCtx, mr, req, fr, allData, fetched, opts, &event)
		mr.Close()
		if err == nil {
			return nil
		}
		// A planned prefetch falls back to lazy reads on failure. Only an
		// on-demand read, whose failure reaches the application as EIO, waits
		// for the chunks again.
		if opts.rangePrefetch || attempt == bodyRetries || fetchCtx.Err() != nil {
			return err
		}
		req = req[:0]
		for reg, ok := range fetched {
			if !ok {
				req = append(req, reg)
				if bw, isBuffer := allData[reg].(*bytesWriter); isBuffer {
					bw.current = 0 // rewrite the chunk from its start
				}
			}
		}
		wait := bodyRetryWait << attempt
		log.G(fetchCtx).WithError(err).Warnf("response broke off; requesting %d chunks again in %v", len(req), wait)
		select {
		case <-time.After(wait):
		case <-fetchCtx.Done():
			return err
		}
	}
}

// readRegions caches the chunks of one response and marks them fetched.
func (b *blob) readRegions(fetchCtx context.Context, mr multipartReadCloser, req []region, fr fetcher, allData map[region]io.Writer, fetched map[region]bool, opts *options, event *readtrace.Event) error {
	// Update the check timer because we succeeded to access the blob
	b.lastCheckMu.Lock()
	b.lastCheck = time.Now()
	b.lastCheckMu.Unlock()

	// chunk and cache responsed data. Regions must be aligned by chunk size.
	// TODO: Reorganize remoteData to make it be aligned by chunk size
	for {
		reg, p, err := mr.Next()
		if err == io.EOF {
			break
		} else if err != nil {
			return fmt.Errorf("failed to read multipart resp: %w", err)
		}
		if opts.rangePrefetch {
			// A registry may ignore Range and return the entire blob. Reject
			// it before consuming the body, even for a range starting at zero.
			if reg != superRegion(req) {
				return fmt.Errorf("unexpected prefetch response %v", reg)
			}
		}
		if err := b.walkChunks(reg, func(chunk region) (retErr error) {
			if opts.rangePrefetch {
				if err := fetchCtx.Err(); err != nil {
					return err
				}
				if fetched[chunk] {
					return fmt.Errorf("duplicate prefetch chunk %v", chunk)
				}
			}
			if err := b.cacheChunkData(chunk, p, fr, allData, fetched, opts); err != nil {
				return err
			}
			return nil
		}); err != nil {
			return fmt.Errorf("failed to get chunks: %w", err)
		}
		if b.trace != nil {
			event.Ranges = append(event.Ranges, readtrace.Range{Offset: reg.b, Size: reg.size()})
		}
	}

	// Check all chunks are fetched
	var unfetched []region
	for c, b := range fetched {
		if !b {
			unfetched = append(unfetched, c)
		}
	}
	if unfetched != nil {
		return fmt.Errorf("failed to fetch region %v", unfetched)
	}

	return nil
}

func (b *blob) fetchRange(allData map[region]io.Writer, opts *options) error {
	if len(allData) == 0 {
		return nil
	}

	key := makeSyncKey(allData)
	fetched := make(map[region]bool)
	_, err, shared := b.fetchedRegionGroup.Do(key, func() (any, error) {
		return nil, b.fetchRegions(allData, fetched, opts)
	})

	// When unblocked try to read from cache in case if there were no errors
	// If we fail reading from cache, fetch from remote registry again
	if err == nil && shared {
		if err := b.handleSharedFetch(allData, fetched, opts); err != nil {
			return b.fetchRange(allData, opts) // retry on error
		}
	}

	return err
}

// handleSharedFetch handles the case when multiple goroutines share the same fetch result
func (b *blob) handleSharedFetch(allData map[region]io.Writer, fetched map[region]bool, opts *options) error {
	for reg := range allData {
		if _, ok := fetched[reg]; ok {
			continue
		}
		if err := b.copyFetchedChunks(reg, allData, opts); err != nil {
			return err
		}
	}
	return nil
}

// copyFetchedChunks copies fetched chunks from cache to target writer
func (b *blob) copyFetchedChunks(reg region, allData map[region]io.Writer, opts *options) error {
	return b.walkChunks(reg, func(chunk region) error {
		fr := b.getFetcher()
		r, err := b.cache.Get(fr.genID(chunk), opts.cacheOpts...)
		if err != nil {
			return err
		}
		defer r.Close()

		b.fetchedRegionCopyMu.Lock()
		defer b.fetchedRegionCopyMu.Unlock()

		if _, err := io.CopyN(allData[chunk], io.NewSectionReader(r, 0, chunk.size()), chunk.size()); err != nil {
			return err
		}
		return nil
	})
}

// getFetcher safely gets the current fetcher
// Fetcher can be suddenly updated so we take and use the snapshot of it for consistency.
func (b *blob) getFetcher() fetcher {
	b.fetcherMu.Lock()
	defer b.fetcherMu.Unlock()
	return b.fetcher
}

// adjustBufferSize adjusts buffer size according to the blob size
func (b *blob) adjustBufferSize(p []byte, offset int64) int {
	if remain := b.size - offset; int64(len(p)) >= remain {
		if remain < 0 {
			remain = 0
		}
		p = p[:remain]
	}
	return len(p)
}

type walkFunc func(reg region) error

// walkChunks walks chunks from begin to end in order in the specified region.
// specified region must be aligned by chunk size.
func (b *blob) walkChunks(allRegion region, walkFn walkFunc) error {
	if allRegion.b%b.chunkSize != 0 {
		return fmt.Errorf("region (%d, %d) must be aligned by chunk size",
			allRegion.b, allRegion.e)
	}
	for i := allRegion.b; i <= allRegion.e && i < b.size; i += b.chunkSize {
		reg := region{i, i + b.chunkSize - 1}
		if reg.e >= b.size {
			reg.e = b.size - 1
		}
		if err := walkFn(reg); err != nil {
			return err
		}
	}
	return nil
}

func newBytesWriter(dest []byte, destOff int64) io.Writer {
	return &bytesWriter{
		dest:    dest,
		destOff: destOff,
		current: 0,
	}
}

type bytesWriter struct {
	dest    []byte
	destOff int64
	current int64
}

func (bw *bytesWriter) Write(p []byte) (int, error) {
	defer func() { bw.current = bw.current + int64(len(p)) }()

	var (
		destBase = positive(bw.current - bw.destOff)
		pBegin   = positive(bw.destOff - bw.current)
		pEnd     = positive(bw.destOff + int64(len(bw.dest)) - bw.current)
	)

	if destBase > int64(len(bw.dest)) {
		return len(p), nil
	}
	if pBegin >= int64(len(p)) {
		return len(p), nil
	}
	if pEnd > int64(len(p)) {
		pEnd = int64(len(p))
	}

	copy(bw.dest[destBase:], p[pBegin:pEnd])

	return len(p), nil
}

func floor(n int64, unit int64) int64 {
	return (n / unit) * unit
}

func ceil(n int64, unit int64) int64 {
	return (n/unit + 1) * unit
}

func positive(n int64) int64 {
	if n < 0 {
		return 0
	}
	return n
}

// Use one write for a typical planned cache block, even when the HTTP
// response arrives in smaller pieces. Stream larger blocks as before.
const prefetchBufferSize = 64 << 10

var prefetchBuffers = sync.Pool{
	New: func() any { return new([prefetchBufferSize]byte) },
}

func copyChunk(w io.Writer, r io.Reader, size int64, prefetch bool) error {
	if !prefetch || size <= 0 || size > prefetchBufferSize {
		_, err := io.CopyN(w, r, size)
		return err
	}
	b := prefetchBuffers.Get().(*[prefetchBufferSize]byte)
	defer prefetchBuffers.Put(b)
	if _, err := io.ReadFull(r, b[:size]); err != nil {
		return err
	}
	n, err := w.Write(b[:size])
	if err == nil && int64(n) != size {
		return io.ErrShortWrite
	}
	return err
}

// cacheChunkData handles caching of chunk data
func (b *blob) cacheChunkData(chunk region, r io.Reader, fr fetcher, allData map[region]io.Writer, fetched map[region]bool, opts *options) error {
	id := fr.genID(chunk)
	cw, err := b.cache.Add(id, opts.cacheOpts...)
	if err != nil {
		return fmt.Errorf("failed to create cache writer: %w", err)
	}
	defer cw.Close()

	w := io.Writer(cw)
	if _, ok := fetched[chunk]; ok {
		w = io.MultiWriter(w, allData[chunk])
	}

	if err := copyChunk(w, r, chunk.size(), opts.rangePrefetch); err != nil {
		cw.Abort()
		return fmt.Errorf("failed to write chunk data: %w", err)
	}

	if err := cw.Commit(); err != nil {
		return fmt.Errorf("failed to commit chunk: %w", err)
	}

	b.fetchedRegionSetMu.Lock()
	b.fetchedRegionSet.add(chunk)
	b.fetchedRegionSetMu.Unlock()
	fetched[chunk] = true

	return nil
}
