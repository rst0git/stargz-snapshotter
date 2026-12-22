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
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	iofs "io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/containerd/log"
	"github.com/containerd/stargz-snapshotter/cache"
	"github.com/containerd/stargz-snapshotter/fs/config"
	"github.com/containerd/stargz-snapshotter/fs/reader"
	"github.com/containerd/stargz-snapshotter/fs/readtrace"
	"github.com/containerd/stargz-snapshotter/fs/remote"
	digest "github.com/opencontainers/go-digest"
)

type rangePlans struct {
	images map[digest.Digest]map[digest.Digest]rangeLayer
	slots  chan struct{}
}

type rangePlan struct {
	DecodedBytes int64           `json:"decodedBytes,omitempty"`
	Until        []int64         `json:"untilUnixNs,omitempty"`
	Version      int             `json:"version"`
	Source       digest.Digest   `json:"source"`
	Workload     digest.Digest   `json:"workload"`
	Tool         digest.Digest   `json:"tool"`
	Launch       digest.Digest   `json:"launch"`
	Profiles     []digest.Digest `json:"profiles"`
	Traces       []digest.Digest `json:"traces"`
	ChunkSize    int64           `json:"chunkSize"`
	Bytes        int64           `json:"bytes"`
	Layers       []rangeLayer    `json:"layers"`
}

type decodeChunk struct {
	Path             string `json:"path"`
	Offset           int64  `json:"offset"`
	Size             int64  `json:"size"`
	CompressedOffset int64  `json:"compressedOffset"`
	CompressedSize   int64  `json:"compressedSize"`
}

type rangeLayer struct {
	Decode     []decodeChunk `json:"decode,omitempty"`
	planDigest digest.Digest
	Digest     digest.Digest     `json:"digest"`
	TOC        digest.Digest     `json:"toc"`
	Size       int64             `json:"size"`
	Ranges     []readtrace.Range `json:"ranges"`
}

func validSHA(d digest.Digest) bool {
	return d.Validate() == nil && d.Algorithm() == digest.SHA256
}

func distinctDigests(ds []digest.Digest) bool {
	seen := make(map[digest.Digest]bool)
	for _, d := range ds {
		if !validSHA(d) || seen[d] {
			return false
		}
		seen[d] = true
	}
	return true
}

func (p rangePlan) validate(chunk, limit, decodedLimit int64) error {
	compressedOnly := p.Version == 1 && p.DecodedBytes == 0
	withDecode := p.Version == 2 && p.DecodedBytes > 0 && p.DecodedBytes <= decodedLimit
	if !compressedOnly && !withDecode {
		return fmt.Errorf("invalid plan version or decoded byte budget")
	}
	if !validSHA(p.Source) || !validSHA(p.Workload) || !validSHA(p.Tool) || !validSHA(p.Launch) ||
		len(p.Profiles) < 2 || len(p.Profiles) != len(p.Traces) || !distinctDigests(p.Profiles) || !distinctDigests(p.Traces) {
		return fmt.Errorf("invalid profile identity")
	}
	if p.Until != nil && len(p.Until) != len(p.Traces) {
		return fmt.Errorf("expected one startup timestamp per trace")
	}
	for _, ns := range p.Until {
		if ns <= 0 {
			return fmt.Errorf("invalid startup timestamp")
		}
	}
	if chunk <= 0 || p.ChunkSize != chunk || p.Bytes <= 0 || p.Bytes > limit {
		return fmt.Errorf("incompatible chunk size or byte budget")
	}
	remaining, decoded := p.Bytes, p.DecodedBytes
	seen := make(map[digest.Digest]bool)
	for _, l := range p.Layers {
		if !validSHA(l.Digest) || !validSHA(l.TOC) || seen[l.Digest] || len(l.Ranges) == 0 || l.Size <= 0 {
			return fmt.Errorf("invalid or duplicate layer")
		}
		seen[l.Digest] = true
		var end int64
		for _, r := range l.Ranges {
			if r.Offset < end || r.Offset%chunk != 0 || r.Size <= 0 || r.Size > remaining || r.Offset > l.Size-r.Size {
				return fmt.Errorf("invalid compressed range for %s", l.Digest)
			}
			end = r.Offset + r.Size
			if end != l.Size && end%chunk != 0 {
				return fmt.Errorf("partial cache block for %s", l.Digest)
			}
			remaining -= r.Size
		}
		type location struct {
			path   string
			offset int64
		}
		used := make(map[location]bool)
		spans := l.Ranges
		end = 0
		for _, c := range l.Decode {
			// Bound memory per active slot independently of the plan budget.
			key := location{c.Path, c.Offset}
			if !iofs.ValidPath(c.Path) || c.Path == "." || c.Offset < 0 || used[key] ||
				c.Size <= 0 || c.Size > reader.MaxPrefetchChunkSize || c.Size > decoded ||
				c.CompressedOffset < end || c.CompressedSize <= 0 {
				return fmt.Errorf("invalid planned gzip chunk")
			}
			used[key] = true
			for len(spans) > 0 && c.CompressedOffset >= spans[0].Offset+spans[0].Size {
				spans = spans[1:]
			}
			if len(spans) == 0 || c.CompressedOffset < spans[0].Offset ||
				c.CompressedSize > spans[0].Offset+spans[0].Size-c.CompressedOffset {
				return fmt.Errorf("gzip chunk outside planned range")
			}
			end = c.CompressedOffset + c.CompressedSize
			decoded -= c.Size
		}
	}
	if remaining != 0 || decoded != 0 {
		return fmt.Errorf("incorrect plan byte count")
	}
	return nil
}

func readRangePlan(path string, chunk, limit, decodedLimit int64) (*rangePlan, error) {
	const maxSize = 4 << 20
	if !filepath.IsAbs(path) {
		return nil, fmt.Errorf("plan requires an absolute path")
	}
	fi, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() || fi.Size() > maxSize {
		return nil, fmt.Errorf("invalid plan file or size")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	limited := &io.LimitedReader{R: f, N: maxSize + 1}
	h := digest.SHA256.Digester()
	dec := json.NewDecoder(io.TeeReader(limited, h.Hash()))
	dec.DisallowUnknownFields()
	var p rangePlan
	if err := dec.Decode(&p); err != nil {
		return nil, err
	}
	if dec.Decode(new(any)) != io.EOF || limited.N == 0 {
		return nil, fmt.Errorf("trailing data in plan")
	}
	if err := p.validate(chunk, limit, decodedLimit); err != nil {
		return nil, err
	}
	id := h.Digest()
	for i := range p.Layers {
		p.Layers[i].planDigest = id
	}
	return &p, nil
}

// Load trusted local plans once. A bad plan must not prevent daemon startup.
func loadRangePlans(cfg config.Config) *rangePlans {
	c := cfg.RangePrefetch
	if len(c.Plans) == 0 || cfg.NoPrefetch || cfg.DisableVerification || cfg.PassThrough {
		return nil
	}
	if c.Concurrency == 0 {
		c.Concurrency = 6
	}
	if c.MaxBytes <= 0 || c.Concurrency < 1 || c.Concurrency > 16 {
		log.L.Warn("range prefetch requires positive max_bytes and concurrency in [1,16]")
		return nil
	}
	chunk := cfg.ChunkSize
	if chunk == 0 {
		chunk = remote.DefaultChunkSize
	}
	plans := &rangePlans{images: make(map[digest.Digest]map[digest.Digest]rangeLayer), slots: make(chan struct{}, c.Concurrency)}
	for _, path := range c.Plans {
		p, err := readRangePlan(path, chunk, c.MaxBytes, c.MaxDecodedBytes)
		if err != nil {
			log.L.WithError(err).WithField("path", path).Warn("ignoring invalid range prefetch plan")
			continue
		}
		if _, exists := plans.images[p.Source]; exists {
			log.L.WithField("source", p.Source).Warn("ignoring conflicting range prefetch plans")
			plans.images[p.Source] = nil
			continue
		}
		layers := make(map[digest.Digest]rangeLayer)
		for _, l := range p.Layers {
			layers[l.Digest] = l
		}
		plans.images[p.Source] = layers
	}
	return plans
}

// PrefetchRanges fills the existing compressed cache of a verified target.
// It never executes a plan for a tag, an adjacent layer or a tracing session.
func PrefetchRanges(ctx context.Context, target Layer) error {
	l, ok := target.(*layerRef)
	if !ok || l.resolver.rangePlans == nil || l.readTrace != nil {
		return nil
	}
	p := l.resolver.rangePlans
	spec, ok := p.images[l.manifest][l.desc.Digest]
	if !ok || !l.rangesMu.TryLock() {
		return nil
	}
	defer l.rangesMu.Unlock()
	l.verifyMu.Lock()
	verified := l.verified
	l.verifyMu.Unlock()
	if !verified || spec.Size != l.blob.Size() || spec.TOC != l.verifiableReader.Metadata().TOCDigest() {
		return fmt.Errorf("range plan does not match verified layer %s", l.desc.Digest)
	}
	start := time.Now()
	ctx, cancel := context.WithTimeout(ctx, l.resolver.prefetchTimeout)
	defer cancel()
	err := prefetchAll(ctx, p, spec.Ranges, func(ctx context.Context, span readtrace.Range) error {
		// Commit a disk cache block before releasing its request slot.
		return l.blob.Cache(span.Offset, span.Size, remote.WithRangePrefetch(ctx), remote.WithCacheOpts(cache.Direct()))
	})
	if err != nil {
		return err
	}
	if len(spec.Decode) > 0 {
		if err := prefetchAll(ctx, p, spec.Decode, l.decodeChunk); err != nil {
			return fmt.Errorf("decode planned chunks: %w", err)
		}
	}
	var decoded int64
	for _, c := range spec.Decode {
		decoded += c.Size
	}
	var planned int64
	for _, span := range spec.Ranges {
		planned += span.Size
	}
	log.G(ctx).WithFields(log.Fields{
		"plan": spec.planDigest, "manifest": l.manifest, "layer": spec.Digest,
		"decodedChunks": len(spec.Decode), "decodedBytes": decoded,
		"ranges": len(spec.Ranges), "plannedBytes": planned, "elapsed": time.Since(start),
	}).Info("completed range prefetch")
	return nil
}

func (l *layer) decodeChunk(ctx context.Context, c decodeChunk) error {
	meta := l.verifiableReader.Metadata()
	id := meta.RootID()
	for part := range strings.SplitSeq(c.Path, "/") {
		next, _, err := meta.GetChild(id, part)
		if err != nil {
			return fmt.Errorf("planned path missing from verified TOC")
		}
		id = next
	}
	// Never turn an evicted block into another request. Limit read-ahead
	// to the planned member, even for a small chunk of a large file.
	local := readerAtFunc(func(b []byte, off int64) (int, error) {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		return l.blob.ReadAt(b, off, remote.WithCacheOnly(), remote.WithCacheOpts(cache.Direct()))
	})
	src := io.NewSectionReader(local, c.CompressedOffset, c.CompressedSize)
	return l.verifiableReader.CacheGzipChunk(id, c.Offset, c.Size, bufio.NewReaderSize(src, int(min(c.CompressedSize, 256<<10))))
}

func prefetchAll[T any](ctx context.Context, p *rangePlans, spans []T, cache func(context.Context, T) error) error {
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	var workers sync.WaitGroup
dispatch:
	for _, span := range spans {
		select {
		case <-ctx.Done():
			break dispatch
		case p.slots <- struct{}{}:
		}
		workers.Go(func() {
			defer func() { <-p.slots }()
			if ctx.Err() != nil {
				return
			}
			if err := cache(ctx, span); err != nil {
				cancel(err)
			}
		})
	}
	workers.Wait()
	return context.Cause(ctx)
}
