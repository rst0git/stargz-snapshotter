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
	"math/rand/v2"
	"sync"
	"time"

	"github.com/containerd/log"
	"github.com/containerd/stargz-snapshotter/cache"
	"github.com/containerd/stargz-snapshotter/fs/config"
	"github.com/containerd/stargz-snapshotter/fs/remote"
)

const (
	defaultBackgroundSpanBytes   = 16 << 20
	defaultBackgroundConcurrency = 4
	maxBackgroundConcurrency     = 16
	defaultBackgroundSpanTimeout = 300 * time.Second
	backgroundRetryFirst         = time.Second
	backgroundRetryLimit         = 2 * time.Minute
)

// compressedFetcher copies whole layer blobs into the compressed cache. It
// never decodes: a later read takes the chunks from that cache and decodes and
// verifies them against the TOC exactly as it would after an on-demand fetch.
//
// A layer's job retries failed spans until every byte is cached or the layer
// is closed. All jobs share the request slots and the rate limit. Free slots
// go to layers with a range plan first, then to the largest layer.
type compressedFetcher struct {
	span        int64
	delay       time.Duration
	workers     int
	spanTimeout time.Duration
	retryFirst  time.Duration
	retryLimit  time.Duration
	clock       clock
	slots       *fetchSlots
	limit       *rateLimiter
}

// spanCacher is the part of remote.Blob that a compressed background fetch uses.
type spanCacher interface {
	Size() int64
	FetchedSize() int64
	Cache(offset int64, size int64, opts ...remote.Option) error
}

// newCompressedFetcher returns nil unless the compressed mode is selected.
func newCompressedFetcher(cfg config.Config) *compressedFetcher {
	c := cfg.BackgroundFetch
	if cfg.NoBackgroundFetch || c.Mode == "" {
		return nil
	}
	if c.Mode != config.BackgroundFetchCompressed {
		log.L.WithField("mode", c.Mode).Warn("unknown background fetch mode; decoding whole layers instead")
		return nil
	}
	if c.MaxConcurrency == 0 {
		c.MaxConcurrency = defaultBackgroundConcurrency
	}
	if c.MaxConcurrency < 1 || c.MaxConcurrency > maxBackgroundConcurrency ||
		c.MaxBytesPerSec < 0 || c.DelaySec < 0 || c.SpanBytes < 0 {
		log.L.Warn("compressed background fetch requires max_concurrency in [1,16] and non-negative limits; decoding whole layers instead")
		return nil
	}
	chunk := cfg.ChunkSize
	if chunk == 0 {
		chunk = remote.DefaultChunkSize
	}
	span := c.SpanBytes
	if span == 0 {
		span = defaultBackgroundSpanBytes
	}
	// A range prefetch request must start and end on cache blocks.
	span = max(chunk, span/chunk*chunk)
	timeout := time.Duration(cfg.FetchTimeoutSec) * time.Second
	if timeout == 0 {
		timeout = defaultBackgroundSpanTimeout
	}
	clk := realClock{}
	f := &compressedFetcher{
		span:        span,
		delay:       time.Duration(c.DelaySec) * time.Second,
		workers:     c.MaxConcurrency,
		spanTimeout: timeout,
		retryFirst:  backgroundRetryFirst,
		retryLimit:  backgroundRetryLimit,
		clock:       clk,
		slots:       newFetchSlots(c.MaxConcurrency),
	}
	if c.MaxBytesPerSec > 0 {
		f.limit = &rateLimiter{bytesPerSec: float64(c.MaxBytesPerSec), clock: clk}
	}
	return f
}

// fetchPriority orders layers competing for request slots.
type fetchPriority struct {
	planned bool
	size    int64
}

func (p fetchPriority) before(q fetchPriority) bool {
	if p.planned != q.planned {
		return p.planned
	}
	return p.size > q.size
}

// run fills the compressed cache of b. It returns nil once every span has been
// cached, or the context error once ctx is cancelled. Other errors are retried.
func (f *compressedFetcher) run(ctx context.Context, b spanCacher, prio fetchPriority) error {
	if err := f.clock.Sleep(ctx, f.delay); err != nil {
		return err
	}
	size := b.Size()
	var (
		mu      sync.Mutex
		next    int64
		workers sync.WaitGroup
	)
	take := func() (int64, bool) {
		mu.Lock()
		defer mu.Unlock()
		off := next
		next += f.span
		return off, off < size
	}
	spans := int((size + f.span - 1) / f.span)
	for range min(f.workers, spans) {
		workers.Go(func() {
			for off, ok := take(); ok && ctx.Err() == nil; off, ok = take() {
				f.fetchSpan(ctx, b, prio, off, min(f.span, size-off))
			}
		})
	}
	workers.Wait()
	return ctx.Err()
}

// fetchSpan returns once the span is cached or ctx is cancelled.
func (f *compressedFetcher) fetchSpan(ctx context.Context, b spanCacher, prio fetchPriority, off, size int64) {
	for failures := 0; ; failures++ {
		if failures > 0 {
			wait := f.backoff(failures)
			if err := f.clock.Sleep(ctx, wait); err != nil {
				return
			}
		}
		if err := f.slots.acquire(ctx, prio); err != nil {
			return
		}
		err := f.cacheSpan(ctx, b, off, size)
		f.slots.release()
		if err == nil || ctx.Err() != nil {
			return
		}
		// Log the 1st, 2nd, 4th, 8th... failure so that a long outage
		// does not flood the log.
		entry := log.G(ctx).WithError(err).WithFields(log.Fields{
			"offset": off, "size": size, "failures": failures + 1,
		})
		if n := failures + 1; n&(n-1) == 0 {
			entry.Warn("background fetch of compressed span failed; retrying")
		} else {
			entry.Debug("background fetch of compressed span failed; retrying")
		}
	}
}

func (f *compressedFetcher) cacheSpan(ctx context.Context, b spanCacher, off, size int64) error {
	// Charge the whole span first and refund the cached chunks afterwards,
	// so that resuming a mostly cached layer does not wait for the limit.
	if err := f.limit.wait(ctx, size); err != nil {
		return err
	}
	var requested int64
	spanCtx, cancel := context.WithTimeout(ctx, f.spanTimeout)
	defer cancel()
	// A range prefetch has its own cancellation scope and skips cached chunks.
	// It does not join on-demand singleflight groups, so cancelling it never
	// fails a read. A read racing with this span may fetch the same chunk.
	err := b.Cache(off, size,
		remote.WithRangePrefetch(spanCtx),
		remote.WithCacheOpts(cache.Direct()), // Do not pollute mem cache
		remote.WithFetchObserver(func(n int64) { requested += n }),
	)
	f.limit.refund(size - requested)
	return err
}

// backoff returns a jittered delay between half and all of an exponentially
// growing wait, capped at retryLimit.
func (f *compressedFetcher) backoff(failures int) time.Duration {
	wait := f.retryLimit
	if shift := failures - 1; shift < 30 && f.retryFirst<<shift < f.retryLimit {
		wait = f.retryFirst << shift
	}
	return wait/2 + rand.N(wait/2+1)
}

// fetchSlots is a counting semaphore that grants a freed slot to the waiter
// with the highest priority, in arrival order among equals.
type fetchSlots struct {
	mu      sync.Mutex
	free    int
	seq     uint64
	waiters []*slotWaiter
}

type slotWaiter struct {
	prio  fetchPriority
	seq   uint64
	ready chan struct{}
}

func newFetchSlots(n int) *fetchSlots {
	return &fetchSlots{free: n}
}

func (s *fetchSlots) acquire(ctx context.Context, prio fetchPriority) error {
	s.mu.Lock()
	if s.free > 0 { // waiters exist only while no slot is free
		s.free--
		s.mu.Unlock()
		return nil
	}
	s.seq++
	w := &slotWaiter{prio: prio, seq: s.seq, ready: make(chan struct{})}
	s.waiters = append(s.waiters, w)
	s.mu.Unlock()

	select {
	case <-w.ready:
		return nil
	case <-ctx.Done():
	}
	s.mu.Lock()
	for i, o := range s.waiters {
		if o == w {
			s.waiters = append(s.waiters[:i], s.waiters[i+1:]...)
			s.mu.Unlock()
			return ctx.Err()
		}
	}
	s.mu.Unlock()
	// The slot was granted while ctx was cancelled. Pass it on.
	s.release()
	return ctx.Err()
}

func (s *fetchSlots) release() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.waiters) == 0 {
		s.free++
		return
	}
	best := 0
	for i, w := range s.waiters[1:] {
		b := s.waiters[best]
		if w.prio.before(b.prio) || (w.prio == b.prio && w.seq < b.seq) {
			best = i + 1
		}
	}
	w := s.waiters[best]
	s.waiters = append(s.waiters[:best], s.waiters[best+1:]...)
	close(w.ready)
}

// rateLimiter paces requests to an average number of bytes per second. Each
// request waits until the bytes reserved before it have been paced out. A nil
// limiter does not limit.
type rateLimiter struct {
	mu          sync.Mutex
	bytesPerSec float64
	next        time.Time
	clock       clock
}

func (r *rateLimiter) duration(n int64) time.Duration {
	return time.Duration(float64(n) / r.bytesPerSec * float64(time.Second))
}

func (r *rateLimiter) wait(ctx context.Context, n int64) error {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	now := r.clock.Now()
	if r.next.Before(now) {
		r.next = now
	}
	at := r.next
	r.next = r.next.Add(r.duration(n))
	r.mu.Unlock()
	return r.clock.Sleep(ctx, at.Sub(now))
}

// refund returns bytes that a request reserved but did not use.
func (r *rateLimiter) refund(n int64) {
	if r == nil || n <= 0 {
		return
	}
	r.mu.Lock()
	r.next = r.next.Add(-r.duration(n))
	r.mu.Unlock()
}

type clock interface {
	Now() time.Time
	// Sleep waits for d or until ctx is done, and then returns ctx.Err().
	Sleep(ctx context.Context, d time.Duration) error
}

type realClock struct{}

func (realClock) Now() time.Time { return time.Now() }

func (realClock) Sleep(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
	case <-ctx.Done():
	}
	return ctx.Err()
}
