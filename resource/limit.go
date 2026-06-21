// Package resource provides resource limiting and monitoring for sandboxed execution.
package resource

import (
	"fmt"
	"sync"
	"time"
)

// Limit defines resource constraints for a sandbox execution.
type Limit struct {
	Timeout       time.Duration
	CPUQuota      int64
	MemoryBytes   int64
	PidsMax       int64
	FileSizeBytes int64
	OpenFiles     int64
	OutputBytes   int64
}

// DefaultLimit returns sensible default resource limits.
func DefaultLimit() Limit {
	return Limit{
		Timeout:     2 * time.Minute,
		MemoryBytes: 1 << 30, // 1 GiB
		PidsMax:     128,
		OutputBytes: 4 << 20, // 4 MiB
	}
}

// ReadOnlyLimit returns limits suitable for read-only operations.
func ReadOnlyLimit() Limit {
	return Limit{
		Timeout:     1 * time.Minute,
		MemoryBytes: 512 << 20, // 512 MiB
		PidsMax:     64,
		OutputBytes: 1 << 20, // 1 MiB
	}
}

// Monitor tracks resource usage during execution.
type Monitor struct {
	mu         sync.Mutex
	startTime  time.Time
	endTime    time.Time
	maxRSS     int64
	cpuTime    time.Duration
	pidsPeak   int64
	outputSize int64
	truncated  bool
}

// NewMonitor creates a new resource monitor.
func NewMonitor() *Monitor {
	return &Monitor{}
}

// Start begins monitoring.
func (m *Monitor) Start() {
	m.mu.Lock()
	m.startTime = time.Now()
	m.mu.Unlock()
}

// Stop ends monitoring.
func (m *Monitor) Stop() {
	m.mu.Lock()
	m.endTime = time.Now()
	m.mu.Unlock()
}

// RecordOutput tracks output size and truncation.
func (m *Monitor) RecordOutput(size int64, truncated bool) {
	m.mu.Lock()
	m.outputSize = size
	m.truncated = truncated
	m.mu.Unlock()
}

// RecordRSS records the max RSS.
func (m *Monitor) RecordRSS(rss int64) {
	m.mu.Lock()
	if rss > m.maxRSS {
		m.maxRSS = rss
	}
	m.mu.Unlock()
}

// RecordPids records peak process count.
func (m *Monitor) RecordPids(pids int64) {
	m.mu.Lock()
	if pids > m.pidsPeak {
		m.pidsPeak = pids
	}
	m.mu.Unlock()
}

// Usage returns the current resource usage.
func (m *Monitor) Usage() Usage {
	m.mu.Lock()
	defer m.mu.Unlock()

	duration := m.endTime.Sub(m.startTime)
	if m.endTime.IsZero() {
		duration = time.Since(m.startTime)
	}

	return Usage{
		CPUTimeMillis: m.cpuTime.Milliseconds(),
		MaxRSSBytes:   m.maxRSS,
		PidsPeak:      m.pidsPeak,
		OutputBytes:   m.outputSize,
		Truncated:     m.truncated,
		Duration:      duration,
	}
}

// Usage holds resource usage information.
type Usage struct {
	CPUTimeMillis int64
	MaxRSSBytes   int64
	PidsPeak      int64
	OutputBytes   int64
	Truncated     bool
	Duration      time.Duration
}

// LimitWriter wraps a byte collector and truncates at a maximum size.
type LimitWriter struct {
	mu       sync.Mutex
	buf      []byte
	maxBytes int64
	written  int64
	truncated bool
}

// NewLimitWriter creates a writer that enforces an output size limit.
func NewLimitWriter(maxBytes int64) *LimitWriter {
	return &LimitWriter{
		buf:      make([]byte, 0, minInt64(maxBytes, 64*1024)),
		maxBytes: maxBytes,
	}
}

// Write implements io.Writer, truncating at maxBytes.
func (lw *LimitWriter) Write(p []byte) (n int, err error) {
	lw.mu.Lock()
	defer lw.mu.Unlock()

	if lw.truncated {
		return len(p), nil // pretend to accept the data
	}

	room := lw.maxBytes - lw.written
	if room <= 0 {
		lw.truncated = true
		return len(p), nil
	}

	toWrite := p
	if int64(len(p)) > room {
		toWrite = p[:room]
		lw.truncated = true
	}

	lw.buf = append(lw.buf, toWrite...)
	lw.written += int64(len(toWrite))

	if lw.truncated {
		return len(p), nil // report all bytes written to avoid breaking the writer
	}

	return len(toWrite), nil
}

// String returns the collected output.
func (lw *LimitWriter) String() string {
	lw.mu.Lock()
	defer lw.mu.Unlock()
	return string(lw.buf)
}

// Bytes returns the collected output as bytes.
func (lw *LimitWriter) Bytes() []byte {
	lw.mu.Lock()
	defer lw.mu.Unlock()
	result := make([]byte, len(lw.buf))
	copy(result, lw.buf)
	return result
}

// IsTruncated returns whether the output was truncated.
func (lw *LimitWriter) IsTruncated() bool {
	lw.mu.Lock()
	defer lw.mu.Unlock()
	return lw.truncated
}

// Written returns the total bytes written (before truncation).
func (lw *LimitWriter) Written() int64 {
	lw.mu.Lock()
	defer lw.mu.Unlock()
	return lw.written
}

func minInt64(a, b int64) int64 {
	if a < b {
		return a
	}
	return b
}

// TimeoutError indicates a command exceeded its time limit.
type TimeoutError struct {
	Limit   time.Duration
	Elapsed time.Duration
}

func (e *TimeoutError) Error() string {
	return fmt.Sprintf("resource: timeout after %v (limit: %v)", e.Elapsed.Round(time.Millisecond), e.Limit)
}

// OutputLimitError indicates output exceeded the maximum size.
type OutputLimitError struct {
	Limit int64
	Size  int64
}

func (e *OutputLimitError) Error() string {
	return fmt.Sprintf("resource: output size %d exceeds limit %d", e.Size, e.Limit)
}
