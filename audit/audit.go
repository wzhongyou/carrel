package audit

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sync"
	"time"

	"github.com/wzhongyou/carrel/types"
)

// Auditor records structured audit events.
type Auditor interface {
	Log(ctx context.Context, event types.AuditEvent) error
	Close() error
}

// JSONLWriter writes audit events as newline-delimited JSON.
type JSONLWriter struct {
	mu sync.Mutex
	w  io.WriteCloser
}

func NewJSONLWriter(w io.WriteCloser) *JSONLWriter {
	return &JSONLWriter{w: w}
}

func NewJSONLFile(path string) (*JSONLWriter, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, fmt.Errorf("audit: failed to open log file: %w", err)
	}
	return NewJSONLWriter(f), nil
}

func (jw *JSONLWriter) Log(ctx context.Context, event types.AuditEvent) error {
	jw.mu.Lock()
	defer jw.mu.Unlock()

	if event.Time.IsZero() {
		event.Time = time.Now()
	}

	data, err := json.Marshal(event)
	if err != nil {
		return fmt.Errorf("audit: failed to marshal event: %w", err)
	}

	_, err = fmt.Fprintf(jw.w, "%s\n", data)
	return err
}

func (jw *JSONLWriter) Close() error {
	jw.mu.Lock()
	defer jw.mu.Unlock()
	if jw.w != nil {
		return jw.w.Close()
	}
	return nil
}

// MemoryAuditor collects audit events in memory.
type MemoryAuditor struct {
	mu     sync.RWMutex
	events []types.AuditEvent
}

func NewMemoryAuditor() *MemoryAuditor {
	return &MemoryAuditor{
		events: make([]types.AuditEvent, 0),
	}
}

func (ma *MemoryAuditor) Log(ctx context.Context, event types.AuditEvent) error {
	ma.mu.Lock()
	defer ma.mu.Unlock()

	if event.Time.IsZero() {
		event.Time = time.Now()
	}

	ma.events = append(ma.events, event)
	return nil
}

func (ma *MemoryAuditor) Events() []types.AuditEvent {
	ma.mu.RLock()
	defer ma.mu.RUnlock()

	events := make([]types.AuditEvent, len(ma.events))
	copy(events, ma.events)
	return events
}

func (ma *MemoryAuditor) Count() int {
	ma.mu.RLock()
	defer ma.mu.RUnlock()
	return len(ma.events)
}

func (ma *MemoryAuditor) Reset() {
	ma.mu.Lock()
	defer ma.mu.Unlock()
	ma.events = make([]types.AuditEvent, 0)
}

func (ma *MemoryAuditor) Close() error {
	return nil
}

// NoopAuditor discards all audit events.
type NoopAuditor struct{}

func (NoopAuditor) Log(ctx context.Context, event types.AuditEvent) error {
	return nil
}

func (NoopAuditor) Close() error {
	return nil
}

// HookAuditor delegates each audit event to a callback.
type HookAuditor struct {
	fn func(ctx context.Context, event types.AuditEvent) error
}

func NewHookAuditor(fn func(ctx context.Context, event types.AuditEvent) error) *HookAuditor {
	return &HookAuditor{fn: fn}
}

func (ha *HookAuditor) Log(ctx context.Context, event types.AuditEvent) error {
	if ha.fn == nil {
		return nil
	}
	return ha.fn(ctx, event)
}

func (ha *HookAuditor) Close() error {
	return nil
}
