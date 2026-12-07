package main

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"
)

const (
	DefaultLogCapacity = 1000
	MinLogCapacity     = 100
	MaxLogCapacity     = 5000
	InitialLogPageSize = 300
	MaxLogMessageRunes = 1024
)

type LogEntry struct {
	ID        uint64 `json:"id"`
	Timestamp string `json:"timestamp"`
	Level     string `json:"level"`
	Component string `json:"component"`
	Message   string `json:"message"`
}

type LogSettings struct {
	Capacity int `json:"capacity"`
	Count    int `json:"count"`
}

// LogBuffer is a bounded, concurrency-safe ring. Log messages are truncated so
// one unexpectedly large record cannot defeat the memory bound.
type LogBuffer struct {
	mu      sync.RWMutex
	entries []LogEntry
	start   int
	size    int
	nextID  uint64
}

func NewLogBuffer(capacity int) *LogBuffer {
	capacity = clampLogCapacity(capacity)
	return &LogBuffer{entries: make([]LogEntry, capacity)}
}

func clampLogCapacity(capacity int) int {
	if capacity < MinLogCapacity {
		return MinLogCapacity
	}
	if capacity > MaxLogCapacity {
		return MaxLogCapacity
	}
	return capacity
}

func (b *LogBuffer) append(entry LogEntry) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.nextID++
	entry.ID = b.nextID
	if b.size < len(b.entries) {
		index := (b.start + b.size) % len(b.entries)
		b.entries[index] = entry
		b.size++
		return
	}
	b.entries[b.start] = entry
	b.start = (b.start + 1) % len(b.entries)
}

// Get returns new entries after afterID. A zero or expired cursor returns the
// latest page, which lets the UI recover cleanly after ring rotation.
func (b *LogBuffer) Get(afterID uint64) []LogEntry {
	b.mu.RLock()
	defer b.mu.RUnlock()
	if b.size == 0 {
		return []LogEntry{}
	}
	first := b.entries[b.start].ID
	from := 0
	if afterID == 0 || afterID+1 < first {
		from = b.size - InitialLogPageSize
		if from < 0 {
			from = 0
		}
	}
	result := make([]LogEntry, 0, b.size-from)
	for offset := from; offset < b.size; offset++ {
		entry := b.entries[(b.start+offset)%len(b.entries)]
		if afterID == 0 || afterID+1 < first || entry.ID > afterID {
			result = append(result, entry)
		}
	}
	return result
}

func (b *LogBuffer) Clear() {
	b.mu.Lock()
	defer b.mu.Unlock()
	clear(b.entries)
	b.start = 0
	b.size = 0
}

func (b *LogBuffer) SetCapacity(capacity int) LogSettings {
	capacity = clampLogCapacity(capacity)
	b.mu.Lock()
	defer b.mu.Unlock()
	keep := b.size
	if keep > capacity {
		keep = capacity
	}
	next := make([]LogEntry, capacity)
	firstToKeep := b.size - keep
	for index := 0; index < keep; index++ {
		next[index] = b.entries[(b.start+firstToKeep+index)%len(b.entries)]
	}
	b.entries = next
	b.start = 0
	b.size = keep
	return LogSettings{Capacity: capacity, Count: keep}
}

func (b *LogBuffer) Settings() LogSettings {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return LogSettings{Capacity: len(b.entries), Count: b.size}
}

type ringLogHandler struct {
	buffer *LogBuffer
	attrs  []slog.Attr
}

func NewRingLogHandler(buffer *LogBuffer) slog.Handler {
	return &ringLogHandler{buffer: buffer}
}

func (h *ringLogHandler) Enabled(context.Context, slog.Level) bool { return true }

func (h *ringLogHandler) Handle(_ context.Context, record slog.Record) error {
	component := "app"
	findComponent(h.attrs, &component)
	record.Attrs(func(attr slog.Attr) bool {
		findComponent([]slog.Attr{attr}, &component)
		return true
	})
	message := record.Message
	var fields []string
	appendLogFields(h.attrs, &fields)
	record.Attrs(func(attr slog.Attr) bool {
		appendLogField(attr, &fields)
		return true
	})
	if len(fields) > 0 {
		message += " · " + strings.Join(fields, " ")
	}
	if runes := []rune(message); len(runes) > MaxLogMessageRunes {
		message = string(runes[:MaxLogMessageRunes]) + "..."
	}
	h.buffer.append(LogEntry{
		Timestamp: record.Time.Format(time.RFC3339Nano),
		Level:     strings.ToUpper(record.Level.String()),
		Component: component,
		Message:   message,
	})
	return nil
}

func appendLogFields(attrs []slog.Attr, fields *[]string) {
	for _, attr := range attrs {
		appendLogField(attr, fields)
	}
}

func appendLogField(attr slog.Attr, fields *[]string) {
	attr.Value = attr.Value.Resolve()
	if attr.Value.Kind() == slog.KindGroup {
		appendLogFields(attr.Value.Group(), fields)
		return
	}
	key := strings.ToLower(attr.Key)
	if key == "component" || strings.Contains(key, "password") || strings.Contains(key, "private_key") || strings.Contains(key, "secret") || strings.Contains(key, "token") {
		return
	}
	value := attr.Value.Any()
	*fields = append(*fields, fmt.Sprintf("%s=%q", attr.Key, fmt.Sprint(value)))
}

func (h *ringLogHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	combined := make([]slog.Attr, 0, len(h.attrs)+len(attrs))
	combined = append(combined, h.attrs...)
	combined = append(combined, attrs...)
	return &ringLogHandler{buffer: h.buffer, attrs: combined}
}

func (h *ringLogHandler) WithGroup(string) slog.Handler { return h }

func findComponent(attrs []slog.Attr, target *string) {
	for _, attr := range attrs {
		attr.Value = attr.Value.Resolve()
		if attr.Key == "component" && attr.Value.Kind() == slog.KindString {
			*target = attr.Value.String()
		}
		if attr.Value.Kind() == slog.KindGroup {
			findComponent(attr.Value.Group(), target)
		}
	}
}

type multiLogHandler struct{ handlers []slog.Handler }

func NewMultiLogHandler(handlers ...slog.Handler) slog.Handler {
	return &multiLogHandler{handlers: handlers}
}

func (h *multiLogHandler) Enabled(ctx context.Context, level slog.Level) bool {
	for _, handler := range h.handlers {
		if handler.Enabled(ctx, level) {
			return true
		}
	}
	return false
}

func (h *multiLogHandler) Handle(ctx context.Context, record slog.Record) error {
	for _, handler := range h.handlers {
		if handler.Enabled(ctx, record.Level) {
			if err := handler.Handle(ctx, record.Clone()); err != nil {
				return err
			}
		}
	}
	return nil
}

func (h *multiLogHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	result := make([]slog.Handler, len(h.handlers))
	for i, handler := range h.handlers {
		result[i] = handler.WithAttrs(attrs)
	}
	return &multiLogHandler{handlers: result}
}

func (h *multiLogHandler) WithGroup(name string) slog.Handler {
	result := make([]slog.Handler, len(h.handlers))
	for i, handler := range h.handlers {
		result[i] = handler.WithGroup(name)
	}
	return &multiLogHandler{handlers: result}
}
