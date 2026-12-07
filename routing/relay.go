package routing

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
)

const DefaultCopyBufferSize = 32 * 1024

type CloseWriter interface {
	CloseWrite() error
}

type relayResult struct {
	dst net.Conn
	err error
}

type connectionPair struct {
	mu        sync.Mutex
	left      net.Conn
	right     net.Conn
	closed    bool
	closeOnce sync.Once
}

func newConnectionPair(left net.Conn) *connectionPair {
	return &connectionPair{left: left}
}

func (p *connectionPair) setRight(right net.Conn) {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		if right != nil {
			_ = right.Close()
		}
		return
	}
	p.right = right
	p.mu.Unlock()
}

func (p *connectionPair) Close() {
	p.closeOnce.Do(func() {
		p.mu.Lock()
		p.closed = true
		left, right := p.left, p.right
		p.mu.Unlock()
		if left != nil {
			_ = left.Close()
		}
		if right != nil {
			_ = right.Close()
		}
	})
}

// Relay copies bytes in both directions with bounded memory. When a connection
// supports CloseWrite, EOF is propagated as a half-close and the reverse copy
// may finish normally. If it does not, Relay closes both sides on EOF to avoid
// leaving a copy goroutine blocked forever; that fallback may end reverse traffic.
func Relay(ctx context.Context, left, right net.Conn, bufferSize int) error {
	if left == nil || right == nil {
		return errors.New("relay requires two connections")
	}
	return relayPair(ctx, newConnectionPair(left), right, bufferSize)
}

func relayPair(ctx context.Context, pair *connectionPair, right net.Conn, bufferSize int) error {
	if bufferSize <= 0 {
		bufferSize = DefaultCopyBufferSize
	}
	pair.setRight(right)
	defer pair.Close()
	left := pair.left

	results := make(chan relayResult, 2)
	copyDirection := func(dst, src net.Conn) {
		buffer := make([]byte, bufferSize)
		_, err := io.CopyBuffer(dst, src, buffer)
		results <- relayResult{dst: dst, err: err}
	}
	go copyDirection(right, left)
	go copyDirection(left, right)

	cancelDone := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			pair.Close()
		case <-cancelDone:
		}
	}()
	defer close(cancelDone)

	var firstErr error
	for completed := 0; completed < 2; completed++ {
		result := <-results
		if result.err != nil && !errors.Is(result.err, net.ErrClosed) && firstErr == nil {
			firstErr = result.err
		}
		if completed == 1 {
			continue
		}
		if ctx.Err() != nil || result.err != nil {
			pair.Close()
			continue
		}
		// EOF from src means dst has received all bytes. Preserve the opposite
		// direction when dst can express TCP-style write-half closure.
		if closeWriter, ok := result.dst.(CloseWriter); ok {
			if err := closeWriter.CloseWrite(); err != nil && !errors.Is(err, net.ErrClosed) {
				firstErr = errors.Join(firstErr, fmt.Errorf("half-close destination: %w", err))
				pair.Close()
			}
		} else {
			pair.Close()
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return firstErr
}
