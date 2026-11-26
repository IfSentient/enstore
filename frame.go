package enstore

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
)

// Magic strings identifying each framed block type. A frame is
// magic(8) | body | sha256(magic|body)(32).
const (
	// MagicData marks a framed encrypted data block.
	MagicData = "ENSTBLK1"
	// MagicParity marks a framed parity block.
	MagicParity = "ENSTPAR1"
	// MagicIndex marks a framed index copy.
	MagicIndex = "ENSTIDX1"
)

// frameOverhead is the frame size beyond the body: magic + hash.
const frameOverhead = 8 + 32

// Sentinel errors for corruption and recovery failures. Callers classify
// damage with errors.Is.
var (
	// ErrCorrupt means stored bytes are corrupt or truncated.
	ErrCorrupt = errors.New("enstore: corrupt or truncated data")
	// ErrUnrecoverable means damage exceeds the available redundancy.
	ErrUnrecoverable = errors.New("enstore: damaged data cannot be recovered")
	// ErrIndexDegraded means the index was saved with fewer copies than configured.
	ErrIndexDegraded = errors.New("enstore: index saved with fewer copies than configured")
)

// frame returns magic | body | sha256(magic|body) in a new slice.
func frame(magic string, body []byte) []byte {
	raw := make([]byte, 0, len(magic)+len(body)+sha256.Size)
	raw = append(raw, magic...)
	raw = append(raw, body...)
	sum := sha256.Sum256(raw)
	raw = append(raw, sum[:]...)
	return raw
}

// unframe verifies a framed blob and returns its body, which aliases raw;
// callers that mutate the body must copy it first. Every failure returns an
// error wrapping ErrCorrupt.
func unframe(magic string, raw []byte) ([]byte, error) {
	if len(raw) < frameOverhead {
		return nil, fmt.Errorf("%w: short frame (%d bytes)", ErrCorrupt, len(raw))
	}
	if string(raw[:len(magic)]) != magic {
		return nil, fmt.Errorf("%w: bad magic %q, want %q", ErrCorrupt, raw[:len(magic)], magic)
	}
	body := raw[len(magic) : len(raw)-sha256.Size]
	sum := sha256.Sum256(raw[:len(raw)-sha256.Size])
	if !bytes.Equal(sum[:], raw[len(raw)-sha256.Size:]) {
		return nil, fmt.Errorf("%w: hash mismatch", ErrCorrupt)
	}
	return body, nil
}

// hasMagic reports whether raw starts with the given magic bytes. It does not
// verify the frame hash.
func hasMagic(raw []byte, magic string) bool {
	return len(raw) >= len(magic) && string(raw[:len(magic)]) == magic
}

// frameIndex frames an index copy body prefixed with its big-endian
// generation number: frame(MagicIndex, gen(8) | body).
func frameIndex(gen uint64, body []byte) []byte {
	inner := make([]byte, 8+len(body))
	binary.BigEndian.PutUint64(inner, gen)
	copy(inner[8:], body)
	return frame(MagicIndex, inner)
}

// unframeIndex verifies an index frame and returns its generation and body.
// The body aliases raw. Failures wrap ErrCorrupt.
func unframeIndex(raw []byte) (uint64, []byte, error) {
	inner, err := unframe(MagicIndex, raw)
	if err != nil {
		return 0, nil, err
	}
	if len(inner) < 8 {
		return 0, nil, fmt.Errorf("%w: index frame missing generation", ErrCorrupt)
	}
	return binary.BigEndian.Uint64(inner[:8]), inner[8:], nil
}
