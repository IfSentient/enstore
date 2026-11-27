package enstore

import (
	"bytes"
	"errors"
	"fmt"
	"os"
)

// Fault errors, so a test can say which failure it injected with errors.Is
// instead of matching text. The rendered messages are unchanged.
var (
	// ErrSimulatedFailNth is the one-shot fault of failNth.
	ErrSimulatedFailNth = errors.New("transient simulated failure")
	// ErrSimulatedDead is the permanent fault of failAfter.
	ErrSimulatedDead = errors.New("store is dead")
)

// memStore is an in-memory BlockReader/BlockWriter/IndexReader for tests.
// It also models faults: named write failures, a store that dies after n
// successful writes, and a single transient write failure. Arming is measured
// from the call that arms it; tests arm one mode at a time.
type memStore struct {
	files         map[string][]byte
	failWrites    map[string]bool
	writes        int // total write attempts, for debugging and later tasks
	failAfterLeft int // remaining successful writes allowed; -1 = disarmed
	failNthLeft   int // countdown to a single failure; -1 = disarmed
}

func newMemStore() *memStore {
	return &memStore{
		files:         make(map[string][]byte),
		failWrites:    make(map[string]bool),
		failAfterLeft: -1,
		failNthLeft:   -1,
	}
}

// Read returns a copy, so the caller cannot mutate the stored bytes.
func (m *memStore) Read(name string) ([]byte, error) {
	b, ok := m.files[name]
	if !ok {
		return nil, fmt.Errorf("read %s: %w", name, os.ErrNotExist)
	}
	out := make([]byte, len(b))
	copy(out, b)
	return out, nil
}

// Write stores a copy of b. failWrites is checked first so a named failure
// never consumes any failure budget.
func (m *memStore) Write(name string, b []byte) error {
	m.writes++
	if m.failWrites[name] {
		return fmt.Errorf("write %s: simulated failure", name)
	}
	if m.failNthLeft >= 1 {
		m.failNthLeft--
		if m.failNthLeft == 0 {
			m.failNthLeft = -1
			return fmt.Errorf("write %s: %w", name, ErrSimulatedFailNth)
		}
	}
	if m.failAfterLeft >= 0 {
		if m.failAfterLeft == 0 {
			return fmt.Errorf("write %s: %w", name, ErrSimulatedDead)
		}
		m.failAfterLeft--
	}
	out := make([]byte, len(b))
	copy(out, b)
	m.files[name] = out
	return nil
}

func (m *memStore) Exists(name string) bool {
	_, ok := m.files[name]
	return ok
}

// corrupt flips the single byte at off. Tests only corrupt existing names.
func (m *memStore) corrupt(name string, off int) {
	m.files[name][off] ^= 0xff
}

// lose removes a name entirely.
func (m *memStore) lose(name string) {
	delete(m.files, name)
}

// failAfter arms a dead store: after n more successful writes, every later
// write errors.
func (m *memStore) failAfter(n int) {
	m.failAfterLeft = n
}

// failNth arms a one-shot fault: the n-th next write (n >= 1) errors once.
func (m *memStore) failNth(n int) {
	m.failNthLeft = n
}

// testConfig is the small configuration shared by the index tests.
func testConfig() *Config {
	return &Config{
		BlockSize:    256,
		ChunkSize:    16,
		IndexFile:    "index",
		DataShards:   3,
		ParityShards: 1,
		IndexCopies:  3,
	}
}

// testCrypter returns an AESCrypter with a fixed key.
func testCrypter() *AESCrypter {
	c, err := NewAESCrypter([]byte("0123456789abcdef"))
	if err != nil {
		panic(err)
	}
	return c
}

// testFile implements File over a byte slice. Read fills the buffer whenever
// data remains (AddFile treats a short read as an error).
type testFile struct {
	name string
	r    *bytes.Reader
	size int64
}

func newTestFile(name string, data []byte) *testFile {
	return &testFile{name: name, r: bytes.NewReader(data), size: int64(len(data))}
}

func (f *testFile) Read(p []byte) (int, error) { return f.r.Read(p) }
func (f *testFile) Name() string               { return f.name }
func (f *testFile) Size() int64                { return f.size }
