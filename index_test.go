package enstore

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"sort"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// allocByBlock returns the union of every file's locations grouped by block,
// sorted by start byte: what ix.blockAllocation must contain.
func allocByBlock(ix *Index) map[string][]BlockLocation {
	want := make(map[string][]BlockLocation)
	for _, f := range ix.ListFiles() {
		for _, loc := range f.Blocks {
			want[loc.Block] = append(want[loc.Block], loc)
		}
	}
	for _, locs := range want {
		sort.Slice(locs, func(i, j int) bool { return locs[i].StartByte < locs[j].StartByte })
	}
	return want
}

func checkAllocations(t *testing.T, ix *Index) {
	t.Helper()
	got := make(map[string][]BlockLocation, len(ix.blockAllocation))
	for block, locs := range ix.blockAllocation {
		if len(locs) == 0 {
			continue // a block may keep an empty entry once its files are gone
		}
		got[block] = append([]BlockLocation(nil), locs...)
	}
	require.Equal(t, allocByBlock(ix), got, "blockAllocation must match file locations, no duplicates")
}

func addFile(t *testing.T, ix *Index, store *memStore, c *AESCrypter, name string, data []byte) {
	t.Helper()
	require.NoError(t, ix.AddFile(newTestFile(name, data), store, store, c))
}

func getFile(t *testing.T, ix *Index, store *memStore, c *AESCrypter, name string) []byte {
	t.Helper()
	var buf bytes.Buffer
	require.NoError(t, ix.GetFile(name, &buf, store, c))
	return buf.Bytes()
}

// locsOf returns a file's block locations, in index order.
func locsOf(ix *Index, name string) []BlockLocation {
	for _, f := range ix.ListFiles() {
		if f.Filename == name {
			return f.Blocks
		}
	}
	return nil
}

func TestIndexFixAddGetNoReload(t *testing.T) {
	cfg := testConfig()
	store, c := newMemStore(), testCrypter()
	ix := NewIndex(cfg)

	a := bytes.Repeat([]byte("a"), 10)
	b := bytes.Repeat([]byte("b"), 300) // spans two blocks
	cc := bytes.Repeat([]byte("c"), 600)
	addFile(t, ix, store, c, "a", a)
	addFile(t, ix, store, c, "b", b)
	addFile(t, ix, store, c, "c", cc)
	checkAllocations(t, ix)

	assert.Equal(t, a, getFile(t, ix, store, c, "a"))
	assert.Equal(t, b, getFile(t, ix, store, c, "b"))
	assert.Equal(t, cc, getFile(t, ix, store, c, "c"))

	// every file spans the expected number of block locations
	counts := map[string]int{"a": 1, "b": 2, "c": 3}
	for _, f := range ix.ListFiles() {
		assert.Len(t, f.Blocks, counts[f.Filename])
	}
}

func TestIndexFixSaveLoadRoundTrip(t *testing.T) {
	store, c := newMemStore(), testCrypter()
	ix := NewIndex(testConfig())
	a := []byte("hello there, this is longer than a chunk")
	b := bytes.Repeat([]byte("x"), 700)
	addFile(t, ix, store, c, "a", a)
	addFile(t, ix, store, c, "b", b)
	require.NoError(t, ix.Save(store, c))

	loaded, err := LoadIndex(store, c, testConfig())
	require.NoError(t, err)

	names := []string{}
	for _, f := range loaded.ListFiles() {
		names = append(names, f.Filename)
	}
	assert.ElementsMatch(t, []string{"a", "b"}, names)
	assert.Equal(t, a, getFile(t, loaded, store, c, "a"))
	assert.Equal(t, b, getFile(t, loaded, store, c, "b"))
	checkAllocations(t, loaded)

	// in-process and reloaded indexes agree on the layout
	for block, locs := range ix.blockAllocation {
		if len(locs) == 0 {
			continue
		}
		assert.Equal(t, locs, loaded.blockAllocation[block], "block %s layout changed across a reload", block)
	}
}

func TestIndexFixDeleteMiddleFile(t *testing.T) {
	store, c := newMemStore(), testCrypter()
	ix := NewIndex(testConfig())
	a := bytes.Repeat([]byte("A"), 100)
	b := bytes.Repeat([]byte("B"), 80)
	cc := bytes.Repeat([]byte("C"), 400)
	addFile(t, ix, store, c, "a", a)
	addFile(t, ix, store, c, "b", b)
	addFile(t, ix, store, c, "c", cc)

	require.NoError(t, ix.DeleteFile("b", store, store, c, false))
	checkAllocations(t, ix)

	// a later append reuses the freed slot in files, so fileMap must not keep
	// pointing at the old element of the re-sliced array
	d := bytes.Repeat([]byte("D"), 70)
	addFile(t, ix, store, c, "d", d)
	checkAllocations(t, ix)
	assert.Equal(t, cc, getFile(t, ix, store, c, "c"))

	// later files keep their right locations after files is re-sliced
	assert.Equal(t, a, getFile(t, ix, store, c, "a"))
	assert.Equal(t, cc, getFile(t, ix, store, c, "c"))
	names := []string{}
	for _, f := range ix.ListFiles() {
		names = append(names, f.Filename)
	}
	assert.ElementsMatch(t, []string{"a", "c", "d"}, names)

	require.NoError(t, ix.DeleteFile("c", store, store, c, false))
	checkAllocations(t, ix)
	assert.Equal(t, a, getFile(t, ix, store, c, "a"))
	assert.Error(t, ix.GetFile("b", &bytes.Buffer{}, store, c))
}

func TestIndexFixDeleteZeroOut(t *testing.T) {
	store, c := newMemStore(), testCrypter()
	ix := NewIndex(testConfig())
	a := bytes.Repeat([]byte("A"), 100)
	b := bytes.Repeat([]byte("B"), 50)
	addFile(t, ix, store, c, "a", a)
	addFile(t, ix, store, c, "b", b)

	aLoc, bLoc := locsOf(ix, "a")[0], locsOf(ix, "b")[0]
	require.Equal(t, aLoc.Block, bLoc.Block)

	require.NoError(t, ix.DeleteFile("a", store, store, c, true))

	block, err := ReadBlock(aLoc.Block, c, store)
	require.NoError(t, err)
	assert.Equal(t, make([]byte, aLoc.EndByte-aLoc.StartByte),
		block.Bytes[aLoc.StartByte:aLoc.EndByte], "deleted range must be zeroed")
	assert.Equal(t, b, block.Bytes[bLoc.StartByte:bLoc.EndByte], "other file must be untouched")
}

func TestIndexFixZeroSizeFile(t *testing.T) {
	store, c := newMemStore(), testCrypter()
	ix := NewIndex(testConfig())
	addFile(t, ix, store, c, "real", bytes.Repeat([]byte("R"), 40))
	addFile(t, ix, store, c, "empty", nil)

	var found bool
	for _, f := range ix.ListFiles() {
		if f.Filename == "empty" {
			found = true
			assert.Equal(t, int64(0), f.Size)
			assert.Empty(t, f.Blocks)
		}
	}
	require.True(t, found)
	require.NoError(t, ix.GetFile("empty", &bytes.Buffer{}, store, c))
	checkAllocations(t, ix)

	// lose every block: deleting a file with no locations must do no block I/O
	for name := range ix.blocks {
		store.lose(name)
	}
	require.NoError(t, ix.DeleteFile("empty", store, store, c, true))
	checkAllocations(t, ix)
	for _, f := range ix.ListFiles() {
		assert.NotEqual(t, "empty", f.Filename)
	}
}

func TestIndexFixNilConfig(t *testing.T) {
	ix := NewIndex(nil)
	require.NotNil(t, ix)
	assert.Equal(t, *NewDefaultConfig(), *ix.config)
	assert.Empty(t, ix.ListFiles())

	loaded, err := LoadIndex(newMemStore(), testCrypter(), nil)
	require.NoError(t, err)
	assert.Equal(t, *NewDefaultConfig(), *loaded.config)

	store, c := newMemStore(), testCrypter()
	require.NoError(t, loaded.AddFile(newTestFile("empty", nil), store, store, c))
	require.NoError(t, loaded.DeleteFile("empty", store, store, c, true))
	assert.Empty(t, loaded.ListFiles())
}

func TestIndexFixGapReuse(t *testing.T) {
	store, c := newMemStore(), testCrypter()
	ix := NewIndex(testConfig())
	a := bytes.Repeat([]byte("A"), 100)
	b := bytes.Repeat([]byte("B"), 50)
	addFile(t, ix, store, c, "a", a)
	addFile(t, ix, store, c, "b", b)
	aLoc := locsOf(ix, "a")[0]
	require.Equal(t, int64(0), aLoc.StartByte)
	require.Equal(t, int64(100), aLoc.EndByte)

	require.NoError(t, ix.DeleteFile("a", store, store, c, true))
	checkAllocations(t, ix)

	// C is at least ChunkSize and fits A's old range, so it lands in A's gap
	addFile(t, ix, store, c, "cc", bytes.Repeat([]byte("C"), 60))
	checkAllocations(t, ix)
	cLocs := locsOf(ix, "cc")
	require.Len(t, cLocs, 1)
	assert.Equal(t, aLoc.Block, cLocs[0].Block)
	assert.Equal(t, int64(0), cLocs[0].StartByte)
	assert.True(t, cLocs[0].EndByte <= 100, "C must land inside A's gap, got %v", cLocs[0])

	assert.Equal(t, b, getFile(t, ix, store, c, "b"))
	assert.Equal(t, bytes.Repeat([]byte("C"), 60), getFile(t, ix, store, c, "cc"))
}

func TestIndexFixMemStoreHelpers(t *testing.T) {
	m := newMemStore()

	// Read hands out a copy
	require.NoError(t, m.Write("k", []byte{1, 2, 3}))
	got, err := m.Read("k")
	require.NoError(t, err)
	got[0] = 9
	again, err := m.Read("k")
	require.NoError(t, err)
	assert.Equal(t, []byte{1, 2, 3}, again)

	// Write stores a copy
	src := []byte{4, 5, 6}
	require.NoError(t, m.Write("copy", src))
	src[0] = 9
	stored, err := m.Read("copy")
	require.NoError(t, err)
	assert.Equal(t, []byte{4, 5, 6}, stored)

	_, err = m.Read("missing")
	assert.True(t, errors.Is(err, os.ErrNotExist))

	assert.True(t, m.Exists("k"))
	assert.False(t, m.Exists("nope"))

	// corrupt flips exactly one byte
	before, err := m.Read("k")
	require.NoError(t, err)
	m.corrupt("k", 1)
	after, err := m.Read("k")
	require.NoError(t, err)
	require.Len(t, after, len(before))
	diffs := 0
	for i := range before {
		if before[i] != after[i] {
			diffs++
		}
	}
	assert.Equal(t, 1, diffs)

	m.lose("k")
	assert.False(t, m.Exists("k"))

	// failWrites: every write of that name fails, others keep working
	m.failWrites["bad"] = true
	assert.Error(t, m.Write("bad", []byte{1}))
	assert.Error(t, m.Write("bad", []byte{2}))
	assert.False(t, m.Exists("bad"))
	require.NoError(t, m.Write("good", []byte{1}))

	// failAfter: n successes, then a permanently dead store
	m.failAfter(2)
	require.NoError(t, m.Write("f1", []byte{1}))
	require.NoError(t, m.Write("f2", []byte{1}))
	assert.Error(t, m.Write("f3", []byte{1}))
	assert.Error(t, m.Write("f4", []byte{1}))

	// failNth: exactly one transient failure on the n-th next write
	m2 := newMemStore()
	m2.failNth(2)
	require.NoError(t, m2.Write("w1", []byte{1}))
	assert.Error(t, m2.Write("w2", []byte{1}))
	require.NoError(t, m2.Write("w3", []byte{1}))
	require.NoError(t, m2.Write("w4", []byte{1}))
}

func TestIndexFixLoadNullBlocks(t *testing.T) {
	store, c := newMemStore(), testCrypter()
	body, err := json.Marshal(indexJson{
		Files:      []FileMetadata{{Filename: "a", Size: 4}},
		Blocks:     nil,
		StartBlock: "",
	})
	require.NoError(t, err)
	assert.Contains(t, string(body), `"Blocks":null`)
	enc, err := c.Encrypt(body)
	require.NoError(t, err)
	require.NoError(t, store.Write("index", enc))

	ix, err := LoadIndex(store, c, testConfig())
	require.NoError(t, err)
	require.NotNil(t, ix.blocks)
	assert.Len(t, ix.ListFiles(), 1)

	// nextBlock writes to the blocks map: a nil map would panic
	blk, isNew := ix.nextBlock("")
	require.True(t, isNew)
	assert.Contains(t, ix.blocks, blk.Filename)
}
