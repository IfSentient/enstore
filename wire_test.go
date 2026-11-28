package enstore

// Tests for design §7: GetFile, AddFile and DeleteFile go through blockIO,
// so blocks are framed, striped and healed the same way on every path.

import (
	"bytes"
	"encoding/json"
	"errors"
	"sort"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// wireSpy is memStore plus per-name read and write counts: a test can say
// exactly which names an operation asked storage for.
type wireSpy struct {
	*memStore
	reads  map[string]int
	writes map[string]int
	order  []string // write attempts, in order
}

func newWireSpy() *wireSpy {
	return &wireSpy{memStore: newMemStore(), reads: map[string]int{}, writes: map[string]int{}}
}

func (s *wireSpy) Read(name string) ([]byte, error) {
	s.reads[name]++
	return s.memStore.Read(name)
}

func (s *wireSpy) Write(name string, b []byte) error {
	s.writes[name]++
	s.order = append(s.order, name)
	return s.memStore.Write(name, b)
}

func copyCounts(c map[string]int) map[string]int {
	out := make(map[string]int, len(c))
	for k, v := range c {
		out[k] = v
	}
	return out
}

// countDiff is after minus before, for every name either map mentions.
func countDiff(before, after map[string]int) map[string]int {
	out := map[string]int{}
	for k, v := range after {
		out[k] = v - before[k]
	}
	for k, v := range before {
		if _, ok := after[k]; !ok {
			out[k] = -v
		}
	}
	for k, v := range out {
		if v == 0 {
			delete(out, k)
		}
	}
	return out
}

// names lists the names a count map mentions, sorted, for readable failures.
func names(c map[string]int) []string {
	out := make([]string, 0, len(c))
	for k := range c {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func wireAdd(t *testing.T, ix *Index, s *wireSpy, c *AESCrypter, name string, data []byte) {
	t.Helper()
	require.NoError(t, ix.AddFile(newTestFile(name, data), s, s, c), "AddFile %s", name)
}

func wireGet(t *testing.T, ix *Index, s *wireSpy, c *AESCrypter, name string) []byte {
	t.Helper()
	var buf bytes.Buffer
	require.NoError(t, ix.GetFile(name, &buf, s, c), "GetFile %s", name)
	return buf.Bytes()
}

// wireData is deterministic file content of length n.
func wireData(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i*31 + i/251 + n%7)
	}
	return b
}

// wireChain returns the block names in Next order from the start block.
func wireChain(ix *Index) []string {
	var out []string
	for name := ix.startBlock; name != ""; {
		out = append(out, name)
		name = ix.blocks[name].Next
	}
	return out
}

// stripeOfBlock returns the stripe index holding a block.
func stripeOfBlock(t *testing.T, ix *Index, block string) int {
	t.Helper()
	si, _, ok := ix.stripeOf(block)
	require.True(t, ok, "block %s is not in a stripe", block)
	return si
}

// parityOf returns the parity names of the stripe holding a block.
func parityOf(t *testing.T, ix *Index, block string) []string {
	t.Helper()
	return append([]string(nil), ix.stripes[stripeOfBlock(t, ix, block)].Parity...)
}

// assertFramed checks that a stored name is a valid frame of the given magic.
func assertFramed(t *testing.T, store *wireSpy, magic, name string) []byte {
	t.Helper()
	body, err := unframe(magic, store.files[name])
	require.NoError(t, err, "%s must be a valid %s frame", name, magic)
	return body
}

func TestWireAddGetRoundTrip(t *testing.T) {
	cfg, c := testConfig(), testCrypter() // K=3, M=1, BlockSize 256
	store, ix := newWireSpy(), NewIndex(cfg)

	sizes := map[string]int{"zero": 0, "small": 100, "one": 256, "span": 600}
	data := map[string][]byte{}
	for _, name := range []string{"zero", "small", "one", "span"} {
		data[name] = wireData(sizes[name])
		wireAdd(t, ix, store, c, name, data[name])
	}

	// The layout the index reports is the layout on storage.
	for _, name := range []string{"zero", "small", "one", "span"} {
		locs := locsOf(ix, name)
		if sizes[name] == 0 {
			assert.Empty(t, locs, "a zero-size file has no locations")
			continue
		}
		var total int64
		for _, loc := range locs {
			assert.Contains(t, ix.blocks, loc.Block, "location names an indexed block")
			assert.Greater(t, loc.EndByte, loc.StartByte)
			total += loc.EndByte - loc.StartByte
		}
		assert.Equal(t, int64(sizes[name]), total, "%s spans the right byte count", name)
	}

	for name := range data {
		got := wireGet(t, ix, store, c, name)
		if sizes[name] == 0 {
			assert.Empty(t, got, "%s round trip", name)
			continue
		}
		assert.Equal(t, data[name], got, "%s round trip", name)
	}
	checkAllocations(t, ix)

	// Every written block is framed, and every stripe's parity matches its
	// stored data bodies.
	for _, b := range wireChain(ix) {
		assertFramed(t, store, MagicData, b)
	}
	for si := range ix.stripes {
		assertStripeParity(t, ix, si, store)
	}

	// The blocks fill one stripe of the configured geometry, then a partially
	// filled stripe with fewer data names but the same K.
	require.Len(t, ix.stripes, 2) // 956 bytes over 4 blocks, K=3
	assert.Equal(t, 3, ix.stripes[0].K)
	assert.Equal(t, 1, ix.stripes[0].M)
	assert.Len(t, ix.stripes[0].Data, 3)
	assert.Len(t, ix.stripes[0].Parity, 1)
	assert.Greater(t, ix.stripes[0].ShardLen, int64(0), "ShardLen set by the first data write")
	assert.Len(t, ix.stripes[1].Data, 1)
}

func TestWireGetHealsWithoutWriting(t *testing.T) {
	cfg, c := testConfig(), testCrypter()
	store := newWireSpy()
	ix := NewIndex(cfg)
	// 768 bytes: blocks 1-3, a full stripe of K=3.
	data := wireData(3 * cfg.BlockSize)
	wireAdd(t, ix, store, c, "f", data)
	require.Len(t, ix.stripes, 1)
	blocks := wireChain(ix)
	require.Len(t, blocks, 3)

	before := storedBytes(store.memStore)
	writes := copyCounts(store.writes)

	// One data block gone entirely.
	store.lose(blocks[1])
	assert.Equal(t, data, wireGet(t, ix, store, c, "f"), "lost block healed from parity")
	assert.False(t, store.Exists(blocks[1]), "a lost block is not resurrected by a healing read")

	// One data block corrupt.
	store.files[blocks[1]] = before[blocks[1]]
	breakShard(t, store.memStore, blocks[2])
	broken := append([]byte(nil), store.files[blocks[2]]...)
	assert.Equal(t, data, wireGet(t, ix, store, c, "f"), "corrupt block healed from parity")
	assert.Equal(t, broken, store.files[blocks[2]], "a corrupt block is left corrupt")

	assert.Empty(t, countDiff(writes, store.writes), "GetFile must never write")
	// Healing stays in memory: storage is byte-for-byte what it was, plus the
	// lost name still missing.
	store.files[blocks[1]] = before[blocks[1]]
	now := storedBytes(store.memStore)
	for name, body := range before {
		if name == blocks[2] {
			continue // deliberately broken above
		}
		assert.Equal(t, body, now[name], "%s unchanged by a healing read", name)
	}
}

func TestWireAddIntoPartialAndFullBlocks(t *testing.T) {
	cfg, c := testConfig(), testCrypter()
	store, ix := newWireSpy(), NewIndex(cfg)

	a := wireData(100) // b1[0,100]
	wireAdd(t, ix, store, c, "a", a)
	blocks := wireChain(ix)
	require.Len(t, blocks, 1)

	// Free space at the end of a partially used block.
	b := wireData(56) // b1[100,156]
	wireAdd(t, ix, store, c, "b", b)
	assert.Equal(t, []BlockLocation{{Block: blocks[0], StartByte: 100, EndByte: 156}}, locsOf(ix, "b"))

	// A full block is skipped: the next allocation opens a new block.
	full := wireData(100) // b1[156,256] fills it
	wireAdd(t, ix, store, c, "full", full)
	assert.Equal(t, []BlockLocation{{Block: blocks[0], StartByte: 156, EndByte: 256}}, locsOf(ix, "full"))
	next := wireData(10)
	wireAdd(t, ix, store, c, "next", next)
	blocks = wireChain(ix)
	require.Len(t, blocks, 2)
	assert.Equal(t, []BlockLocation{{Block: blocks[1], StartByte: 0, EndByte: 10}}, locsOf(ix, "next"))

	// Gaps left by a delete are filled at exactly those ranges, and both
	// neighbours keep their bytes.
	require.NoError(t, ix.DeleteFile("b", store, store, c, false))
	gap := wireData(56)
	wireAdd(t, ix, store, c, "gap", gap)
	assert.Equal(t, []BlockLocation{{Block: blocks[0], StartByte: 100, EndByte: 156}}, locsOf(ix, "gap"))

	for name, want := range map[string][]byte{"a": a, "full": full, "next": next, "gap": gap} {
		assert.Equal(t, want, wireGet(t, ix, store, c, name), "%s after the gap fill", name)
	}
	checkAllocations(t, ix)

	// The block still sits in one stripe with valid parity, and the block is
	// the concatenation of the files stored in it.
	assertStripeParity(t, ix, stripeOfBlock(t, ix, blocks[0]), store)
	blk, err := ReadBlock(blocks[0], c, store)
	require.NoError(t, err)
	want := append(append(append([]byte{}, a...), gap...), full...)
	require.Len(t, want, cfg.BlockSize)
	assert.Equal(t, want, blk.Bytes, "block holds a, gap and full back to back")
}

func TestWireReadOncePerBlock(t *testing.T) {
	cfg, c := testConfig(), testCrypter()
	store, ix := newWireSpy(), NewIndex(cfg)

	// One block, three files, so a later file gets two locations inside a
	// single existing block: the gap a delete left plus the free tail.
	wireAdd(t, ix, store, c, "a", wireData(100)) // b1[0,100]
	wireAdd(t, ix, store, c, "b", wireData(56))  // b1[100,156]
	wireAdd(t, ix, store, c, "tail", wireData(50))
	require.NoError(t, ix.DeleteFile("b", store, store, c, false)) // gap [100,156]
	tailLoc := locsOf(ix, "tail")[0]
	assert.Equal(t, int64(156), tailLoc.StartByte)

	// 56 (gap) + 50 (free tail) bytes: two locations, one block.
	file := wireData(106)
	before := copyCounts(store.reads)
	wireAdd(t, ix, store, c, "two", file)
	delta := countDiff(before, store.reads)
	// Two locations, one block: the block is read once by the write path, and
	// the only other reads are the stripe load parity has to be computed
	// against (the block again, plus its parity name).
	assert.Equal(t, 2, delta[tailLoc.Block], "block reads: %v", delta)
	assert.Len(t, delta, 2, "no other data block is read by this add")

	two := locsOf(ix, "two")
	require.Len(t, two, 2)
	assert.Equal(t, two[0].Block, two[1].Block)
	reads := copyCounts(store.reads)
	assert.Equal(t, file, wireGet(t, ix, store, c, "two"), "both locations kept their bytes")
	assert.Equal(t, map[string]int{tailLoc.Block: 1}, countDiff(reads, store.reads),
		"GetFile reads the block once for two locations")
	assert.Equal(t, wireData(100), wireGet(t, ix, store, c, "a"))
	assert.Equal(t, wireData(50), wireGet(t, ix, store, c, "tail"))
	checkAllocations(t, ix)

	// A file across three blocks costs three reads, not one per location.
	store2, ix2 := newWireSpy(), NewIndex(cfg)
	wide := wireData(3*cfg.BlockSize + 7)
	wireAdd(t, ix2, store2, c, "wide", wide)
	assert.Equal(t, wide, wireGet(t, ix2, store2, c, "wide"))
	reads2 := copyCounts(store2.reads)
	perBlock := map[string]int{}
	for _, loc := range locsOf(ix2, "wide") {
		perBlock[loc.Block] = reads2[loc.Block]
	}
	assert.Len(t, locsOf(ix2, "wide"), 4)
	for block, n := range perBlock {
		assert.Equal(t, 1, n, "block %s read once by GetFile", block)
	}
}

func TestWireParityCoverageAndShardLen(t *testing.T) {
	cfg, c := testConfig(), testCrypter()
	store, ix := newWireSpy(), NewIndex(cfg)

	// A block in a stripe: its own write drags its parity along.
	wireAdd(t, ix, store, c, "a", wireData(cfg.BlockSize)) // b1 alone in stripe 0
	b1 := wireChain(ix)[0]
	parity := parityOf(t, ix, b1)
	require.Len(t, parity, 1)
	assert.Contains(t, store.writes, b1, "the data block was written")
	assert.Contains(t, store.writes, parity[0], "its parity was written")
	assert.Equal(t, map[string]int{b1: 1, parity[0]: 1}, copyCounts(store.writes),
		"the add wrote exactly the block and its parity")
	assert.Contains(t, store.files, parity[0])
	assertFramed(t, store, MagicParity, parity[0])
	assert.Equal(t, int64(cfg.BlockSize+16), ix.stripes[0].ShardLen, "ShardLen is the encrypted body length")

	// A block with no parity configured is framed and has no parity name.
	store0, ix0 := newWireSpy(), NewIndex(&Config{
		BlockSize: cfg.BlockSize, ChunkSize: cfg.ChunkSize, IndexFile: cfg.IndexFile,
		DataShards: cfg.DataShards, ParityShards: 0, IndexCopies: 1,
	})
	d := wireData(cfg.BlockSize)
	wireAdd(t, ix0, store0, c, "p0", d)
	b0 := wireChain(ix0)[0]
	assert.Empty(t, ix0.stripes, "no parity configured means no stripes")
	assert.NotContains(t, ix0.blockStripe, b0)
	assertFramed(t, store0, MagicData, b0)
	assert.Equal(t, map[string]int{b0: 1}, copyCounts(store0.writes), "the block alone, no parity")
	assert.Equal(t, d, wireGet(t, ix0, store0, c, "p0"))

	// A full stripe: adding its third block writes the block and repaints
	// parity once.
	before := copyCounts(store.writes)
	wireAdd(t, ix, store, c, "b", wireData(cfg.BlockSize))
	wireAdd(t, ix, store, c, "c", wireData(cfg.BlockSize))
	delta := countDiff(before, store.writes)
	b2, b3 := wireChain(ix)[1], wireChain(ix)[2]
	assert.Equal(t, map[string]int{b2: 1, b3: 1, parity[0]: 2}, delta,
		"each new block plus a parity repaint")
	assertStripeParity(t, ix, 0, store)

	// A stripe only markFresh'ed, never written, is not encoded: nothing at
	// all reaches storage.
	ixN := NewIndex(cfg)
	storeN := newWireSpy()
	blocks := chainBlocks(t, ixN, "", cfg.DataShards)
	bio := ixN.newBlockIO(storeN, storeN, c)
	for _, b := range blocks {
		bio.markFresh(b.Filename)
	}
	require.NoError(t, bio.flush())
	assert.Empty(t, storeN.files, "a fresh, unwritten stripe is not encoded")
	assert.Nil(t, bio.touchedStripes())

	// Zero shards are real zeros in the parity, not garbage: an all-zero
	// stripe encodes to all-zero parity, since the Cauchy rows combine zeros.
	ixZ := NewIndex(cfg)
	storeZ := newWireSpy()
	bz := chainBlocks(t, ixZ, "", 1)[0]
	bioZ := ixZ.newBlockIO(storeZ, storeZ, c)
	bioZ.markFresh(bz.Filename)
	require.NoError(t, bioZ.writeBlock(&Block{Filename: bz.Filename, Bytes: make([]byte, cfg.BlockSize)}))
	require.NoError(t, bioZ.flush())
	assertStripeParity(t, ixZ, 0, storeZ)
	plainZ, err := ReadBlock(bz.Filename, c, storeZ)
	require.NoError(t, err)
	assert.Equal(t, make([]byte, cfg.BlockSize), plainZ.Bytes, "the zero block stored zeros")
}

func TestWireAddErrorLeavesStripeUnflushed(t *testing.T) {
	cfg, c := testConfig(), testCrypter()

	// A file across two blocks: the flush writes block 1, block 2, parity.
	for n := 1; n <= 3; n++ {
		store, ix := newWireSpy(), NewIndex(cfg)
		store.failNth(n)
		err := ix.AddFile(newTestFile("f", wireData(2*cfg.BlockSize)), store, store, c)
		require.Error(t, err, "write %d fails", n)

		assert.Empty(t, ix.ListFiles(), "the file is not listed after a failed add")
		_, listed := ix.fileMap["f"]
		assert.False(t, listed)

		// flush writes the stripe's data blocks and then its parity: exactly
		// the writes before the failing one landed, so the parity name is
		// never left claiming to cover data that is not there. The layout is
		// read from the write log, not the index: §7a rolled the add back, so
		// the index no longer has the stripe the call was building.
		// The spy counts attempts, so the failing one is in the count too.
		assert.Equal(t, n, len(copyCounts(store.writes)), "write attempts, the failing one last")
		require.Len(t, store.order, n, "write attempts, the failing one last")
		for i, name := range store.order {
			if i < n-1 {
				assert.Contains(t, store.files, name, "%s written before the failure", name)
				assertFramed(t, store, MagicData, name)
			} else {
				assert.NotContains(t, store.files, name, "%s not written when write %d fails", name, n)
			}
		}
		assert.Empty(t, ix.stripes, "the add rolled back (§7a)")
	}

	// An existing store keeps working: a failed add does not disturb earlier
	// files, whose stripe was flushed already.
	store, ix := newWireSpy(), NewIndex(cfg)
	old := wireData(cfg.BlockSize)
	wireAdd(t, ix, store, c, "old", old)
	blocks := wireChain(ix)
	before := storedBytes(store.memStore)

	store.failNth(1) // the very first write of the next add
	require.Error(t, ix.AddFile(newTestFile("new", wireData(cfg.BlockSize)), store, store, c))
	assert.Equal(t, old, wireGet(t, ix, store, c, "old"), "the earlier file still reads")
	for _, b := range blocks {
		assert.Equal(t, before[b], store.files[b], "block %s untouched", b)
	}
	_, listed := ix.fileMap["new"]
	assert.False(t, listed)
}
func TestWireSaveLoadHeal(t *testing.T) {
	cfg, c := testConfig(), testCrypter()
	store, ix := newWireSpy(), NewIndex(cfg)
	data := wireData(3*cfg.BlockSize + 40) // 4 blocks: stripe 0 full, stripe 1 with 1
	wireAdd(t, ix, store, c, "f", data)
	require.NoError(t, ix.Save(store, c))

	loaded, err := LoadIndex(store, c, cfg)
	require.NoError(t, err)
	assert.Equal(t, formatRedundant, loaded.format)
	assert.Equal(t, ix.stripes, loaded.stripes, "stripes survive a reload")
	assert.Equal(t, data, wireGet(t, loaded, store, c, "f"))

	// Blocks and parity of the reloaded store are frames.
	for _, b := range loaded.stripes[0].Data {
		assertFramed(t, store, MagicData, b)
	}
	for _, p := range loaded.stripes[0].Parity {
		assertFramed(t, store, MagicParity, p)
	}

	// Losing a block of the full stripe still reads after a reload, and
	// healing costs no write: the rebuilt block stays in memory.
	full := append([]string(nil), loaded.stripes[0].Data...)
	store.lose(full[1])
	writes := store.memStore.writes
	assert.Equal(t, data, wireGet(t, loaded, store, c, "f"), "healed across a reload")
	assert.Equal(t, writes, store.memStore.writes, "reads still never write")
	assert.False(t, store.Exists(full[1]), "the lost block is not written back")
	assert.Equal(t, int64(cfg.BlockSize+16), loaded.stripes[0].ShardLen)
}

func TestWireLegacyRawPath(t *testing.T) {
	cfg, c := testConfig(), testCrypter()
	store := newWireSpy()

	// An old store: a single unframed index copy, Format absent so legacy.
	raw, err := c.Encrypt(mustJSON(t, &indexJson{Blocks: map[string]BlockMetadata{}}))
	require.NoError(t, err)
	require.NoError(t, store.Write(cfg.IndexFile, raw))
	ix, err := LoadIndex(store, c, cfg)
	require.NoError(t, err)
	require.Equal(t, formatLegacy, ix.format, "loaded as a legacy index")

	data := wireData(2*cfg.BlockSize + 5) // spans two blocks
	wireAdd(t, ix, store, c, "old", data)
	assert.Empty(t, ix.stripes, "a legacy store has no stripes")
	assert.Equal(t, data, wireGet(t, ix, store, c, "old"))

	// A legacy store keeps the old byte layout: raw ciphertext, no frame, so
	// what blockIO writes is what WriteBlock always wrote.
	blocks := wireChain(ix)
	require.Len(t, blocks, 3)
	for _, b := range blocks {
		assert.False(t, hasMagic(store.files[b], MagicData), "%s is raw, unframed", b)
	}
	// The exported ReadBlock reads that raw layout, and legacy write is the
	// same shape as the old WriteBlock (AES-CFB: IV plus body).
	blk, err := ReadBlock(blocks[0], c, store)
	require.NoError(t, err, "raw body decrypts")
	assert.Equal(t, data[:cfg.BlockSize], blk.Bytes[:cfg.BlockSize])

	rawBlk := &Block{Filename: "rawblk", Bytes: wireData(64)}
	require.NoError(t, WriteBlock(rawBlk, c, store))
	assert.False(t, hasMagic(store.files["rawblk"], MagicData), "WriteBlock stores raw bytes")
	assert.False(t, hasMagic(store.files[blocks[0]], MagicData), "blockIO's legacy write is raw too")
	bio := ix.newBlockIO(store, store, c)
	blk, err = bio.readBlock("rawblk")
	require.NoError(t, err, "legacy format falls back to the raw body")
	assert.Equal(t, rawBlk.Bytes, blk.Bytes)
	blk2, err := ReadBlock("rawblk", c, store)
	require.NoError(t, err)
	assert.Equal(t, rawBlk.Bytes, blk2.Bytes)

	// A framed block in a legacy store reads too (an upgrade in progress
	// holds both layouts at once), and a frame with a bad CRC is damage.
	framedBody, err := c.Encrypt(wireData(32))
	require.NoError(t, err)
	require.NoError(t, store.Write("framedblk", frame(MagicData, framedBody)))
	blkFramed, err := bio.readBlock("framedblk")
	require.NoError(t, err)
	assert.Equal(t, wireData(32), blkFramed.Bytes)
	blkFramed2, err := ReadBlock("framedblk", c, store)
	require.NoError(t, err)
	assert.Equal(t, wireData(32), blkFramed2.Bytes)

	bad := append([]byte(nil), store.files["framedblk"]...)
	bad[len(bad)-1] ^= 0xff
	require.NoError(t, store.Write("badframe", bad))
	_, err = bio.readBlock("badframe")
	assert.True(t, errors.Is(err, ErrCorrupt), "a bad CRC is corruption, got %v", err)
	_, err = ReadBlock("badframe", c, store)
	assert.True(t, errors.Is(err, ErrCorrupt), "the exported reader agrees, got %v", err)

	// The legacy store still round-trips its index and files afterwards.
	require.NoError(t, ix.Save(store, c))
	loaded, err := LoadIndex(store, c, cfg)
	require.NoError(t, err)
	assert.Equal(t, data, wireGet(t, loaded, store, c, "old"))
}

func mustJSON(t *testing.T, ix *indexJson) []byte {
	t.Helper()
	b, err := json.Marshal(ix)
	require.NoError(t, err)
	return b
}

// parityNames returns the parity names of a stripe, by stripe index.
func parityNames(ix *Index, si int) []string {
	if si >= len(ix.stripes) {
		return nil
	}
	return append([]string(nil), ix.stripes[si].Parity...)
}

// namesOf lists the file names the index holds.
func namesOf(ix *Index) []string {
	var out []string
	for _, f := range ix.ListFiles() {
		out = append(out, f.Filename)
	}
	return out
}

// ---------------------------------------------------------------------------
// 9. damage classification on the GetFile path
// ---------------------------------------------------------------------------

func TestWireDamageClassification(t *testing.T) {
	cfg, c := testConfig(), testCrypter()
	store, ix := newWireSpy(), NewIndex(cfg)
	data := wireData(3 * cfg.BlockSize) // one full stripe, nothing else
	wireAdd(t, ix, store, c, "f", data)
	blocks := wireChain(ix)
	require.Len(t, blocks, 3)
	parity := parityNames(ix, 0)
	require.Len(t, parity, 1)

	t.Run("corrupt data block is healed", func(t *testing.T) {
		breakShard(t, store.memStore, blocks[1]) // CRC fails, not a miss
		assert.Equal(t, data, wireGet(t, ix, store, c, "f"))
	})

	t.Run("lost data block is healed", func(t *testing.T) {
		store.lose(blocks[1])
		assert.Equal(t, data, wireGet(t, ix, store, c, "f"), "erasure rebuilds it")
	})

	t.Run("lost parity costs nothing while data is whole", func(t *testing.T) {
		// A clean store, so the data really is whole and parity is never
		// needed: the earlier subtests left this store needing it.
		ixP, storeP := NewIndex(cfg), newWireSpy()
		wireAdd(t, ixP, storeP, c, "f", data)
		p := parityNames(ixP, 0)[0]
		storeP.lose(p)
		reads, writes := copyCounts(storeP.reads), copyCounts(storeP.writes)
		assert.Equal(t, data, wireGet(t, ixP, storeP, c, "f"))
		diff := countDiff(reads, storeP.reads)
		assert.NotContains(t, diff, p, "an intact stripe does not read its parity")
		assert.Empty(t, countDiff(writes, storeP.writes), "GetFile never repaints")
	})

	t.Run("two losses are unrecoverable", func(t *testing.T) {
		store.lose(blocks[0]) // blocks[1] is already gone
		err := ix.GetFile("f", &bytes.Buffer{}, store, c)
		require.Error(t, err)
		assert.True(t, errors.Is(err, ErrUnrecoverable), "%v", err)
	})

	t.Run("data plus parity is unrecoverable", func(t *testing.T) {
		ix2, store2 := NewIndex(cfg), newWireSpy()
		wireAdd(t, ix2, store2, c, "f", data)
		names := wireChain(ix2)
		store2.lose(names[0])
		store2.lose(parityNames(ix2, 0)[0])
		err := ix2.GetFile("f", &bytes.Buffer{}, store2, c)
		require.Error(t, err)
		assert.True(t, errors.Is(err, ErrUnrecoverable), "%v", err)
	})

	// A parity name lost while the stripe still has room comes back with the
	// next flush of that stripe.
	t.Run("parity comes back on the next flush", func(t *testing.T) {
		ix3, store3 := NewIndex(cfg), newWireSpy()
		wireAdd(t, ix3, store3, c, "x", wireData(40)) // b1, stripe 0 has room
		p := parityNames(ix3, 0)[0]
		store3.lose(p)
		assert.Equal(t, 40, len(wireGet(t, ix3, store3, c, "x")), "reads without parity")
		wireAdd(t, ix3, store3, c, "y", wireData(40)) // same block, same stripe
		assert.True(t, store3.Exists(p), "the stripe's parity is rewritten")
		assertStripeParity(t, ix3, 0, store3)
		assert.Equal(t, 40, len(wireGet(t, ix3, store3, c, "x")))
		assert.Equal(t, 40, len(wireGet(t, ix3, store3, c, "y")))
	})

	// ParityShards == 0: blocks are framed but not striped, so damage has
	// nothing to fall back on and surfaces as ErrCorrupt.
	t.Run("no parity means no fallback", func(t *testing.T) {
		cfg0 := *testConfig()
		cfg0.ParityShards = 0
		ix0, store0 := NewIndex(&cfg0), newWireSpy()
		payload := wireData(cfg0.BlockSize)
		wireAdd(t, ix0, store0, c, "f", payload)
		name := wireChain(ix0)[0]
		assert.Empty(t, ix0.stripes, "no stripes without parity")
		assertFramed(t, store0, MagicData, name)
		assert.Equal(t, payload, wireGet(t, ix0, store0, c, "f"))

		breakShard(t, store0.memStore, name)
		err := ix0.GetFile("f", &bytes.Buffer{}, store0, c)
		require.Error(t, err)
		assert.True(t, errors.Is(err, ErrCorrupt), "%v", err)
	})
}

// ---------------------------------------------------------------------------
// 10. zero-size files
// ---------------------------------------------------------------------------

func TestWireZeroSizeFileLifecycle(t *testing.T) {
	cfg, c := testConfig(), testCrypter()
	store, ix := newWireSpy(), NewIndex(cfg)

	// A zero-size file in an empty index still creates, frames and stripes one
	// block: markFresh runs before the zero-size return. One framed data frame,
	// its parity, and not one read.
	wireAdd(t, ix, store, c, "empty", nil)
	blocks := wireChain(ix)
	require.Len(t, blocks, 1)
	assert.Empty(t, locsOf(ix, "empty"), "a zero-size file has no locations")
	assert.Equal(t, map[string]int{parityNames(ix, 0)[0]: 1}, copyCounts(store.reads),
		"a fresh block is never read; opening its stripe only probes the parity name")
	assert.Equal(t, map[string]int{blocks[0]: 1, parityNames(ix, 0)[0]: 1}, copyCounts(store.writes))
	assert.Equal(t, make([]byte, cfg.BlockSize),
		decryptBody(t, c, assertFramed(t, store, MagicData, blocks[0])))
	assertStripeParity(t, ix, 0, store)

	// Reading it back touches no storage at all.
	reads, writes := copyCounts(store.reads), copyCounts(store.writes)
	assert.Empty(t, wireGet(t, ix, store, c, "empty"))
	assert.Empty(t, countDiff(reads, store.reads), "no block I/O for a zero-size file")
	assert.Empty(t, countDiff(writes, store.writes))

	// A real file shares that block, and the stripe stays consistent with it.
	real := wireData(40)
	wireAdd(t, ix, store, c, "real", real)
	assert.Equal(t, blocks[0], locsOf(ix, "real")[0].Block, "it reuses the block")
	assert.Equal(t, real, wireGet(t, ix, store, c, "real"))
	assert.Equal(t, real, decryptBody(t, c, assertFramed(t, store, MagicData, blocks[0]))[:40])
	assertStripeParity(t, ix, 0, store)

	// With the whole store lost, deleting the zero-size file still needs no
	// I/O, because it has no locations.
	reads, writes = copyCounts(store.reads), copyCounts(store.writes)
	for name := range store.files {
		store.lose(name)
	}
	require.NoError(t, ix.DeleteFile("empty", store, store, c, true))
	assert.Empty(t, countDiff(reads, store.reads), "no block I/O for a file with no locations")
	assert.Empty(t, countDiff(writes, store.writes), "a zero-size delete writes nothing")
	assert.NotContains(t, namesOf(ix), "empty")

	// The real file's block is gone and its stripe cannot heal, so a zeroing
	// delete reports the damage and keeps the file listed.
	err := ix.DeleteFile("real", store, store, c, true)
	require.Error(t, err)
	assert.True(t, errors.Is(err, ErrUnrecoverable), "%v", err)
	assert.Contains(t, namesOf(ix), "real", "the file stays listed when zeroing failed")

	// Without zeroOut there is no block I/O, so it deletes fine.
	require.NoError(t, ix.DeleteFile("real", store, store, c, false))
	assert.Empty(t, ix.ListFiles())
	checkAllocations(t, ix)
}

// ---------------------------------------------------------------------------
// 11. DeleteFile heals damaged blocks and repaints parity
// ---------------------------------------------------------------------------

func TestWireDeleteZeroOutHealsAndRepaints(t *testing.T) {
	cfg, c := testConfig(), testCrypter()
	store, ix := newWireSpy(), NewIndex(cfg)
	a := wireData(3 * cfg.BlockSize) // b1..b3, one full stripe
	b := wireData(30)                // b4, stripe 1
	wireAdd(t, ix, store, c, "a", a)
	wireAdd(t, ix, store, c, "b", b)
	blocks := wireChain(ix)
	require.Len(t, blocks, 4)
	p0, p1 := parityNames(ix, 0)[0], parityNames(ix, 1)[0]

	// Damage b2: the delete has to heal it before it can zero a's ranges.
	breakShard(t, store.memStore, blocks[1])
	before := storedBytes(store.memStore)
	reads, writes := copyCounts(store.reads), copyCounts(store.writes)

	require.NoError(t, ix.DeleteFile("a", store, store, c, true))

	// Every block of the touched stripe is rewritten, and so is its parity.
	assert.Equal(t, map[string]int{blocks[0]: 1, blocks[1]: 1, blocks[2]: 1, p0: 1},
		countDiff(writes, store.writes))
	assertStripeParity(t, ix, 0, store)

	// a's blocks are zero now, and stored that way.
	for _, name := range blocks[:3] {
		blk, err := ReadBlock(name, c, store)
		require.NoError(t, err, "%s was rewritten", name)
		assert.Equal(t, make([]byte, cfg.BlockSize), blk.Bytes, "%s zeroed", name)
	}

	// Stripe 1 is neither read nor written: b is untouched.
	assert.Equal(t, before[blocks[3]], store.files[blocks[3]], "b's block is not rewritten")
	assert.Equal(t, before[p1], store.files[p1], "b's parity is not rewritten")
	assert.Equal(t, reads[blocks[3]], copyCounts(store.reads)[blocks[3]], "stripe 1 is not read")
	assert.Equal(t, b, wireGet(t, ix, store, c, "b"))

	// a is gone from the index; its blocks stay on the chain, now free.
	assert.Error(t, ix.GetFile("a", &bytes.Buffer{}, store, c))
	assert.Equal(t, []string{"b"}, namesOf(ix))
	checkAllocations(t, ix)
	assert.Empty(t, locsOf(ix, "a"))

	// A later file lands in the freed space and reads back.
	c2 := wireData(cfg.BlockSize + 7)
	wireAdd(t, ix, store, c, "c", c2)
	assert.Equal(t, c2, wireGet(t, ix, store, c, "c"))
	assertStripeParity(t, ix, 0, store)
}

// ---------------------------------------------------------------------------
// 12. storage write errors
// ---------------------------------------------------------------------------

func TestWireWriteErrorsPropagate(t *testing.T) {
	cfg, c := testConfig(), testCrypter()

	t.Run("dead store", func(t *testing.T) {
		store, ix := newWireSpy(), NewIndex(cfg)
		store.failAfter(0)
		require.Error(t, ix.AddFile(newTestFile("f", wireData(10)), store, store, c))
		assert.Empty(t, store.files, "nothing reached storage")
		assert.Empty(t, ix.ListFiles(), "the file is not claimed")
		assert.Empty(t, ix.fileMap, "the file map is not claimed either")
	})

	t.Run("failing data write", func(t *testing.T) {
		store, ix := newWireSpy(), NewIndex(cfg)
		first := wireData(100) // b1 holds it with room left at the tail
		wireAdd(t, ix, store, c, "first", first)
		b1 := wireChain(ix)[0]
		p0 := parityNames(ix, 0)[0]
		before := storedBytes(store.memStore)

		// "second" lands in b1's free tail, so b1 is the stripe's only dirty
		// data shard: the flush starts its writes with b1 and dies there.
		store.failWrites[b1] = true
		writes := copyCounts(store.writes)
		err := ix.AddFile(newTestFile("second", wireData(50)), store, store, c)
		require.Error(t, err)
		assert.NotContains(t, namesOf(ix), "second", "the file is not listed")
		// The flush attempted the dirty data block and nothing else; the §7a
		// rollback then re-synced parity, which is the p0 write.
		assert.Equal(t, map[string]int{b1: 1, p0: 1}, countDiff(writes, store.writes),
			"the dead data write, then the parity re-sync")
		assert.Equal(t, before[b1], store.files[b1], "b1's bytes did not change")
		assert.Equal(t, before[p0], store.files[p0],
			"parity is rewritten over unchanged data, so it says the same thing")
		assert.Equal(t, first, wireGet(t, ix, store, c, "first"), "the earlier file still reads")
	})

	t.Run("failing parity write", func(t *testing.T) {
		store, ix := newWireSpy(), NewIndex(cfg)
		first := wireData(100)
		wireAdd(t, ix, store, c, "first", first)
		b1 := wireChain(ix)[0]
		p0 := parityNames(ix, 0)[0]

		store.failWrites[p0] = true
		err := ix.AddFile(newTestFile("second", wireData(100)), store, store, c)
		require.Error(t, err)
		assert.NotContains(t, namesOf(ix), "second")
		assert.Equal(t, first, wireGet(t, ix, store, c, "first"),
			"the block itself is readable; only parity is stale")

		// Any later flush of the stripe re-encodes parity and heals the stripe.
		delete(store.failWrites, p0)
		require.NoError(t, ix.DeleteFile("first", store, store, c, true))
		assertStripeParity(t, ix, 0, store)
		assert.True(t, store.Exists(p0))
		blk, err := ReadBlock(b1, c, store)
		require.NoError(t, err)
		// Only the ranges a listed file owned are painted over: "second" was
		// never listed, so its bytes are leftovers no read can reach.
		assert.Equal(t, make([]byte, 100), blk.Bytes[:100], "first's range is zeroed")
		assert.NotEqual(t, make([]byte, cfg.BlockSize), blk.Bytes, "unlisted bytes stay")
		assert.Empty(t, locsOf(ix, "second"))
	})

	// GetFile is read-only: a store that refuses every write still serves it.
	t.Run("read-only path survives a dead store", func(t *testing.T) {
		store, ix := newWireSpy(), NewIndex(cfg)
		data := wireData(2*cfg.BlockSize + 9)
		wireAdd(t, ix, store, c, "f", data)
		store.failAfter(0)
		assert.Equal(t, data, wireGet(t, ix, store, c, "f"))
		breakShard(t, store.memStore, wireChain(ix)[1])
		assert.Equal(t, data, wireGet(t, ix, store, c, "f"), "healing needs no writer")
	})
}

// ---------------------------------------------------------------------------
// 13. a stripe that is assigned but never written encodes nothing
// ---------------------------------------------------------------------------

func TestWireFreshStripeNotEncoded(t *testing.T) {
	cfg, c := testConfig(), testCrypter()
	ix := NewIndex(cfg)
	store := newWireSpy()
	blocks := chainBlocks(t, ix, "", cfg.DataShards+1) // stripe 0 full, stripe 1 with one block
	require.Len(t, ix.stripes, 2)
	assert.Equal(t, int64(0), ix.stripes[0].ShardLen, "no shard length before the first data write")
	assert.Equal(t, int64(cfg.BlockSize), ix.stripes[0].Size, "the stripe only records its block size")

	bio := ix.newBlockIO(store, store, c)
	for _, b := range blocks {
		bio.markFresh(b.Filename)
	}
	require.NoError(t, bio.flush())
	assert.Empty(t, store.files, "markFresh alone writes nothing")
	assert.Nil(t, bio.open)
	assert.Nil(t, bio.touchedStripes(), "a stripe with no dirty shard is not flushed")

	// A name listed in a written stripe that is not on storage is damage, not
	// a zero read: it is rebuilt from the stripe, and a read-only path never
	// writes the healed block back.
	ix2, store2, c2, names2, plains2 := writeStripeStore(t, cfg.DataShards)
	require.Len(t, ix2.stripes, 1)
	store2.lose(names2[1])
	blk, err := ix2.newBlockIO(store2, nil, c2).readBlock(names2[1])
	require.NoError(t, err, "a single loss is one parity shard away")
	assert.Equal(t, plains2[1], blk.Bytes)
	assert.False(t, store2.Exists(names2[1]), "a reader leaves the healed block in memory")

	// Losing more than the stripe's parity can cover is unrecoverable, and no
	// writer turns that around.
	store2.lose(names2[0])
	_, err = ix2.newBlockIO(store2, store2, c2).readBlock(names2[1])
	require.Error(t, err)
	assert.True(t, errors.Is(err, ErrUnrecoverable), "two losses with one parity shard: %v", err)
	assert.False(t, store2.Exists(names2[1]), "nothing is written on the way out")
}

// ---------------------------------------------------------------------------
// 14. a file that spans two stripes
// ---------------------------------------------------------------------------

func TestWireSpanTwoStripes(t *testing.T) {
	cfg, c := testConfig(), testCrypter()
	store, ix := newWireSpy(), NewIndex(cfg)
	data := wireData(4*cfg.BlockSize - 5) // b1..b4: stripe 0 full, stripe 1 with b4
	wireAdd(t, ix, store, c, "big", data)

	// The open stripe is rolled over at the stripe boundary: stripe 0's data
	// and parity reach storage before b4 is even staged.
	blocks := wireChain(ix)
	require.Len(t, blocks, 4)
	assert.Equal(t, []string{
		ix.stripes[0].Data[0], ix.stripes[0].Data[1], ix.stripes[0].Data[2], parityNames(ix, 0)[0],
		ix.stripes[1].Data[0], parityNames(ix, 1)[0],
	}, store.order)
	assert.Nil(t, ix.newBlockIO(store, nil, c).open, "nothing left open after the add")
	assert.Equal(t, 2, len(ix.stripes))
	assert.Equal(t, int64(cfg.BlockSize), ix.stripes[1].Size, "a new stripe starts one block long")
	assertStripeParity(t, ix, 0, store)
	assertStripeParity(t, ix, 1, store)

	// Reading it back spans both stripes, one read per block, no parity read.
	reads := copyCounts(store.reads)
	assert.Equal(t, data, wireGet(t, ix, store, c, "big"))
	assert.Equal(t, map[string]int{
		blocks[0]: 1, blocks[1]: 1, blocks[2]: 1, blocks[3]: 1,
	}, countDiff(reads, store.reads))

	// The exported reader takes a frame apart too: the tail block holds the
	// last bytes of the file followed by zeros.
	blk, err := ReadBlock(blocks[3], c, store)
	require.NoError(t, err, "ReadBlock is frame-aware")
	want := make([]byte, cfg.BlockSize)
	copy(want, data[3*cfg.BlockSize:])
	assert.Equal(t, want, blk.Bytes)

	// Damage in each stripe heals independently, with that stripe's geometry.
	breakShard(t, store.memStore, blocks[1])
	store.lose(blocks[3])
	assert.Equal(t, data, wireGet(t, ix, store, c, "big"), "both stripes heal")
	assert.False(t, store.Exists(blocks[3]), "a healed block is not written back")
}

// ---------------------------------------------------------------------------
// 15. changing K and M under a live store
// ---------------------------------------------------------------------------

func TestWireConfigChangeMatrix(t *testing.T) {
	c := testCrypter()
	base := testConfig()
	old := wireData(3 * base.BlockSize) // one full 3/1 stripe

	// setup builds a store whose only stripe was made with K=3, M=1 and saves
	// the index, then hands back a config to mutate. Only DataShards and
	// ParityShards change afterwards; BlockSize and IndexCopies do not.
	setup := func() (*wireSpy, *Config, []string, string) {
		cfg := *testConfig()
		store, ix := newWireSpy(), NewIndex(&cfg)
		wireAdd(t, ix, store, c, "old", old)
		require.Len(t, ix.stripes, 1)
		require.Len(t, ix.stripes[0].Data, 3)
		require.NoError(t, ix.Save(store, c))
		data := append([]string(nil), ix.stripes[0].Data...)
		return store, &cfg, data, ix.stripes[0].Parity[0]
	}

	t.Run("two two", func(t *testing.T) {
		store, cfg, oldData, oldParity := setup()
		cfg.DataShards, cfg.ParityShards = 2, 2
		ix, err := LoadIndex(store, c, cfg)
		require.NoError(t, err)

		// The stored stripe keeps its own geometry.
		assert.Equal(t, 3, ix.stripes[0].K, "a stored stripe keeps its K")
		assert.Equal(t, 1, len(ix.stripes[0].Parity))
		assert.Equal(t, old, wireGet(t, ix, store, c, "old"))

		// It recovers one loss with its own 3/1 geometry, and a writer flush
		// repairs the damage.
		breakShard(t, store.memStore, oldData[2])
		assert.Equal(t, old, wireGet(t, ix, store, c, "old"))
		bio := ix.newBlockIO(store, store, c)
		blk, err := bio.readBlock(oldData[2])
		require.NoError(t, err)
		require.NoError(t, bio.writeBlock(blk))
		require.NoError(t, bio.flush())
		assert.Equal(t, []int{0}, bio.touchedStripes())
		assertStripeParity(t, ix, 0, store)

		// New blocks use the new geometry.
		fresh := wireData(30)
		wireAdd(t, ix, store, c, "new", fresh)
		require.Len(t, ix.stripes, 2)
		assert.Equal(t, 2, ix.stripes[1].K)
		assert.Equal(t, 2, len(ix.stripes[1].Parity))
		assertStripeParity(t, ix, 1, store)
		assert.Equal(t, fresh, wireGet(t, ix, store, c, "new"))

		// Both files survive a reload, and the new stripe heals one loss.
		require.NoError(t, ix.Save(store, c))
		again, err := LoadIndex(store, c, cfg)
		require.NoError(t, err)
		assert.Equal(t, old, wireGet(t, again, store, c, "old"))
		assert.Equal(t, fresh, wireGet(t, again, store, c, "new"))
		store.lose(again.stripes[1].Data[0])
		assert.Equal(t, old, wireGet(t, again, store, c, "old"))
		assert.Equal(t, fresh, wireGet(t, again, store, c, "new"), "2/2 heals with two parity")

		// A zeroing delete of the new file leaves the old file exact, and both
		// stripes consistent.
		require.NoError(t, again.DeleteFile("new", store, store, c, true))
		assert.Equal(t, old, wireGet(t, again, store, c, "old"))
		assertStripeParity(t, again, 0, store)
		assertStripeParity(t, again, 1, store)
		assert.True(t, store.Exists(oldParity))
	})

	t.Run("parity zero", func(t *testing.T) {
		store, cfg, oldData, _ := setup()
		cfg.ParityShards = 0
		ix, err := LoadIndex(store, c, cfg)
		require.NoError(t, err)

		// The stored 3/1 stripe still recovers one loss on its own geometry.
		breakShard(t, store.memStore, oldData[1])
		assert.Equal(t, old, wireGet(t, ix, store, c, "old"))

		// New blocks are in no stripe at all, yet their blob is a data frame.
		fresh := wireData(30)
		wireAdd(t, ix, store, c, "none", fresh)
		assert.Equal(t, 1, len(ix.stripes), "no new stripe without parity")
		name := wireChain(ix)[3]
		_, _, striped := ix.stripeOf(name)
		assert.False(t, striped, "a new block joins no stripe")
		assertFramed(t, store, MagicData, name)
		assert.Equal(t, fresh, wireGet(t, ix, store, c, "none"))
		writes := copyCounts(store.writes)
		assert.NotContains(t, countDiff(writes, store.writes), ix.stripes[0].Parity[0],
			"the old parity is not rewritten")

		// It survives a reload, and a zeroing delete leaves the old file exact.
		require.NoError(t, ix.Save(store, c))
		again, err := LoadIndex(store, c, cfg)
		require.NoError(t, err)
		assert.Equal(t, fresh, wireGet(t, again, store, c, "none"))
		assert.Equal(t, old, wireGet(t, again, store, c, "old"))
		require.NoError(t, again.DeleteFile("none", store, store, c, true))
		assert.Equal(t, old, wireGet(t, again, store, c, "old"))
		assert.Equal(t, make([]byte, cfg.BlockSize), func() []byte {
			blk, err := ReadBlock(name, c, store)
			require.NoError(t, err)
			return blk.Bytes
		}())
	})

	t.Run("fresh store without parity", func(t *testing.T) {
		cfg := *testConfig()
		cfg.ParityShards = 0
		store, ix := newWireSpy(), NewIndex(&cfg)
		data := wireData(cfg.BlockSize + 5)
		wireAdd(t, ix, store, c, "f", data)
		assert.Empty(t, ix.stripes)
		for _, name := range wireChain(ix) {
			assertFramed(t, store, MagicData, name)
		}
		assert.Equal(t, data, wireGet(t, ix, store, c, "f"))
		require.NoError(t, ix.Save(store, c))
		again, err := LoadIndex(store, c, &cfg)
		require.NoError(t, err)
		assert.Equal(t, data, wireGet(t, again, store, c, "f"))
		require.NoError(t, again.DeleteFile("f", store, store, c, true))
		assert.Error(t, again.GetFile("f", &bytes.Buffer{}, store, c))
		for _, name := range wireChain(again) {
			blk, err := ReadBlock(name, c, store)
			require.NoError(t, err)
			assert.Equal(t, make([]byte, cfg.BlockSize), blk.Bytes, "%s zeroed", name)
		}
	})
}

func TestWireGeometryInvalid(t *testing.T) {
	cfg, c := testConfig(), testCrypter()
	cfg.DataShards = 300 // K+M > 256
	store, ix := newWireSpy(), NewIndex(cfg)

	err := ix.AddFile(newTestFile("f", wireData(100)), store, store, c)
	require.Error(t, err)
	assert.Empty(t, ix.blocks)
	assert.Empty(t, ix.stripes)
	assert.Empty(t, ix.blockAllocation)
	assert.Empty(t, ix.files)
	assert.Equal(t, "", ix.startBlock)
	assert.Empty(t, store.order, "nothing was written")
	assert.Empty(t, store.reads, "nothing was read")

	// DataShards 0 means the default, which is valid.
	ok := testConfig()
	ok.DataShards, ok.ParityShards = 0, 1
	ix = NewIndex(ok)
	wireAdd(t, ix, store, c, "g", wireData(100))
	assert.Equal(t, wireData(100), wireGet(t, ix, store, c, "g"))
}

func TestWireAddHealsLost(t *testing.T) {
	cfg, c := testConfig(), testCrypter()
	store, ix := newWireSpy(), NewIndex(cfg)
	a, b := wireData(200), wireData(100)
	wireAdd(t, ix, store, c, "a", a)
	wireAdd(t, ix, store, c, "b", b) // block1 tail + block2 head
	require.NoError(t, ix.Save(store, c))
	ix, err := LoadIndex(store, c, cfg)
	require.NoError(t, err)

	blocks := wireChain(ix)
	require.Len(t, blocks, 2)
	require.Equal(t, stripeOfBlock(t, ix, blocks[0]), stripeOfBlock(t, ix, blocks[1]))
	pre := append([]byte(nil), store.files[blocks[0]]...)

	store.lose(blocks[0])
	extra := wireData(40) // lands in block2, same stripe
	wireAdd(t, ix, store, c, "x", extra)
	require.Equal(t, blocks, wireChain(ix), "no new block was needed")

	assert.True(t, store.Exists(blocks[0]), "the lost block was written back")
	assert.Equal(t, pre, store.files[blocks[0]])
	assert.Equal(t, a, wireGet(t, ix, store, c, "a"))
	assert.Equal(t, b, wireGet(t, ix, store, c, "b"))
	assert.Equal(t, extra, wireGet(t, ix, store, c, "x"))
	assertStripeParity(t, ix, 0, store)
}

func TestWireLegacyDelete(t *testing.T) {
	cfg, c := testConfig(), testCrypter()
	store := newWireSpy()
	raw, err := c.Encrypt(mustJSON(t, &indexJson{Blocks: map[string]BlockMetadata{}}))
	require.NoError(t, err)
	require.NoError(t, store.Write(cfg.IndexFile, raw))
	ix, err := LoadIndex(store, c, cfg)
	require.NoError(t, err)
	require.Equal(t, formatLegacy, ix.format)

	a, b := wireData(60), wireData(70)
	wireAdd(t, ix, store, c, "a", a)
	wireAdd(t, ix, store, c, "b", b)
	locA := locsOf(ix, "a")
	require.Len(t, locA, 1)

	require.NoError(t, ix.DeleteFile("a", store, store, c, true))
	assert.Empty(t, ix.stripes)
	for _, name := range wireChain(ix) {
		assert.False(t, hasMagic(store.files[name], MagicData), "%s stays raw", name)
	}
	assert.Equal(t, b, wireGet(t, ix, store, c, "b"))
	blk, err := ReadBlock(locA[0].Block, c, store)
	require.NoError(t, err)
	assert.Equal(t, make([]byte, 60), blk.Bytes[locA[0].StartByte:locA[0].EndByte], "range zeroed")
}

func TestWireDeleteNoZeroOutIdentical(t *testing.T) {
	cfg, c := testConfig(), testCrypter()
	store, ix := newWireSpy(), NewIndex(cfg)
	for _, n := range []string{"a", "b", "c"} {
		wireAdd(t, ix, store, c, n, wireData(50))
	}
	snap := map[string][]byte{}
	for k, v := range store.files {
		snap[k] = append([]byte(nil), v...)
	}
	writes, reads := len(store.order), len(store.reads)

	require.NoError(t, ix.DeleteFile("b", store, store, c, false))
	assert.Equal(t, snap, store.files, "store is byte-identical")
	assert.Equal(t, writes, len(store.order))
	assert.Equal(t, reads, len(store.reads))
	assert.Equal(t, wireData(50), wireGet(t, ix, store, c, "c"))
}

func TestWireDeleteMiddleZeroOutSurvivesLoss(t *testing.T) {
	cfg, c := testConfig(), testCrypter()
	build := func() (*wireSpy, *Index) {
		store, ix := newWireSpy(), NewIndex(cfg)
		wireAdd(t, ix, store, c, "a", wireData(600))
		wireAdd(t, ix, store, c, "b", wireData(600))
		wireAdd(t, ix, store, c, "c", wireData(300))
		require.NoError(t, ix.DeleteFile("b", store, store, c, true))
		require.NoError(t, ix.Save(store, c))
		return store, ix
	}
	_, ref := build()
	blocks := wireChain(ref)
	require.Len(t, blocks, 6)
	for _, victim := range blocks {
		store, _ := build()
		store.lose(victim)
		loaded, err := LoadIndex(store, c, cfg)
		require.NoError(t, err)
		assert.Equal(t, wireData(600), wireGet(t, loaded, store, c, "a"), "lost %s", victim)
		assert.Equal(t, wireData(300), wireGet(t, loaded, store, c, "c"), "lost %s", victim)
	}
}
