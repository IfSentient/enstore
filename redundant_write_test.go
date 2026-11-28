package enstore

// Tests for design §6's write half: blockIO.writeBlock and blockIO.flush.

import (
	"errors"
	"fmt"
	"io/fs"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// countingStore records which names were read, so a test can say what an
// operation asked storage for. Writes and faults go through memStore.
type countingStore struct {
	*memStore
	reads map[string]int
}

func newCountingStore() *countingStore {
	return &countingStore{memStore: newMemStore(), reads: make(map[string]int)}
}

func (c *countingStore) Read(name string) ([]byte, error) {
	c.reads[name]++
	return c.memStore.Read(name)
}

// plainBytes is the deterministic plaintext of block i.
func plainBytes(i, n int) []byte {
	p := make([]byte, n)
	for j := range p {
		p[j] = byte(i*7 + j)
	}
	return p
}

func blockNames(blocks []*BlockMetadata) []string {
	out := make([]string, len(blocks))
	for i, b := range blocks {
		out[i] = b.Filename
	}
	return out
}

// writeStripeStore is buildStripeStore through the write half: nBlocks chained
// blocks, each markFresh'ed and writeBlock'ed, then one flush.
func writeStripeStore(t *testing.T, nBlocks int) (*Index, *memStore, *AESCrypter, []string, [][]byte) {
	t.Helper()
	cfg, c := testConfig(), testCrypter()
	ix := NewIndex(cfg)
	blocks := chainBlocks(t, ix, "", nBlocks)
	store := newMemStore()
	bio := ix.newBlockIO(store, store, c)

	names := blockNames(blocks)
	plains := make([][]byte, nBlocks)
	// Every name the operation creates is marked before the first write: a
	// data position that is neither fresh nor stored is damage (design §6).
	for _, name := range names {
		bio.markFresh(name)
	}
	for i, name := range names {
		plains[i] = plainBytes(i, int(cfg.BlockSize))
		require.NoError(t, bio.writeBlock(&Block{Filename: name, Bytes: plains[i]}))
	}
	require.NoError(t, bio.flush())
	assert.Nil(t, bio.open)
	return ix, store, c, names, plains
}

// storedDataBodies returns stripe si's data bodies as stored, with a zero shard
// where the stripe lists no block at that position.
func storedDataBodies(t *testing.T, ix *Index, si int, reader BlockReader) [][]byte {
	t.Helper()
	st := &ix.stripes[si]
	data := make([][]byte, st.K)
	for i := 0; i < st.K; i++ {
		if i >= len(st.Data) {
			data[i] = make([]byte, int(st.ShardLen))
			continue
		}
		body, err := readShard(st.Data[i], MagicData, reader)
		if errors.Is(err, fs.ErrNotExist) {
			// A listed block that no flush ever wrote is a zero shard by
			// definition (design §6): parity is encoded over zeros, which is
			// what lets a half-created file's blocks read back as zeros.
			data[i] = make([]byte, int(st.ShardLen))
			continue
		}
		require.NoError(t, err, "data shard %d of stripe %d", i, si)
		require.Len(t, body, int(st.ShardLen), "data shard %d of stripe %d", i, si)
		data[i] = body
	}
	return data
}

// assertStripeParity checks stripe si's stored parity against Encode of its
// stored data bodies, with the stripe's own K and M.
func assertStripeParity(t *testing.T, ix *Index, si int, reader BlockReader) {
	t.Helper()
	st := &ix.stripes[si]
	coder, err := ix.coder(st.K, st.M)
	require.NoError(t, err)
	want, err := coder.Encode(storedDataBodies(t, ix, si, reader))
	require.NoError(t, err)
	require.Len(t, want, st.M)
	for j := 0; j < st.M; j++ {
		body, err := readShard(st.Parity[j], MagicParity, reader)
		require.NoError(t, err, "parity %d of stripe %d", j, si)
		assert.Equal(t, want[j], body, "parity %d of stripe %d", j, si)
	}
}

// decryptBody decrypts a copy of an encrypted body (Crypter may mutate).
func decryptBody(t *testing.T, c *AESCrypter, body []byte) []byte {
	t.Helper()
	plain, err := c.Decrypt(append([]byte(nil), body...))
	require.NoError(t, err)
	return plain
}

// breakShard corrupts a stored shard by flipping every byte past the magic, so
// the frame hash cannot happen to still match: memStore.corrupt writes a single
// byte, which the stored bytes might already hold.
func breakShard(t *testing.T, store *memStore, name string) {
	t.Helper()
	raw, ok := store.files[name]
	require.True(t, ok, "%s is stored", name)
	require.Greater(t, len(raw), len(MagicData), "%s has a body", name)
	for i := len(MagicData); i < len(raw); i++ {
		raw[i] ^= 0xff
	}
}

func TestBlockWriteFlushWritesValidFramesAndParity(t *testing.T) {
	cfg, c := testConfig(), testCrypter()
	ix := NewIndex(cfg)
	blocks := chainBlocks(t, ix, "", cfg.DataShards) // exactly one full stripe
	require.Len(t, ix.stripes, 1)
	store := newMemStore()
	bio := ix.newBlockIO(store, store, c)

	names := blockNames(blocks)
	plains := make([][]byte, len(names))
	for _, name := range names {
		bio.markFresh(name)
	}
	for i, name := range names {
		plains[i] = plainBytes(i, int(cfg.BlockSize))
		require.NoError(t, bio.writeBlock(&Block{Filename: name, Bytes: plains[i]}))
	}
	assert.Equal(t, 0, store.writes, "writeBlock writes nothing for a striped block")
	assert.Nil(t, bio.touchedStripes())
	require.NotNil(t, bio.open, "the stripe stays open until flush")

	require.NoError(t, bio.flush())
	st := &ix.stripes[0]
	assert.Equal(t, st.K+st.M, store.writes, "K data frames, then M parity frames")
	assert.Equal(t, []int{0}, bio.touchedStripes())
	assert.Nil(t, bio.open)

	for i, name := range names {
		body, err := readShard(name, MagicData, store)
		require.NoError(t, err, "data %d is a valid frame", i)
		// Encrypt uses a fresh IV, so compare plaintext, not ciphertext.
		assert.Equal(t, plains[i], decryptBody(t, c, body), "data %d", i)
	}
	// The test's own Encode of the unframed bodies must equal the stored parity.
	assertStripeParity(t, ix, 0, store)
}

func TestBlockWriteManyWritesOneFlush(t *testing.T) {
	cfg, c := testConfig(), testCrypter()
	ix := NewIndex(cfg)
	blocks := chainBlocks(t, ix, "", 3)
	store := newMemStore()
	bio := ix.newBlockIO(store, store, c)

	names := blockNames(blocks)
	want := make([][]byte, len(names))
	for _, name := range names {
		bio.markFresh(name)
	}
	for i, name := range names {
		want[i] = plainBytes(i, int(cfg.BlockSize))
		require.NoError(t, bio.writeBlock(&Block{Filename: name, Bytes: want[i]}))
	}

	// A read-modify-write of an already staged block, inside the session.
	blk, err := bio.readBlock(names[1])
	require.NoError(t, err)
	assert.Equal(t, want[1], blk.Bytes)
	n, err := blk.Update(4, []byte("patched"))
	require.NoError(t, err)
	require.Equal(t, 7, n)
	require.NoError(t, bio.writeBlock(blk))
	copy(want[1][4:], []byte("patched"))

	assert.Equal(t, 0, store.writes, "four writeBlock calls, no storage traffic")
	require.NoError(t, bio.flush())
	assert.Equal(t, 4, store.writes, "each shard written exactly once")

	bio2 := ix.newBlockIO(store, nil, c)
	for i, name := range names {
		got, err := bio2.readBlock(name)
		require.NoError(t, err)
		assert.Equal(t, want[i], got.Bytes, "block %d", i)
	}
	assert.Equal(t, 4, store.writes, "reading back writes nothing")
}

func TestBlockWriteThenDamageStillReads(t *testing.T) {
	t.Run("lost data block", func(t *testing.T) {
		ix, store, c, names, plains := writeStripeStore(t, 4)
		store.lose(names[1])
		blk, err := ix.newBlockIO(store, nil, c).readBlock(names[1])
		require.NoError(t, err)
		assert.Equal(t, plains[1], blk.Bytes)
	})

	t.Run("corrupt data block", func(t *testing.T) {
		ix, store, c, names, plains := writeStripeStore(t, 4)
		breakShard(t, store, names[2])
		blk, err := ix.newBlockIO(store, nil, c).readBlock(names[2])
		require.NoError(t, err)
		assert.Equal(t, plains[2], blk.Bytes)
	})
}

func TestBlockWriteHealsLostDataOnFlush(t *testing.T) {
	ix, store, c, names, plains := buildStripeStore(t, 4)
	store.lose(names[0])
	writes0 := store.writes
	before := storedBytes(store)

	bio := ix.newBlockIO(store, store, c)
	newPlain := plainBytes(50, int(ix.config.BlockSize))
	require.NoError(t, bio.writeBlock(&Block{Filename: names[1], Bytes: newPlain}))
	require.NotNil(t, bio.open)
	assert.True(t, bio.open.dirty[0], "the shard storage lost is staged for rewrite")
	assert.Equal(t, plains[0], decryptBody(t, c, bio.open.shards[0]), "healed in memory when the stripe opened")

	require.NoError(t, bio.flush())
	assert.Equal(t, 3, store.writes-writes0, "the healed block, the written block and parity")

	body, err := readShard(names[0], MagicData, store)
	require.NoError(t, err, "the lost block is back on storage")
	assert.Equal(t, plains[0], decryptBody(t, c, body))
	body, err = readShard(names[1], MagicData, store)
	require.NoError(t, err)
	assert.Equal(t, newPlain, decryptBody(t, c, body))
	assert.Equal(t, before[names[2]], store.files[names[2]], "an untouched block is not rewritten")
	assertStripeParity(t, ix, 0, store)
	assert.Equal(t, []int{0}, bio.touchedStripes())
}

func TestBlockWriteFreshStripeTriggersNoRecovery(t *testing.T) {
	cfg, c := testConfig(), testCrypter()
	ix := NewIndex(cfg)
	blocks := chainBlocks(t, ix, "", 4) // K=3: stripe 0 full, stripe 1 with one block
	require.Len(t, ix.stripes, 2)
	store := newCountingStore()
	bio := ix.newBlockIO(store, store, c)

	names := blockNames(blocks)
	for _, name := range names {
		bio.markFresh(name)
	}
	for i, name := range names {
		// Writing the 4th block flushes stripe 0; no data name is read.
		require.NoError(t, bio.writeBlock(&Block{Filename: name, Bytes: plainBytes(i, int(cfg.BlockSize))}))
	}
	readsAfterWrites := make(map[string]int, len(store.reads))
	for k, v := range store.reads {
		readsAfterWrites[k] = v
	}
	require.NoError(t, bio.flush())

	for i := range names {
		assert.Equal(t, 0, store.reads[names[i]], "fresh block %d never read", i)
	}
	for si := range ix.stripes {
		assert.Equal(t, 1, store.reads[ix.stripes[si].Parity[0]],
			"stripe %d probes its parity once, when it is opened", si)
	}
	assert.Equal(t, readsAfterWrites, store.reads, "flush reads nothing")

	assert.Equal(t, 6, store.writes, "4 data blocks plus 2 parity")
	assert.Equal(t, []int{0, 1}, bio.touchedStripes())
	assert.Empty(t, bio.fresh, "flush clears the stripe's fresh names")
	assertStripeParity(t, ix, 0, store)
	assertStripeParity(t, ix, 1, store)

	// Without markFresh the same write does attempt recovery, and an empty
	// store gives it nothing to combine: the failure design §6 intends.
	ix2 := NewIndex(cfg)
	one := chainBlocks(t, ix2, "", 1)
	store2 := newMemStore()
	bio2 := ix2.newBlockIO(store2, store2, c)
	err := bio2.writeBlock(&Block{Filename: one[0].Filename, Bytes: plainBytes(0, int(cfg.BlockSize))})
	require.Error(t, err)
	assert.True(t, errors.Is(err, ErrUnrecoverable), "%v", err)
	assert.Equal(t, 0, store2.writes, "a stripe that will not open writes nothing")
}

func TestBlockWriteUnflushedChangesNothing(t *testing.T) {
	ix, store, c, names, _ := writeStripeStore(t, 4)
	before := storedBytes(store)
	writes := store.writes

	bio := ix.newBlockIO(store, store, c)
	require.NoError(t, bio.writeBlock(&Block{Filename: names[3], Bytes: plainBytes(9, int(ix.config.BlockSize))}))

	assert.Equal(t, before, storedBytes(store), "an unflushed writeBlock touches no name")
	assert.Equal(t, writes, store.writes)
	require.NotNil(t, bio.open)
	assert.Equal(t, 1, bio.open.si)
	assert.Nil(t, bio.touchedStripes(), "a stripe that was not flushed is not touched")
}

func TestBlockWriteErrorMidFlush(t *testing.T) {
	t.Run("data write fails", func(t *testing.T) {
		ix, store, c, names, plains := writeStripeStore(t, 4)
		st := &ix.stripes[0]
		bio := ix.newBlockIO(store, store, c)
		p0, p1 := plainBytes(20, int(ix.config.BlockSize)), plainBytes(21, int(ix.config.BlockSize))
		require.NoError(t, bio.writeBlock(&Block{Filename: names[0], Bytes: p0}))
		require.NoError(t, bio.writeBlock(&Block{Filename: names[1], Bytes: p1}))

		before := storedBytes(store)
		store.failNth(2) // the flush's second write is names[1]
		err := bio.flush()
		require.Error(t, err)
		assert.Contains(t, err.Error(), names[1])
		assert.Nil(t, bio.open, "the session closes even on error")
		assert.Equal(t, []int{0}, bio.touchedStripes(), "a failed flush is recorded")

		assert.NotEqual(t, before[names[0]], store.files[names[0]], "the first write landed")
		assert.Equal(t, before[names[1]], store.files[names[1]], "nothing after the failure was written")
		assert.Equal(t, before[names[2]], store.files[names[2]])
		assert.Equal(t, before[st.Parity[0]], store.files[st.Parity[0]], "parity is left as it was")

		assert.NoError(t, bio.flush(), "a flush with nothing open is a no-op")
		assert.Equal(t, []int{0}, bio.touchedStripes(), "and records nothing new")

		// The stripe opens again and its parity is brought up to date.
		require.NoError(t, bio.writeBlock(&Block{Filename: names[1], Bytes: p1}))
		require.NoError(t, bio.flush())
		assert.Equal(t, []int{0}, bio.touchedStripes(), "no repeat entry")
		assertStripeParity(t, ix, 0, store)
		bio2 := ix.newBlockIO(store, nil, c)
		for i, want := range [][]byte{p0, p1, plains[2]} {
			blk, err := bio2.readBlock(names[i])
			require.NoError(t, err)
			assert.Equal(t, want, blk.Bytes, "block %d", i)
		}
	})

	t.Run("parity write fails", func(t *testing.T) {
		cfg, c := testConfig(), testCrypter()
		ix := NewIndex(cfg)
		blocks := chainBlocks(t, ix, "", 3)
		store := newMemStore()
		bio := ix.newBlockIO(store, store, c)
		names := blockNames(blocks)
		for _, name := range names {
			bio.markFresh(name)
		}
		for i, name := range names {
			require.NoError(t, bio.writeBlock(&Block{Filename: name, Bytes: plainBytes(i, int(cfg.BlockSize))}))
		}
		parity := ix.stripes[0].Parity[0]
		store.failNth(4) // the parity write, after all K data frames
		err := bio.flush()
		require.Error(t, err)
		assert.Contains(t, err.Error(), parity)
		assert.Nil(t, bio.open)
		assert.Equal(t, []int{0}, bio.touchedStripes())
		for i := range names {
			assert.True(t, store.Exists(names[i]), "data %d was written", i)
		}
		assert.False(t, store.Exists(parity), "the failed parity is not on storage")

		assert.NoError(t, bio.flush())
		assert.Equal(t, []int{0}, bio.touchedStripes())

		// Any later flush re-encodes parity, which heals the stripe.
		require.NoError(t, bio.writeBlock(&Block{Filename: names[2], Bytes: plainBytes(31, int(cfg.BlockSize))}))
		require.NoError(t, bio.flush())
		assert.Equal(t, []int{0}, bio.touchedStripes())
		assertStripeParity(t, ix, 0, store)
	})
}

func TestBlockWriteTwoLossesUnrecoverable(t *testing.T) {
	ix, store, c, names, _ := buildStripeStore(t, 5)
	store.lose(names[0])
	breakShard(t, store, names[1]) // 1 data shard + parity: fewer than K
	before := storedBytes(store)
	writes := store.writes

	bio := ix.newBlockIO(store, store, c)
	err := bio.writeBlock(&Block{Filename: names[2], Bytes: plainBytes(0, int(ix.config.BlockSize))})
	require.Error(t, err)
	assert.True(t, errors.Is(err, ErrUnrecoverable), "%v", err)

	assert.Equal(t, before, storedBytes(store), "a writeBlock that fails writes nothing")
	assert.Equal(t, writes, store.writes)
	assert.Nil(t, bio.open)
	assert.Nil(t, bio.touchedStripes())
}

func TestBlockWriteShardLenMismatch(t *testing.T) {
	ix, store, c, names, _ := buildStripeStore(t, 4)
	bio := ix.newBlockIO(store, store, c)
	require.NoError(t, bio.writeBlock(&Block{Filename: names[0], Bytes: plainBytes(3, int(ix.config.BlockSize))}))

	short := &Block{Filename: names[1], Bytes: make([]byte, 64)}
	enc, err := c.Encrypt(short.Bytes)
	require.NoError(t, err)

	// Snapshots of session and store, to prove the rejection changed neither.
	writes := store.writes
	before := storedBytes(store)
	shard0 := append([]byte(nil), bio.open.shards[0]...)
	shard1 := append([]byte(nil), bio.open.shards[1]...)
	shardLen := ix.stripes[0].ShardLen

	err = bio.writeBlock(short)
	require.Error(t, err)
	assert.Contains(t, err.Error(), names[1])
	assert.Contains(t, err.Error(), fmt.Sprintf("%d", len(enc)), "the length it was handed")
	assert.Contains(t, err.Error(), fmt.Sprintf("%d", shardLen), "the stripe's shard length")
	require.NotNil(t, bio.open)
	assert.Equal(t, 0, bio.open.si)
	assert.Equal(t, shard0, bio.open.shards[0], "the staged block survives the rejection")
	assert.Equal(t, shard1, bio.open.shards[1])
	assert.False(t, bio.open.dirty[1], "the rejected block is not staged")
	assert.Equal(t, shardLen, ix.stripes[0].ShardLen, "the stripe keeps its shard length")
	assert.Equal(t, before, storedBytes(store))
	assert.Equal(t, writes, store.writes)

	// The short block is fine where no stripe fixes a shard length.
	require.NoError(t, bio.writeBlock(&Block{Filename: "lonely", Bytes: short.Bytes}))
	assert.Equal(t, writes+1, store.writes)
	blk, err := ix.newBlockIO(store, nil, c).readBlock("lonely")
	require.NoError(t, err)
	assert.Equal(t, short.Bytes, blk.Bytes)
}

func TestBlockWriteSwitchStripesFlushesFirst(t *testing.T) {
	cfg, c := testConfig(), testCrypter()
	ix := NewIndex(cfg)
	blocks := chainBlocks(t, ix, "", 4) // stripe 0: blocks 0-2, stripe 1: block 3
	require.Len(t, ix.stripes, 2)
	store := newMemStore()
	bio := ix.newBlockIO(store, store, c)
	names := blockNames(blocks)
	for _, name := range names {
		bio.markFresh(name)
	}

	require.NoError(t, bio.writeBlock(&Block{Filename: names[0], Bytes: plainBytes(0, int(cfg.BlockSize))}))
	require.NoError(t, bio.writeBlock(&Block{Filename: names[1], Bytes: plainBytes(1, int(cfg.BlockSize))}))
	assert.Equal(t, 0, store.writes)
	require.NotNil(t, bio.open)
	assert.Equal(t, 0, bio.open.si)

	// The first write into stripe 1 flushes stripe 0 before anything else.
	require.NoError(t, bio.writeBlock(&Block{Filename: names[3], Bytes: plainBytes(3, int(cfg.BlockSize))}))
	st0 := &ix.stripes[0]
	assert.True(t, store.Exists(names[0]) && store.Exists(names[1]), "stripe 0's dirty data is on storage")
	assert.True(t, store.Exists(st0.Parity[0]), "with its parity")
	assert.False(t, store.Exists(names[2]), "a fresh block no write filled stays off storage")
	assert.False(t, store.Exists(names[3]), "stripe 1 is still only in memory")
	assert.Equal(t, []int{0}, bio.touchedStripes())
	assert.Equal(t, 3, store.writes, "2 dirty data frames and parity - the unwritten fresh block stays off storage")
	require.NotNil(t, bio.open)
	assert.Equal(t, 1, bio.open.si)

	require.NoError(t, bio.flush())
	assert.Equal(t, []int{0, 1}, bio.touchedStripes())
	assert.Equal(t, 5, store.writes)
	require.NoError(t, bio.flush())
	assert.Equal(t, []int{0, 1}, bio.touchedStripes(), "flushing again records nothing")
	assert.Equal(t, 5, store.writes)

	assertStripeParity(t, ix, 0, store)
	assertStripeParity(t, ix, 1, store)
	bio2 := ix.newBlockIO(store, nil, c)
	for i := range names[:2] {
		blk, err := bio2.readBlock(names[i])
		require.NoError(t, err)
		assert.Equal(t, plainBytes(i, int(cfg.BlockSize)), blk.Bytes, "block %d", i)
	}
	// names[2] was never written, so it is not a readable block: no flush ever
	// wrote it (asserted above). Its position did take part in the parity as a
	// zero shard, which is what assertStripeParity just checked. The wired
	// operations never leave that state: AddFile writeBlock's every new block,
	// zero-filled ones included (design §7).
}

func TestBlockWriteUnstripedBlockStoresFrame(t *testing.T) {
	cfg, c := testConfig(), testCrypter()
	cfg.ParityShards = 0 // before NewIndex: no stripes at all
	ix := NewIndex(cfg)
	blocks := chainBlocks(t, ix, "", 2)
	require.Empty(t, ix.stripes)
	store := newMemStore()
	bio := ix.newBlockIO(store, store, c)

	plain := plainBytes(0, int(cfg.BlockSize))
	require.NoError(t, bio.writeBlock(&Block{Filename: blocks[0].Filename, Bytes: plain}))
	assert.Equal(t, 1, store.writes, "the block goes straight to storage")
	body, err := unframe(MagicData, store.files[blocks[0].Filename])
	require.NoError(t, err, "framed like every redundant block")
	assert.Equal(t, plain, decryptBody(t, c, body))

	blk, err := bio.readBlock(blocks[0].Filename)
	require.NoError(t, err)
	assert.Equal(t, plain, blk.Bytes)

	assert.Nil(t, bio.touchedStripes())
	assert.NoError(t, bio.flush(), "nothing is open, so flush is a no-op")
	assert.Equal(t, 1, store.writes)
	assert.Nil(t, bio.touchedStripes())
}

func TestBlockWriteLegacyStoresRawBody(t *testing.T) {
	cfg, c := testConfig(), testCrypter()
	ix := NewIndex(cfg)
	ix.format = formatLegacy
	blocks := chainBlocks(t, ix, "", 2)
	require.Empty(t, ix.stripes)
	store := newMemStore()
	bio := ix.newBlockIO(store, store, c)

	plain := plainBytes(0, int(cfg.BlockSize))
	require.NoError(t, bio.writeBlock(&Block{Filename: blocks[0].Filename, Bytes: plain}))
	assert.Equal(t, 1, store.writes)
	assert.False(t, hasMagic(store.files[blocks[0].Filename], MagicData),
		"the legacy path stores the bare encrypted body")

	// Both the blockIO and the exported legacy path read it.
	blk, err := bio.readBlock(blocks[0].Filename)
	require.NoError(t, err)
	assert.Equal(t, plain, blk.Bytes)
	blk, err = ReadBlock(blocks[0].Filename, c, store)
	require.NoError(t, err)
	assert.Equal(t, plain, blk.Bytes)

	assert.Nil(t, bio.touchedStripes())
	assert.NoError(t, bio.flush())
	assert.Equal(t, 1, store.writes)
}

func TestBlockWriteReadBeforeFlushReturnsNewBytes(t *testing.T) {
	cfg, c := testConfig(), testCrypter()
	ix := NewIndex(cfg)
	// One stripe, so the whole file stays in the session's open stripe; blocks
	// of an already-closed stripe are read from storage (design §7 note).
	blocks := chainBlocks(t, ix, "", 3)
	store := newCountingStore()
	bio := ix.newBlockIO(store, store, c)
	names := blockNames(blocks)
	for _, name := range names {
		bio.markFresh(name)
	}
	for i, name := range names {
		require.NoError(t, bio.writeBlock(&Block{Filename: name, Bytes: plainBytes(i, int(cfg.BlockSize))}))
	}
	before := storedBytes(store.memStore)
	reads := make(map[string]int, len(store.reads))
	for k, v := range store.reads {
		reads[k] = v
	}

	// The open stripe is authoritative: readBlock returns the new bytes.
	want := plainBytes(0, int(cfg.BlockSize))
	blk, err := bio.readBlock(names[0])
	require.NoError(t, err)
	assert.Equal(t, want, blk.Bytes)

	// A second read-modify-write of the same block keeps the first change.
	n, err := blk.Update(2, []byte("xy"))
	require.NoError(t, err)
	require.Equal(t, 2, n)
	require.NoError(t, bio.writeBlock(blk))
	copy(want[2:], []byte("xy"))
	blk2, err := bio.readBlock(names[0])
	require.NoError(t, err)
	assert.Equal(t, want, blk2.Bytes)

	// All of it without asking storage for anything.
	assert.Equal(t, reads, store.reads, "reads inside the session read no name")
	assert.Equal(t, 0, store.reads[names[0]])
	assert.Equal(t, before, storedBytes(store.memStore), "and writeBlock wrote nothing")

	// A fresh operation sees the same bytes once the stripe is flushed.
	require.NoError(t, bio.flush())
	blk3, err := ix.newBlockIO(store, nil, c).readBlock(names[0])
	require.NoError(t, err)
	assert.Equal(t, want, blk3.Bytes)
}

func TestBlockWriteKeepsStripeGeometry(t *testing.T) {
	ix, store, c, names, plains := writeStripeStore(t, 4)
	st0 := &ix.stripes[0]
	require.Len(t, st0.Parity, 1)

	// A config change afterwards is design §8's business, not flush's.
	ix.config.DataShards = 2
	ix.config.ParityShards = 2

	bio := ix.newBlockIO(store, store, c)
	writes := store.writes
	require.NoError(t, bio.writeBlock(&Block{Filename: names[1], Bytes: plainBytes(60, int(ix.config.BlockSize))}))
	require.NoError(t, bio.flush())
	assert.Equal(t, 2, store.writes-writes, "the block, then the stripe's one parity shard")
	assert.Len(t, st0.Parity, 1, "the stripe keeps its parity names")
	assert.Equal(t, 3, st0.K, "and its data width")
	assertStripeParity(t, ix, 0, store)
	blk, err := ix.newBlockIO(store, nil, c).readBlock(names[1])
	require.NoError(t, err)
	assert.Equal(t, plainBytes(60, int(ix.config.BlockSize)), blk.Bytes)

	// The stripe still recovers with its own K and M.
	store.lose(names[2])
	blk, err = ix.newBlockIO(store, nil, c).readBlock(names[2])
	require.NoError(t, err)
	assert.Equal(t, plains[2], blk.Bytes)

	// A second pass, config now {2,1}: still one parity frame per flush.
	ix.config.ParityShards = 1
	bio = ix.newBlockIO(store, store, c)
	writes = store.writes
	require.NoError(t, bio.writeBlock(&Block{Filename: names[0], Bytes: plainBytes(61, int(ix.config.BlockSize))}))
	require.NoError(t, bio.flush())
	// The block written, the lost block that opening the stripe recovered (a
	// recovered position is dirty, so flush heals it), and the one parity shard.
	assert.Equal(t, 3, store.writes-writes)
	assert.True(t, store.Exists(names[2]), "the recovered position was written back")
	assert.Len(t, st0.Parity, 1)
	assertStripeParity(t, ix, 0, store)
	assert.Equal(t, []int{0}, bio.touchedStripes())
	blk, err = ix.newBlockIO(store, nil, c).readBlock(names[2])
	require.NoError(t, err)
	assert.Equal(t, plains[2], blk.Bytes)
}

// TestBlockWriteParityNameIsUnstriped pins what design §6 leaves implicit: a
// parity name belongs to no stripe (stripeOf resolves data names only), so
// writeBlock handles it as a name outside every stripe, framing it as data and
// writing it through. Parity bytes are flush's to write, so no wired operation
// hands one to writeBlock; the test records the cost of doing so anyway.
func TestBlockWriteParityNameIsUnstriped(t *testing.T) {
	ix, store, c, names, plains := writeStripeStore(t, 4)
	parity := ix.stripes[0].Parity[0]
	writes := store.writes
	payload := plainBytes(7, int(ix.config.BlockSize))

	bio := ix.newBlockIO(store, store, c)
	require.NoError(t, bio.writeBlock(&Block{Filename: parity, Bytes: payload}))
	assert.Equal(t, writes+1, store.writes, "written through, not buffered in a session")
	assert.Nil(t, bio.open, "and no stripe was opened for it")

	body, err := readShard(parity, MagicData, store)
	require.NoError(t, err, "the name now holds a data frame")
	got, err := c.Decrypt(append([]byte(nil), body...))
	require.NoError(t, err)
	assert.Equal(t, payload, got)
	_, err = readShard(parity, MagicParity, store)
	assert.Error(t, err, "which is not parity any more, so readStripeShards nils it")

	// The stripe keeps its data (all K shards are there) but has lost its
	// redundancy: one more loss is unrecoverable.
	store.lose(names[0])
	blk, err := ix.newBlockIO(store, nil, c).readBlock(names[1])
	require.NoError(t, err)
	assert.Equal(t, plains[1], blk.Bytes)
	_, err = ix.newBlockIO(store, nil, c).readBlock(names[0])
	assert.ErrorIs(t, err, ErrUnrecoverable)
}
