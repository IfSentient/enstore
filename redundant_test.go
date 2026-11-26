package enstore

import (
	"bytes"
	"errors"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// buildStripeStore creates an index of nBlocks chained blocks (testConfig:
// K=3, M=1) and fills storage by hand the way the write half will: each data
// block is frame(MagicData, Encrypt(plain)) and each parity block is
// frame(MagicParity, Encode(...)), with Stripe.ShardLen set. It returns the
// block names in chain order and their plaintexts.
func buildStripeStore(t *testing.T, nBlocks int) (*Index, *memStore, *AESCrypter, []string, [][]byte) {
	t.Helper()
	cfg, c := testConfig(), testCrypter()
	ix := NewIndex(cfg)
	blocks := chainBlocks(t, ix, "", nBlocks)

	names := make([]string, 0, nBlocks)
	plains := make([][]byte, 0, nBlocks)
	body := make(map[string][]byte, nBlocks) // encrypted body per data block
	for i, bm := range blocks {
		plain := make([]byte, cfg.BlockSize)
		for j := range plain {
			plain[j] = byte(i*7 + j)
		}
		enc, err := c.Encrypt(plain)
		require.NoError(t, err)
		names = append(names, bm.Filename)
		plains = append(plains, plain)
		body[bm.Filename] = enc

		si, _, ok := ix.stripeOf(bm.Filename)
		require.True(t, ok, "block %d should be in a stripe", i)
		st := &ix.stripes[si]
		require.True(t, st.ShardLen == 0 || st.ShardLen == int64(len(enc)),
			"all blocks in a stripe share a size")
		st.ShardLen = int64(len(enc))
	}

	store := newMemStore()
	for _, name := range names {
		store.files[name] = frame(MagicData, body[name])
	}

	// Parity per stripe, over the stored bodies; data positions with no
	// block are zero shards.
	for si := range ix.stripes {
		st := &ix.stripes[si]
		if st.ShardLen == 0 {
			continue
		}
		data := make([][]byte, st.K)
		for i := 0; i < st.K; i++ {
			if i < len(st.Data) {
				data[i] = body[st.Data[i]]
			} else {
				data[i] = make([]byte, int(st.ShardLen))
			}
		}
		coder, err := newErasureCoder(st.K, st.M)
		require.NoError(t, err)
		parity, err := coder.Encode(data)
		require.NoError(t, err)
		for j := 0; j < st.M; j++ {
			store.files[st.Parity[j]] = frame(MagicParity, parity[j])
		}
	}
	return ix, store, c, names, plains
}

// storedBytes snapshots the store for "reads never write" comparisons.
func storedBytes(m *memStore) map[string][]byte {
	out := make(map[string][]byte, len(m.files))
	for k, v := range m.files {
		out[k] = append([]byte(nil), v...)
	}
	return out
}

func TestBlockReadValidBlocks(t *testing.T) {
	ix, store, c, names, plains := buildStripeStore(t, 5)
	require.Len(t, ix.stripes, 2) // K=3: stripe 0 full, stripe 1 with 2
	bio := ix.newBlockIO(store, nil, c)
	for i, name := range names {
		blk, err := bio.readBlock(name)
		require.NoError(t, err)
		assert.Equal(t, plains[i], blk.Bytes)
		assert.Equal(t, name, blk.Filename)
	}
	assert.Equal(t, 0, store.writes, "reads must not write")
	assert.Nil(t, bio.touchedStripes())
}

func TestBlockReadRecoverLostData(t *testing.T) {
	ix, store, c, names, plains := buildStripeStore(t, 5)
	store.lose(names[1])

	shards, errs := ix.readStripeShards(0, store, nil)
	require.Nil(t, shards[1])
	assert.True(t, errors.Is(errs[1], os.ErrNotExist), "lost shard: %v", errs[1])
	for _, i := range []int{0, 2, 3} {
		assert.NotNil(t, shards[i], "shard %d intact", i)
		assert.NoError(t, errs[i])
	}

	blk, err := ix.newBlockIO(store, nil, c).readBlock(names[1])
	require.NoError(t, err)
	assert.Equal(t, plains[1], blk.Bytes)
	assert.Equal(t, 0, store.writes)
}

func TestBlockReadRecoverCorruptData(t *testing.T) {
	ix, store, c, names, plains := buildStripeStore(t, 5)
	store.corrupt(names[2], len(MagicData)+5) // flip one body byte

	shards, errs := ix.readStripeShards(0, store, nil)
	require.Nil(t, shards[2])
	assert.True(t, errors.Is(errs[2], ErrCorrupt), "corrupt shard: %v", errs[2])

	blk, err := ix.newBlockIO(store, nil, c).readBlock(names[2])
	require.NoError(t, err)
	assert.Equal(t, plains[2], blk.Bytes)
}

func TestBlockReadTwoLossesM1Unrecoverable(t *testing.T) {
	ix, store, c, names, plains := buildStripeStore(t, 5)
	store.lose(names[0])
	store.corrupt(names[1], len(MagicData)+3)
	bio := ix.newBlockIO(store, nil, c)

	// 1 of K+M=4 shards present (the parity) is below K=3.
	for _, name := range []string{names[0], names[1]} {
		_, err := bio.readBlock(name)
		require.Error(t, err)
		assert.True(t, errors.Is(err, ErrUnrecoverable), "%v", err)
	}
	blk, err := bio.readBlock(names[2])
	require.NoError(t, err)
	assert.Equal(t, plains[2], blk.Bytes)
}

func TestBlockReadLostParityIgnored(t *testing.T) {
	ix, store, c, names, plains := buildStripeStore(t, 5)
	st := &ix.stripes[0]
	store.lose(st.Parity[0])

	shards, errs := ix.readStripeShards(0, store, nil)
	require.Nil(t, shards[st.K])
	assert.True(t, errors.Is(errs[st.K], os.ErrNotExist), "%v", errs[st.K])
	for i := 0; i < st.K; i++ {
		assert.NotNil(t, shards[i])
		assert.NoError(t, errs[i])
	}
	assert.Len(t, shards, st.K+st.M)
	assert.Len(t, errs, st.K+st.M)

	bio := ix.newBlockIO(store, nil, c)
	for i := range names[:3] {
		blk, err := bio.readBlock(names[i])
		require.NoError(t, err)
		assert.Equal(t, plains[i], blk.Bytes)
	}
}

func TestBlockReadShardErrorsMatchDamage(t *testing.T) {
	ix, store, c, names, _ := buildStripeStore(t, 5)
	st := &ix.stripes[0]
	require.Equal(t, 3, len(st.Data))

	// data[0] lost, data[1] corrupt, data[2] a valid frame of the wrong
	// length.
	store.lose(names[0])
	store.corrupt(names[1], len(MagicData)+2)
	body, err := readShard(names[2], MagicData, store)
	require.NoError(t, err)
	store.files[names[2]] = frame(MagicData, body[:len(body)-8])

	shards, errs := ix.readStripeShards(0, store, nil)
	require.Nil(t, shards[0])
	assert.True(t, errors.Is(errs[0], os.ErrNotExist), "lost: %v", errs[0])
	require.Nil(t, shards[1])
	assert.True(t, errors.Is(errs[1], ErrCorrupt), "corrupt: %v", errs[1])
	require.Nil(t, shards[2])
	require.Error(t, errs[2])
	assert.False(t, errors.Is(errs[2], ErrCorrupt), "length error is not corruption: %v", errs[2])
	assert.False(t, errors.Is(errs[2], os.ErrNotExist), "length error is not a read error: %v", errs[2])
	assert.NotNil(t, shards[st.K])
	assert.NoError(t, errs[st.K])
	assert.Len(t, shards[st.K], int(st.ShardLen))

	// All three are damaged by the same definition in readBlock, so each goes
	// through recovery, where only the parity is present: < K, unrecoverable.
	bio := ix.newBlockIO(store, nil, c)
	for _, name := range names[:3] {
		_, err := bio.readBlock(name)
		require.Error(t, err)
		assert.True(t, errors.Is(err, ErrUnrecoverable), "%s: %v", name, err)
	}
}

func TestBlockReadZeroAndFreshShards(t *testing.T) {
	ix, store, c, _, _ := buildStripeStore(t, 5)
	st := &ix.stripes[1]
	require.Equal(t, 2, len(st.Data)) // K=3, so position 2 is a zero shard

	shards, errs := ix.readStripeShards(1, store, nil)
	require.NoError(t, errs[2])
	require.NotNil(t, shards[2])
	assert.Equal(t, make([]byte, int(st.ShardLen)), shards[2])
	assert.NotNil(t, shards[0])
	assert.NoError(t, errs[0])

	// A fresh name is never read from storage, even a poisoned one.
	bio := ix.newBlockIO(store, nil, c)
	bio.markFresh(st.Data[0])
	poison := frame(MagicData, bytes.Repeat([]byte{0xa5}, int(st.ShardLen)))
	store.files[st.Data[0]] = poison
	shards, errs = ix.readStripeShards(1, store, bio.fresh)
	require.NoError(t, errs[0])
	assert.Equal(t, make([]byte, int(st.ShardLen)), shards[0])

	// A stripe that was never written (ShardLen 0) is K+M empty shards.
	ix2 := NewIndex(testConfig())
	chainBlocks(t, ix2, "", 2)
	shards, errs = ix2.readStripeShards(0, newMemStore(), nil)
	require.Len(t, shards, ix2.stripes[0].K+ix2.stripes[0].M)
	for i := range shards {
		require.NotNil(t, shards[i])
		assert.Len(t, shards[i], 0)
		assert.NoError(t, errs[i])
	}
}

func TestBlockReadLegacyRaw(t *testing.T) {
	cfg, c := testConfig(), testCrypter()
	ix := NewIndex(cfg)
	ix.format = formatLegacy // no stripes are assigned in this format
	blocks := chainBlocks(t, ix, "", 2)
	require.Empty(t, ix.stripes)

	store := newMemStore()
	plain := bytes.Repeat([]byte("legacy"), cfg.BlockSize/6)
	// An unframed block of pre-redundancy ciphertext.
	enc, err := c.Encrypt(plain)
	require.NoError(t, err)
	store.files[blocks[0].Filename] = enc
	// And a framed one, as written after an Upgrade started.
	store.files[blocks[1].Filename] = frame(MagicData, enc)

	bio := ix.newBlockIO(store, nil, c)
	for _, bm := range blocks {
		blk, err := bio.readBlock(bm.Filename)
		require.NoError(t, err)
		assert.Equal(t, plain, blk.Bytes)
	}
}

func TestBlockReadUnframedInRedundant(t *testing.T) {
	ix, store, c, names, plains := buildStripeStore(t, 5)
	bio := ix.newBlockIO(store, nil, c)

	// A block in no stripe has nothing to recover from: ErrCorrupt.
	enc, err := c.Encrypt(plains[0])
	require.NoError(t, err)
	store.files["lonely"] = enc
	_, err = bio.readBlock("lonely")
	require.Error(t, err)
	assert.True(t, errors.Is(err, ErrCorrupt), "%v", err)

	// Inside a stripe, with the rest intact, it is just damage: recovery.
	store.files[names[0]] = enc
	blk, err := bio.readBlock(names[0])
	require.NoError(t, err)
	assert.Equal(t, plains[0], blk.Bytes)
}

func TestBlockReadNeverWrites(t *testing.T) {
	ix, store, c, names, _ := buildStripeStore(t, 5)
	store.lose(names[1]) // force a recovery read
	before := storedBytes(store)

	bio := ix.newBlockIO(store, nil, c)
	require.Nil(t, bio.writer)
	for _, name := range names {
		_, err := bio.readBlock(name)
		require.NoError(t, err)
	}
	shards, errs := ix.readStripeShards(0, store, nil)
	require.Nil(t, shards[1])
	assert.True(t, errors.Is(errs[1], os.ErrNotExist), "%v", errs[1])
	for _, i := range []int{0, 2, 3} {
		assert.NoError(t, errs[i])
	}
	assert.Equal(t, before, storedBytes(store))
	assert.Equal(t, 0, store.writes)
}

func TestBlockReadConfigChange(t *testing.T) {
	ix, store, c, names, plains := buildStripeStore(t, 5)
	st := &ix.stripes[0]
	k, m := st.K, st.M

	// Config geometry changes must not affect existing stripes.
	for _, geo := range [][2]int{{2, 2}, {0, 0}} {
		ix.config.DataShards, ix.config.ParityShards = geo[0], geo[1]
		shards, errs := ix.readStripeShards(0, store, nil)
		require.Len(t, shards, k+m)
		require.Len(t, errs, k+m)
		for i := range shards {
			assert.NotNil(t, shards[i], "K=%d M=%d shard %d", geo[0], geo[1], i)
			assert.NoError(t, errs[i])
		}
		bio := ix.newBlockIO(store, nil, c)
		for i, name := range names {
			blk, err := bio.readBlock(name)
			require.NoError(t, err)
			assert.Equal(t, plains[i], blk.Bytes)
		}
	}

	// Recovery still works after the config changed.
	store.lose(names[2])
	blk, err := ix.newBlockIO(store, nil, c).readBlock(names[2])
	require.NoError(t, err)
	assert.Equal(t, plains[2], blk.Bytes)
}

func TestBlockReadCoderCache(t *testing.T) {
	cfg, c := testConfig(), testCrypter()
	ix := NewIndex(cfg)

	c1, err := ix.coder(3, 1)
	require.NoError(t, err)
	c2, err := ix.coder(3, 1)
	require.NoError(t, err)
	assert.Same(t, c1, c2, "one coder per (K,M)")
	other, err := ix.coder(2, 2)
	require.NoError(t, err)
	assert.NotSame(t, c1, other)

	for _, bad := range [][2]int{{0, 0}, {0, 1}, {3, 0}} {
		_, err := ix.coder(bad[0], bad[1])
		require.Error(t, err)
		_, err = ix.coder(bad[0], bad[1])
		assert.Error(t, err, "invalid geometry is not cached")
	}

	// The cache is unexported, so a save/load round trip is unaffected.
	store := newMemStore()
	require.NoError(t, ix.Save(store, c))
	loaded, err := LoadIndex(store, c, cfg)
	require.NoError(t, err)
	assert.Equal(t, ix.format, loaded.format)
	assert.Equal(t, ix.stripes, loaded.stripes)
}
