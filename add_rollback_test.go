package enstore

// Design §7a: a failed AddFile restores the in-memory index and re-syncs the
// parity of every stripe whose flush it had attempted, so stored parity always
// matches the membership the index lists. These tests fail an add at a known
// write and check both halves of that promise.

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// assertSameIndex asserts the live index is back to a snapshot, field by field.
func assertSameIndex(t *testing.T, snap *indexSnapshot, ix *Index) {
	t.Helper()
	assert.Equal(t, snap.blocks, ix.blocks, "block metadata")
	assert.Equal(t, snap.stripes, ix.stripes, "stripes")
	assert.Equal(t, snap.startBlock, ix.startBlock, "start block")
	assert.Equal(t, snap.blockAllocation, ix.blockAllocation, "block allocations")
}

// oneLossHealsFile1 loses every name the restored index lists, one at a time:
// the file must still read back. This is the decisive parity check, because
// parity covering a block the index no longer lists reconstructs garbage.
func oneLossHeals(t *testing.T, store *wireSpy, ix *Index, c *AESCrypter, name string, want []byte) {
	t.Helper()
	names := append(wireChain(ix), parityNames(ix, 0)...)
	require.NotEmpty(t, names)
	for _, n := range names {
		saved := store.files[n]
		require.NotEmpty(t, saved, "%s should be stored", n)
		store.lose(n)
		assert.Equal(t, want, wireGet(t, ix, store, c, name), "file %s with %s lost", name, n)
		store.files[n] = saved
	}
}

// rollbackSetup is the state the rollback tests start from: "one" holds 100 of
// b1's 256 bytes, so the next file lands in b1's tail and pushes on from there.
func rollbackSetup(t *testing.T) (*wireSpy, *Index, *AESCrypter, []byte) {
	t.Helper()
	store, ix, c := newWireSpy(), NewIndex(testConfig()), testCrypter()
	one := wireData(100)
	wireAdd(t, ix, store, c, "one", one)
	return store, ix, c, one
}

func TestAddRollbackRestoresIndexState(t *testing.T) {
	store, ix, c, one := rollbackSetup(t)
	b1 := wireChain(ix)[0]
	p0 := parityNames(ix, 0)[0]

	snap := ix.snapshot()
	writes := copyCounts(store.writes)
	before := storedBytes(store.memStore)

	// 200 bytes: b1's 156-byte tail plus 44 in a new block. The flush writes b1
	// and dies on b2, so stripe 0 was opened, written to and touched.
	store.failNth(2)
	err := ix.AddFile(newTestFile("two", wireData(200)), store, store, c)
	require.Error(t, err)
	require.ErrorIs(t, err, ErrSimulatedFailNth)

	assertSameIndex(t, snap, ix)
	assert.Equal(t, []string{"one"}, namesOf(ix), "the failed file is not listed")
	_, listed := ix.fileMap["two"]
	assert.False(t, listed, "neither is it in the file map")
	checkAllocations(t, ix)

	// Three write attempts: b1 landed, the new block died, p0 is the re-sync.
	diff := countDiff(writes, store.writes)
	require.Len(t, diff, 3, "the landed data write, the dead write, the re-sync")
	assert.Equal(t, 1, diff[b1])
	assert.Equal(t, 1, diff[p0], "the parity re-sync ran on the restored membership")
	dead := ""
	for name := range diff {
		if name != b1 && name != p0 {
			dead = name
		}
	}
	require.NotEmpty(t, dead)
	after := storedBytes(store.memStore)
	assert.NotContains(t, after, dead, "the dead write left nothing behind")
	assert.Len(t, after, len(before), "no name reached storage that was not there before")

	assert.Equal(t, one, wireGet(t, ix, store, c, "one"), "the earlier file still reads")
	assertStripeParity(t, ix, 0, store)
	oneLossHeals(t, store, ix, c, "one", one)
}

// TestAddRollbackFileNotListed is the other side of the rollback: committed file
// metadata is untouched, which is why files and fileMap stay outside the snapshot.
func TestAddRollbackFileNotListed(t *testing.T) {
	cfg, c := testConfig(), testCrypter()
	store, ix, c, one := rollbackSetup(t)
	two := wireData(3*cfg.BlockSize - 100 + 50) // b1 tail, b2, b3, into b4

	pre := ix.ListFiles()
	preLocs := make([][]BlockLocation, len(pre))
	for i, f := range pre {
		preLocs[i] = append([]BlockLocation(nil), f.Blocks...)
	}
	names := append([]string(nil), namesOf(ix)...)

	// Die on the parity write, after all four data blocks reached storage.
	store.failNth(4)
	require.Error(t, ix.AddFile(newTestFile("two", two), store, store, c))

	assert.Equal(t, names, namesOf(ix), "only the pre-call files are listed")
	assert.NotContains(t, ix.fileMap, "two")
	post := ix.ListFiles()
	require.Len(t, post, len(pre))
	for i, f := range post {
		assert.Equal(t, pre[i], f, "file %s metadata is exactly as it was", f.Filename)
		assert.Equal(t, preLocs[i], f.Blocks, "and so are its locations")
	}
	assert.Equal(t, one, wireGet(t, ix, store, c, "one"))
	assertStripeParity(t, ix, 0, store)
	oneLossHeals(t, store, ix, c, "one", one)
}

// TestAddRollbackFaultSweepKeepsParity fails the add of a second file at every
// write it performs, one fresh store per write, and requires the store to stay
// reconstructable every time.
func TestAddRollbackFaultSweepKeepsParity(t *testing.T) {
	cfg, c := testConfig(), testCrypter()
	one := wireData(100)
	two := wireData(3*cfg.BlockSize - 100 + 50) // b1 tail, b2, b3, then b4

	// The clean add's write count, measured rather than assumed.
	clean, cix := newWireSpy(), NewIndex(cfg)
	wireAdd(t, cix, clean, c, "one", one)
	start := len(clean.order)
	wireAdd(t, cix, clean, c, "two", two)
	w := len(clean.order) - start
	require.Equal(t, 6, w, "b1,b2,b3,p0 flush stripe 0, then b4,p1: sizing has drifted")

	for n := 1; ; n++ {
		store, ix, c, one := rollbackSetup(t)
		snap := ix.snapshot()
		store.failNth(n)
		err := ix.AddFile(newTestFile("two", two), store, store, c)
		if err == nil {
			// The sweep ran past the last write, so all of them were failed.
			require.Equal(t, w+1, n, "failNth(W+1) is the first write that does not exist")
			assert.Equal(t, one, wireGet(t, ix, store, c, "one"))
			break
		}

		require.ErrorIs(t, err, ErrSimulatedFailNth, "write %d", n)
		assertSameIndex(t, snap, ix)
		assert.Equal(t, []string{"one"}, namesOf(ix), "write %d", n)
		checkAllocations(t, ix)
		assert.Equal(t, one, wireGet(t, ix, store, c, "one"), "write %d", n)
		assertStripeParity(t, ix, 0, store)
		oneLossHeals(t, store, ix, c, "one", one)

		// The same add, with no fault armed, goes through and both files read
		// back.
		require.NoError(t, ix.AddFile(newTestFile("two", two), store, store, c), "retry of write %d", n)
		assert.Equal(t, one, wireGet(t, ix, store, c, "one"))
		assert.Equal(t, two, wireGet(t, ix, store, c, "two"))
		assertStripeParity(t, ix, 0, store)
	}
}

// TestAddRollbackDeadStoreReportsReSync covers a re-sync that cannot be done: the
// index is still restored, and the original error stays the reported one.
func TestAddRollbackDeadStoreReportsReSync(t *testing.T) {
	cfg, c := testConfig(), testCrypter()
	store, ix, c, one := rollbackSetup(t)
	two := wireData(3*cfg.BlockSize - 100 + 50)

	snap := ix.snapshot()
	// Stripe 0's flush (b1, b2, b3, p0) lands; the next write kills the store.
	store.failAfter(4)
	err := ix.AddFile(newTestFile("two", two), store, store, c)
	require.Error(t, err)
	require.ErrorIs(t, err, ErrSimulatedDead, "the original cause still leads")
	assert.Contains(t, err.Error(), "parity re-sync of stripe 0 also failed",
		"the re-sync failure is appended, not swallowed")
	assertSameIndex(t, snap, ix)
	assert.Equal(t, []string{"one"}, namesOf(ix))
	assert.Equal(t, one, wireGet(t, ix, store, c, "one"),
		"a failed re-sync must not have written anything wrong")

	t.Run("empty store, nothing to re-sync", func(t *testing.T) {
		st, ix := newWireSpy(), NewIndex(testConfig())
		st.failAfter(0)
		require.Error(t, ix.AddFile(newTestFile("f", wireData(10)), st, st, c))
		assert.Empty(t, st.files, "the stripe this call created is not re-synced")
		assert.Empty(t, ix.stripes, "the add rolled back")
		assert.Empty(t, ix.blocks)
		assert.Empty(t, ix.startBlock)
	})
}

// TestAddRollbackLegacyRestoreOnly: with no parity there is nothing to re-sync,
// so the rollback is the restore alone and writes nothing at all.
func TestAddRollbackLegacyRestoreOnly(t *testing.T) {
	t.Run("legacy format", func(t *testing.T) {
		cfg, c := testConfig(), testCrypter()
		ix := NewIndex(cfg)
		ix.format = formatLegacy
		store := newWireSpy()
		one := wireData(100)
		wireAdd(t, ix, store, c, "one", one)

		snap := ix.snapshot()
		writes, before := copyCounts(store.writes), storedBytes(store.memStore)
		store.failNth(1)
		err := ix.AddFile(newTestFile("two", wireData(3*cfg.BlockSize)), store, store, c)
		require.Error(t, err)
		require.ErrorIs(t, err, ErrSimulatedFailNth)
		assert.Len(t, countDiff(writes, store.writes), 1,
			"the only attempt was the failing one")
		assert.Equal(t, before, storedBytes(store.memStore),
			"with no parity to re-sync, the rollback wrote nothing at all")
		assertSameIndex(t, snap, ix)
		assert.Equal(t, []string{"one"}, namesOf(ix))
		assert.Equal(t, one, wireGet(t, ix, store, c, "one"))
	})

	t.Run("no parity shards", func(t *testing.T) {
		cfg, c := testConfig(), testCrypter()
		cfg.ParityShards = 0
		store, ix := newWireSpy(), NewIndex(cfg)
		one := wireData(100)
		wireAdd(t, ix, store, c, "one", one)

		snap := ix.snapshot()
		writes, before := copyCounts(store.writes), storedBytes(store.memStore)
		store.failNth(1)
		err := ix.AddFile(newTestFile("two", wireData(3*cfg.BlockSize)), store, store, c)
		require.Error(t, err)
		assert.Empty(t, ix.stripes, "a parity-less store has no stripes at all")
		assert.Len(t, countDiff(writes, store.writes), 1, "the only attempt was the failing one")
		assert.Equal(t, before, storedBytes(store.memStore), "the rollback wrote nothing")
		assertSameIndex(t, snap, ix)
		assert.Equal(t, one, wireGet(t, ix, store, c, "one"))
	})
}

// TestAddRollbackRewriteParity exercises the re-sync helper directly, including
// the case where it must refuse: a stripe that has lost a data block cannot be
// re-encoded without destroying what its survivors still protect.
func TestAddRollbackRewriteParity(t *testing.T) {
	cfg, c := testConfig(), testCrypter()
	data := wireData(2 * cfg.BlockSize) // stripe 0 = [b1, b2], one parity shard

	t.Run("clean stripe: same bytes, one write", func(t *testing.T) {
		store, ix := newWireSpy(), NewIndex(cfg)
		wireAdd(t, ix, store, c, "one", data)
		p0 := parityNames(ix, 0)[0]
		before, writes := storedBytes(store.memStore), copyCounts(store.writes)

		require.NoError(t, ix.rewriteParity(0, store, store))
		assert.Equal(t, map[string]int{p0: 1}, countDiff(writes, store.writes),
			"exactly the M parity frames")
		assert.Equal(t, before[p0], store.files[p0],
			"re-encoding what is already stored changes only bytes that were already right")
		assertStripeParity(t, ix, 0, store)
		assert.Equal(t, data, wireGet(t, ix, store, c, "one"))
	})

	t.Run("nothing to re-sync", func(t *testing.T) {
		store, ix := newWireSpy(), NewIndex(cfg)
		require.NoError(t, ix.rewriteParity(0, store, store), "no stripe yet")
		require.NoError(t, ix.rewriteParity(-1, store, store), "a nonsense index is not a panic")

		_, isNew := ix.nextBlock("") // a stripe no write ever reached
		require.True(t, isNew)
		require.Zero(t, ix.stripes[0].ShardLen)
		require.NoError(t, ix.rewriteParity(0, store, store),
			"ShardLen 0: nothing is stored that could be stale")

		ix.stripes[0].Parity = nil // a stripe with no parity names to write
		require.NoError(t, ix.rewriteParity(0, store, store))
		assert.Empty(t, store.writes, "none of these attempted a write")
		assert.Empty(t, store.files, "or produced one")
	})

	t.Run("lost data block: refuses, writes nothing", func(t *testing.T) {
		store, ix := newWireSpy(), NewIndex(cfg)
		wireAdd(t, ix, store, c, "one", data)
		b1 := wireChain(ix)[0]
		store.lose(b1)
		writes := copyCounts(store.writes)

		err := ix.rewriteParity(0, store, store)
		require.Error(t, err)
		require.ErrorIs(t, err, ErrUnrecoverable)
		assert.Equal(t, map[string]int{}, countDiff(writes, store.writes),
			"parity encoded over a zero standing in for b1 would break reconstruction")
	})

	t.Run("stale parity: repaired", func(t *testing.T) {
		store, ix := newWireSpy(), NewIndex(cfg)
		wireAdd(t, ix, store, c, "one", data)
		b1 := wireChain(ix)[0]
		p0 := parityNames(ix, 0)[0]

		// A valid parity frame holding the wrong bytes: what a flush that died
		// between its data writes and its parity writes leaves behind.
		st := ix.stripes[0]
		stale := frame(MagicParity, make([]byte, st.ShardLen))
		require.NotEqual(t, store.files[p0], stale, "the stale bytes must really be different")
		store.files[p0] = stale

		saved := store.files[b1]
		store.lose(b1)
		var buf bytes.Buffer
		require.NoError(t, ix.GetFile("one", &buf, store, c))
		assert.NotEqual(t, data, buf.Bytes(),
			"parity that never covered b1 reconstructs it as garbage: this is what §7a prevents")
		store.files[b1] = saved

		require.NoError(t, ix.rewriteParity(0, store, store))
		assertStripeParity(t, ix, 0, store)
		store.lose(b1)
		assert.Equal(t, data, wireGet(t, ix, store, c, "one"), "the stripe reconstructs again")
	})
}

// TestAddRollbackSnapshotRestoreDeepCopy guards the aliasing bug class: a
// snapshot must survive in-place growth of the very slices it copied.
func TestAddRollbackSnapshotRestoreDeepCopy(t *testing.T) {
	store, ix, c := newWireSpy(), NewIndex(testConfig()), testCrypter()
	wireAdd(t, ix, store, c, "one", wireData(100))
	b1 := wireChain(ix)[0]
	require.NotEmpty(t, ix.blockAllocation[b1], "setup: b1 carries the file's locations")

	snap := ix.snapshot()
	// Ground truth, copied independently of both the index and the snapshot.
	wantData := append([]string(nil), ix.stripes[0].Data...)
	wantLocs := append([]BlockLocation(nil), ix.blockAllocation[b1]...)
	wantShardLen := ix.stripes[0].ShardLen

	// Mutate the live index the way AddFile does, in place wherever Go allows
	// it: an element of the stripe's Data overwritten, its ShardLen changed,
	// the allocations grown, block metadata and the start block replaced.
	ix.stripes[0].Data[0] = "clobbered"
	ix.stripes[0].ShardLen = 4242
	ix.blockAllocation[b1][0].EndByte = 4242
	ix.addBlockAllocations(b1, []BlockLocation{{Block: b1, StartByte: 0, EndByte: 9}})
	_, isNew := ix.nextBlock(b1)
	b2 := ix.blocks[b1].Next
	ix.blocks[b1] = BlockMetadata{Filename: b1, Size: ix.blocks[b1].Size, Next: b2}
	require.True(t, isNew)
	ix.startBlock = b2
	require.NotEqual(t, wantData, ix.stripes[0].Data, "the mutation reached the stripe")
	require.NotEqual(t, snap.startBlock, ix.startBlock)

	// The snapshot must not have felt any of it.
	assert.Equal(t, wantData, snap.stripes[0].Data, "the index did not reach into the snapshot's Data")
	assert.Equal(t, wantLocs, snap.blockAllocation[b1], "nor into its allocations")
	assert.Equal(t, wantShardLen, snap.stripes[0].ShardLen, "nor its Stripe values")

	ix.restore(snap)
	assertSameIndex(t, snap, ix)
	assert.Equal(t, wantData, ix.stripes[0].Data, "restored membership, not the polluted one")
	assert.Equal(t, wantLocs, ix.blockAllocation[b1], "restored allocations, not the grown ones")
	assert.Equal(t, wantShardLen, ix.stripes[0].ShardLen, "restored shard length")
	assert.Equal(t, []string{"one"}, namesOf(ix), "restore leaves committed file state alone")
	checkAllocations(t, ix)

	// Nothing is shared, so the same snapshot restores correctly a second time.
	ix.stripes[0].Data[0] = "clobbered"
	ix.blockAllocation[b1][0].EndByte = 1
	ix.restore(snap)
	assertSameIndex(t, snap, ix)
	assert.Equal(t, wantData, ix.stripes[0].Data, "a second restore is still the snapshot")
	assert.Equal(t, wantLocs, ix.blockAllocation[b1])
}
