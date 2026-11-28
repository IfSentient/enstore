package enstore

import (
	"bytes"
	"os"
	"sort"
	"testing"

	"github.com/stretchr/testify/require"
)

// Tests for design §9: Index.Upgrade converts a legacy store (raw block
// bytes, single-file index) into framed, striped storage.

// upgradeLegacyStore builds a genuine legacy store: a loaded index with
// format formatLegacy whose blocks are raw ciphertext, exactly what the old
// WriteBlock produced (TestWireLegacyRawPath pins blockIO's legacy write and
// WriteBlock to the same raw bytes). files holds {name, data} pairs, added in
// order so the layout is deterministic.
func upgradeLegacyStore(t *testing.T, cfg *Config, files [][2][]byte) (*memStore, *Index) {
	t.Helper()
	store := newMemStore()
	c := testCrypter()

	ix := NewIndex(cfg)
	ix.format = formatLegacy // legacy write path: no stripes, raw blocks
	for _, f := range files {
		require.NoError(t, ix.AddFile(newTestFile(string(f[0]), f[1]), store, store, c))
	}

	raw, err := c.Encrypt(mustJSON(t, &indexJson{Files: ix.files, Blocks: ix.blocks, StartBlock: ix.startBlock}))
	require.NoError(t, err)
	require.NoError(t, store.Write(cfg.IndexFile, raw))

	loaded, err := LoadIndex(store, c, cfg)
	require.NoError(t, err)
	require.Equal(t, formatLegacy, loaded.format)
	require.True(t, loaded.legacyIndex)
	require.Empty(t, loaded.stripes)
	for _, name := range wireChain(loaded) {
		require.False(t, hasMagic(store.files[name], MagicData), "block %s should be stored raw", name)
	}
	return store, loaded
}

// cloneStore deep-copies a store: corrupt flips bytes in place on the stored
// slice, so a shallow copy would let one test damage another's template.
func cloneStore(s *memStore) *memStore {
	out := newMemStore()
	for name, v := range s.files {
		out.files[name] = append([]byte(nil), v...)
	}
	return out
}

// upgradeBlockNames returns every name in the store, sorted.
func upgradeBlockNames(s *memStore) []string {
	names := make([]string, 0, len(s.files))
	for name := range s.files {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// TestUpgradeLegacyStoreEndToEnd is the §9 happy path: after Upgrade, Save and
// a reload the files read back, Verify is clean, and a lost block is
// recoverable by GetFile and repairable by Repair.
func TestUpgradeLegacyStoreEndToEnd(t *testing.T) {
	cfg := testConfig()
	dataA := bytes.Repeat([]byte("A"), 600)
	dataB := bytes.Repeat([]byte("B"), 400) // 1000 bytes in all: four blocks
	store, ix := upgradeLegacyStore(t, cfg, [][2][]byte{{[]byte("a"), dataA}, {[]byte("b"), dataB}})
	c := testCrypter()

	chain := wireChain(ix)
	before := make(map[string][]byte, len(chain))
	for _, name := range chain {
		before[name] = append([]byte(nil), store.files[name]...)
	}
	require.Equal(t, 4, len(chain))
	writes := store.writes

	require.NoError(t, ix.Upgrade(store, store))
	require.Equal(t, formatRedundant, ix.format)

	// Stripe order equals chain order for a well-formed index.
	var striped []string
	for si := range ix.stripes {
		striped = append(striped, ix.stripes[si].Data...)
	}
	require.Equal(t, chain, striped)
	require.Equal(t, 2, len(ix.stripes))
	// The tail stripe is partly filled; its missing position is a zero shard.
	require.Equal(t, []int{3, 1}, []int{len(ix.stripes[0].Data), len(ix.stripes[1].Data)})

	for name, raw := range before {
		body, err := unframe(MagicData, store.files[name])
		require.NoError(t, err, "block %s should be framed", name)
		require.Equal(t, raw, body, "body of %s must be the old raw bytes", name)
	}
	for si := range ix.stripes {
		require.EqualValues(t, 272, ix.stripes[si].ShardLen) // BlockSize + IV/tag
		require.Equal(t, 1, len(ix.stripes[si].Parity))
		require.True(t, hasMagic(store.files[ix.stripes[si].Parity[0]], MagicParity))
	}
	// Nothing but the blocks and their parity was written.
	require.Equal(t, len(chain)+2, store.writes-writes)

	require.NoError(t, ix.Save(store, c))
	loaded, err := LoadIndex(store, c, cfg)
	require.NoError(t, err)
	require.Equal(t, getFile(t, loaded, store, c, "a"), dataA)
	require.Equal(t, getFile(t, loaded, store, c, "b"), dataB)

	rep, err := loaded.Verify(store)
	require.NoError(t, err)
	require.False(t, rep.Damage(), "report: %+v", rep)

	// A lost block is still readable, and Repair writes it back.
	lost := loaded.stripes[0].Data[1]
	store.lose(lost)
	require.Equal(t, getFile(t, loaded, store, c, "a"), dataA)
	rep2, err := loaded.Repair(store, store)
	require.NoError(t, err)
	require.Contains(t, rep2.Rebuilt, lost)
	require.True(t, store.Exists(lost))
	rep, err = loaded.Verify(store)
	require.NoError(t, err)
	require.False(t, rep.Damage())
}

// TestUpgradeNoParityOnlyFrames covers ParityShards 0: no stripes at all, the
// blocks only get framed, and Verify reports them as unprotected advice.
func TestUpgradeNoParityOnlyFrames(t *testing.T) {
	cfg := testConfig()
	cfg.ParityShards = 0
	store, ix := upgradeLegacyStore(t, cfg, [][2][]byte{{[]byte("a"), bytes.Repeat([]byte("z"), 600)}})
	c := testCrypter()

	chain := wireChain(ix)
	names := len(upgradeBlockNames(store))

	require.NoError(t, ix.Upgrade(store, store))
	require.Equal(t, formatRedundant, ix.format)
	require.Empty(t, ix.stripes)
	require.Empty(t, ix.blockStripe)
	for _, name := range chain {
		require.True(t, hasMagic(store.files[name], MagicData), "block %s should be framed", name)
	}
	require.Equal(t, names, len(upgradeBlockNames(store)), "no new name may appear")

	require.NoError(t, ix.Save(store, c))
	loaded, err := LoadIndex(store, c, cfg)
	require.NoError(t, err)
	require.Equal(t, getFile(t, loaded, store, c, "a"), bytes.Repeat([]byte("z"), 600))
	rep, err := loaded.Verify(store)
	require.NoError(t, err)
	require.False(t, rep.Damage())
	require.ElementsMatch(t, chain, rep.Unprotected)
}

// TestUpgradeIdempotent pins the no-op: a second Upgrade neither errors nor
// touches storage.
func TestUpgradeIdempotent(t *testing.T) {
	cfg := testConfig()
	store, ix := upgradeLegacyStore(t, cfg, [][2][]byte{{[]byte("a"), bytes.Repeat([]byte("q"), 600)}})
	c := testCrypter()
	require.NoError(t, ix.Upgrade(store, store))
	require.NoError(t, ix.Save(store, c))

	snap := cloneStore(store)
	writes := store.writes
	require.NoError(t, ix.Upgrade(store, store)) // in memory, already redundant

	loaded, err := LoadIndex(store, c, cfg)
	require.NoError(t, err)
	store.failAfter(0) // belt and braces: a no-op must not write at all
	require.NoError(t, loaded.Upgrade(store, store))
	store.failAfter(-1)

	require.Equal(t, formatRedundant, loaded.format)
	require.Equal(t, len(ix.stripes), len(loaded.stripes))
	require.Equal(t, ix.stripes[0].ShardLen, loaded.stripes[0].ShardLen)
	require.Equal(t, ix.stripes[0].Parity, loaded.stripes[0].Parity)
	require.Equal(t, snap.files, store.files, "a no-op Upgrade must not change storage")
	require.Equal(t, writes, store.writes, "a no-op Upgrade must not write")
}

// TestUpgradeInterruptedRollsBackAndRetries fails the upgrade after n writes
// for every n it needs, checks the index came back unchanged each time, then
// re-runs it on the same half-converted store (§9 step 5).
func TestUpgradeInterruptedRollsBackAndRetries(t *testing.T) {
	cfg := testConfig()
	dataA := bytes.Repeat([]byte("A"), 600)
	dataB := bytes.Repeat([]byte("B"), 400)
	_, ix0 := upgradeLegacyStore(t, cfg, [][2][]byte{{[]byte("a"), dataA}, {[]byte("b"), dataB}})
	chain := wireChain(ix0)
	blocks := len(chain)
	stripes := (blocks + cfg.dataShards() - 1) / cfg.dataShards()
	total := blocks + stripes*cfg.ParityShards

	var store *memStore
	var ix *Index
	for n := 0; n < total; n++ {
		store, ix = upgradeLegacyStore(t, cfg, [][2][]byte{{[]byte("a"), dataA}, {[]byte("b"), dataB}})
		blocksBefore := cloneBlocks(ix.blocks)
		writes := store.writes
		store.failAfter(n)
		err := ix.Upgrade(store, store)
		require.Error(t, err, "upgrade with only %d writes allowed", n)
		require.ErrorIs(t, err, ErrSimulatedDead)

		require.Equal(t, formatLegacy, ix.format, "n=%d", n)
		require.Empty(t, ix.stripes, "n=%d", n)
		require.Empty(t, ix.blockStripe, "n=%d", n)
		require.Equal(t, blocksBefore, ix.blocks, "n=%d", n)
		// n writes succeeded, the next one failed, and memStore counts the
		// failed attempt too.
		require.Equal(t, writes+n+1, store.writes, "n=%d", n)

		// The legacy read path takes raw and framed blocks alike, so the
		// caller can keep using the index it was given.
		c := testCrypter()
		require.Equal(t, dataA, getFile(t, ix, store, c, "a"), "n=%d", n)
		require.Equal(t, dataB, getFile(t, ix, store, c, "b"), "n=%d", n)
	}

	// Retry on that same store: a raw/framed mix, possibly a stripe cut
	// between data and parity, plus orphan parity files from the attempt.
	store.failAfter(-1) // the fault never disarms itself
	require.NoError(t, ix.Upgrade(store, store))
	c := testCrypter()
	require.NoError(t, ix.Save(store, c))
	loaded, err := LoadIndex(store, c, cfg)
	require.NoError(t, err)
	require.Equal(t, dataA, getFile(t, loaded, store, c, "a"))
	require.Equal(t, dataB, getFile(t, loaded, store, c, "b"))
}

// TestUpgradeAcceptsAlreadyFramedBlocks models a re-run: blocks that already
// carry a valid data frame are taken as they are.
func TestUpgradeAcceptsAlreadyFramedBlocks(t *testing.T) {
	cfg := testConfig()
	data := bytes.Repeat([]byte("F"), 600)
	store, ix := upgradeLegacyStore(t, cfg, [][2][]byte{{[]byte("a"), data}})
	c := testCrypter()

	chain := wireChain(ix)
	for _, name := range []string{chain[0], chain[2]} {
		raw := append([]byte(nil), store.files[name]...)
		require.NoError(t, store.Write(name, frame(MagicData, raw)))
	}

	require.NoError(t, ix.Upgrade(store, store))
	for _, name := range chain {
		require.True(t, hasMagic(store.files[name], MagicData), "block %s should be framed", name)
	}
	require.NoError(t, ix.Save(store, c))
	loaded, err := LoadIndex(store, c, cfg)
	require.NoError(t, err)
	require.Equal(t, data, getFile(t, loaded, store, c, "a"))
	rep, err := loaded.Verify(store)
	require.NoError(t, err)
	require.False(t, rep.Damage())
}

// TestUpgradeBadHashFails refuses a block that carries the data magic but not
// a matching checksum: that frame is provably broken.
func TestUpgradeBadHashFails(t *testing.T) {
	for _, off := range []string{"hash", "body"} {
		cfg := testConfig()
		store, ix := upgradeLegacyStore(t, cfg, [][2][]byte{{[]byte("a"), bytes.Repeat([]byte("H"), 600)}})
		chain := wireChain(ix)
		name := chain[1]
		raw := append([]byte(nil), store.files[name]...)
		require.NoError(t, store.Write(name, frame(MagicData, raw)))
		if off == "hash" {
			store.corrupt(name, len(store.files[name])-1) // trailing sha256
		} else {
			store.corrupt(name, len(MagicData)+1) // inside the body
		}

		err := ix.Upgrade(store, store)
		require.Error(t, err, off)
		require.ErrorIs(t, err, ErrCorrupt, off)
		require.Contains(t, err.Error(), name, off)
		require.Equal(t, formatLegacy, ix.format, off)
		require.Empty(t, ix.stripes, off)
		require.Empty(t, ix.blockStripe, off)
	}
}

// TestUpgradeUnequalLengths refuses a stripe whose stored bodies differ in
// length: the bytes were truncated or replaced, so padding would hide damage.
func TestUpgradeUnequalLengths(t *testing.T) {
	cfg := testConfig()
	store, ix := upgradeLegacyStore(t, cfg, [][2][]byte{{[]byte("a"), bytes.Repeat([]byte("L"), 600)}})
	chain := wireChain(ix)
	name := chain[2]
	raw := append([]byte(nil), store.files[name]...)
	require.NoError(t, store.Write(name, raw[:200])) // metadata still says a full block

	err := ix.Upgrade(store, store)
	require.Error(t, err)
	require.Contains(t, err.Error(), name)
	require.Contains(t, err.Error(), "200")
	require.Contains(t, err.Error(), "272")
	require.Equal(t, formatLegacy, ix.format)
	require.Empty(t, ix.stripes)
	require.Empty(t, ix.blockStripe)
}

// TestUpgradeMissingBlockFails names the block it could not read: there is no
// parity yet to rebuild it from, and leaves the index usable.
func TestUpgradeMissingBlockFails(t *testing.T) {
	cfg := testConfig()
	dataA := bytes.Repeat([]byte("A"), 600)
	store, ix := upgradeLegacyStore(t, cfg, [][2][]byte{{[]byte("a"), dataA}, {[]byte("b"), bytes.Repeat([]byte("M"), 400)}})
	chain := wireChain(ix)
	lost := chain[len(chain)-1] // only the tail of "b" lives on it
	store.lose(lost)
	blocksBefore := cloneBlocks(ix.blocks)

	err := ix.Upgrade(store, store)
	require.Error(t, err)
	require.ErrorIs(t, err, os.ErrNotExist)
	require.Contains(t, err.Error(), lost)
	require.Equal(t, formatLegacy, ix.format)
	require.Empty(t, ix.stripes)
	require.Empty(t, ix.blockStripe)
	require.Equal(t, blocksBefore, ix.blocks)
	// Still a usable legacy index: "a" does not touch the missing block.
	require.Equal(t, dataA, getFile(t, ix, store, testCrypter(), "a"))
}

// TestUpgradeInvalidGeometry checks the config before anything is written, and
// that the check goes through dataShards(), not the raw field.
func TestUpgradeInvalidGeometry(t *testing.T) {
	cfg := testConfig()
	store, ix := upgradeLegacyStore(t, cfg, [][2][]byte{{[]byte("a"), bytes.Repeat([]byte("G"), 600)}})
	names := upgradeBlockNames(store)
	writes := store.writes

	cfg.DataShards = 300 // k+m > 256: newErasureCoder refuses it
	store.failAfter(0)   // belt and braces: nothing may be written
	err := ix.Upgrade(store, store)
	require.Error(t, err)
	require.Equal(t, formatLegacy, ix.format)
	require.Empty(t, ix.stripes)
	store.failAfter(-1)
	require.Equal(t, names, upgradeBlockNames(store))
	require.Equal(t, writes, store.writes)
	for _, name := range wireChain(ix) {
		require.False(t, hasMagic(store.files[name], MagicData))
	}

	// DataShards 0 means the default K, which is a valid geometry.
	cfg.DataShards = 0
	require.NoError(t, ix.Upgrade(store, store))
	require.Equal(t, formatRedundant, ix.format)
	require.Equal(t, cfg.dataShards(), ix.stripes[0].K)
}

// TestUpgradeThenAddFile shows an upgraded store behaves like a redundant one.
func TestUpgradeThenAddFile(t *testing.T) {
	cfg := testConfig()
	old := bytes.Repeat([]byte("O"), 600)
	store, ix := upgradeLegacyStore(t, cfg, [][2][]byte{{[]byte("old"), old}})
	c := testCrypter()
	require.NoError(t, ix.Upgrade(store, store))
	require.NoError(t, ix.Save(store, c))
	loaded, err := LoadIndex(store, c, cfg)
	require.NoError(t, err)

	fresh := bytes.Repeat([]byte("N"), 700)
	addFile(t, loaded, store, c, "new", fresh)
	require.NoError(t, loaded.Save(store, c))
	reloaded, err := LoadIndex(store, c, cfg)
	require.NoError(t, err)

	require.Equal(t, old, getFile(t, reloaded, store, c, "old"))
	require.Equal(t, fresh, getFile(t, reloaded, store, c, "new"))
	rep, err := reloaded.Verify(store)
	require.NoError(t, err)
	require.False(t, rep.Damage())

	// The new file's blocks are framed and striped with the config geometry.
	var newBlocks []string
	for _, loc := range locsOf(reloaded, "new") {
		newBlocks = append(newBlocks, loc.Block)
		require.True(t, hasMagic(store.files[loc.Block], MagicData))
	}
	si, _, inStripe := reloaded.stripeOf(newBlocks[0])
	require.True(t, inStripe)
	require.Equal(t, cfg.dataShards(), reloaded.stripes[si].K)
	require.Equal(t, cfg.ParityShards, reloaded.stripes[si].M)

	store.lose(reloaded.stripes[si].Data[0])
	require.Equal(t, fresh, getFile(t, reloaded, store, c, "new"))
}

// TestUpgradeOrphanBlocksAndCycleGuard covers the two guards of §9 step 2: a
// damaged index may contain a Next cycle and blocks that are not on the chain.
func TestUpgradeOrphanBlocksAndCycleGuard(t *testing.T) {
	cfg := testConfig()
	data := bytes.Repeat([]byte("C"), 600)
	store, ix := upgradeLegacyStore(t, cfg, [][2][]byte{{[]byte("a"), data}})
	c := testCrypter()

	chain := wireChain(ix) // wireChain itself has no cycle guard: capture first
	tail := ix.blocks[chain[len(chain)-1]]
	tail.Next = chain[0] // cycle
	ix.blocks[chain[len(chain)-1]] = tail

	orphan := "orphanblk"
	ix.blocks[orphan] = BlockMetadata{Filename: orphan, Size: int64(cfg.BlockSize), Next: ""}
	writeLegacyBlock(t, store, orphan, cfg.BlockSize, data[:cfg.BlockSize])

	require.NoError(t, ix.Upgrade(store, store))
	require.Equal(t, formatRedundant, ix.format)
	for name := range ix.blocks {
		require.True(t, hasMagic(store.files[name], MagicData), "block %s should be framed", name)
	}
	_, _, inStripe := ix.stripeOf(orphan)
	require.True(t, inStripe, "an orphan with metadata gets parity too")

	require.NoError(t, ix.Save(store, c))
	loaded, err := LoadIndex(store, c, cfg)
	require.NoError(t, err)
	require.Equal(t, data, getFile(t, loaded, store, c, "a"))
}

// TestUpgradeChainBlockMissingMetadata covers the chain name that has no
// ix.blocks entry: it is reframed so it stays readable, but never striped, and
// if its bytes are missing too the upgrade refuses naming it.
func TestUpgradeChainBlockMissingMetadata(t *testing.T) {
	cfg := testConfig()
	data := bytes.Repeat([]byte("D"), 600)
	const ghost = "ghostblock"

	link := func(ix *Index) []string {
		chain := wireChain(ix) // before the ghost link: wireChain has no guard
		next := ix.blocks[chain[len(chain)-1]]
		next.Next = ghost // no ix.blocks[ghost] entry
		ix.blocks[chain[len(chain)-1]] = next
		return chain
	}

	// Branch A: the ghost's bytes are on storage.
	store, ix := upgradeLegacyStore(t, cfg, [][2][]byte{{[]byte("a"), data}})
	c := testCrypter()
	chain := link(ix)
	writeLegacyBlock(t, store, ghost, cfg.BlockSize, data[:cfg.BlockSize])
	raw := append([]byte(nil), store.files[ghost]...)

	require.NoError(t, ix.Upgrade(store, store))
	body, err := unframe(MagicData, store.files[ghost])
	require.NoError(t, err, "the chain block must be reframed")
	require.Equal(t, raw, body)
	_, _, inStripe := ix.stripeOf(ghost)
	require.False(t, inStripe, "a block without metadata has no Size to stripe by")
	require.Equal(t, chain, ix.stripes[0].Data)

	require.NoError(t, ix.Save(store, c))
	loaded, err := LoadIndex(store, c, cfg)
	require.NoError(t, err)
	require.Equal(t, data, getFile(t, loaded, store, c, "a"))
	rep, err := loaded.Verify(store)
	require.NoError(t, err)
	require.False(t, rep.Damage(), "Verify only knows ix.blocks: %+v", rep)

	// Branch B: the bytes are missing as well, so nothing can rebuild it.
	store2, ix2 := upgradeLegacyStore(t, cfg, [][2][]byte{{[]byte("a"), data}})
	link(ix2)
	err = ix2.Upgrade(store2, store2)
	require.Error(t, err)
	require.Contains(t, err.Error(), ghost)
	require.ErrorIs(t, err, os.ErrNotExist)
	require.Equal(t, formatLegacy, ix2.format)
	require.Empty(t, ix2.stripes)
}

// writeLegacyBlock stores one full block the way the old code did: built with
// NewBlock, written raw with the exported WriteBlock.
func writeLegacyBlock(t *testing.T, store *memStore, name string, size int, data []byte) {
	t.Helper()
	block, err := NewBlock(name, int64(size))
	require.NoError(t, err)
	if _, err := block.Update(0, data); err != nil {
		require.NoError(t, err)
	}
	require.NoError(t, WriteBlock(block, testCrypter(), store))
}

// cloneBlocks copies a blocks map for an "index unchanged" comparison.
func cloneBlocks(m map[string]BlockMetadata) map[string]BlockMetadata {
	out := make(map[string]BlockMetadata, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}
