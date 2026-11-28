package enstore

// Tests for design §8: Report/Verify/Repair over stripes, unstriped blocks and
// index copies. Block and parity names are random, so every fixture addresses
// positions through ix.stripes.

import (
	"bytes"
	"errors"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fixture is a saved, reloaded store holding one file "f" of the given size.
// With testConfig (BlockSize 256, K=3, M=1) every block is 256 bytes, so
// stripe i covers blocks 3i..3i+2 across file boundaries.
type fixture struct {
	ix    *Index
	store *memStore
	c     *AESCrypter
	cfg   *Config
	data  []byte
}

func cleanFixture(t *testing.T, size int) *fixture {
	t.Helper()
	return cleanFixtureCfg(t, testConfig(), size)
}

func cleanFixtureCfg(t *testing.T, cfg *Config, size int) *fixture {
	t.Helper()
	store, c := newMemStore(), testCrypter()
	data := make([]byte, size)
	for i := range data {
		data[i] = byte(i*11 + 3)
	}

	ix := NewIndex(cfg)
	addFile(t, ix, store, c, "f", data)
	require.NoError(t, ix.Save(store, c))

	loaded, err := LoadIndex(store, c, cfg)
	require.NoError(t, err)
	return &fixture{ix: loaded, store: store, c: c, cfg: cfg, data: data}
}

// stripeNames returns the data block names of stripe si, then its parity names.
func stripeNames(ix *Index, si int) (data, parity []string) {
	return append([]string(nil), ix.stripes[si].Data...), append([]string(nil), ix.stripes[si].Parity...)
}

func damagedNames(rep *Report, kind string) []string {
	var out []string
	for _, d := range rep.Damaged {
		if d.Kind == kind {
			out = append(out, d.Name)
		}
	}
	return out
}

func TestVerifyCleanStore(t *testing.T) {
	f := cleanFixture(t, 1024) // 4 blocks: stripe 0 = b0,b1,b2; stripe 1 = b3

	rep, err := f.ix.Verify(f.store)
	require.NoError(t, err)
	assert.False(t, rep.Damage(), "clean store reports no damage: %+v", rep)
	assert.Empty(t, rep.Damaged)
	assert.Empty(t, rep.StaleParity)
	assert.Empty(t, rep.Unrecoverable)
	assert.Empty(t, rep.Unprotected)
	assert.Empty(t, rep.AffectedFiles)
	assert.False(t, rep.IndexLegacy)

	// the fixture's stripe layout, and BlocksChecked = K+M per written stripe
	require.Len(t, f.ix.stripes, 2)
	assert.Equal(t, 3, len(f.ix.stripes[0].Data))
	assert.Equal(t, 1, len(f.ix.stripes[1].Data))
	assert.Equal(t, 2*(f.cfg.DataShards+f.cfg.ParityShards), rep.BlocksChecked,
		"every stripe position counts, including the zero positions past Data")

	// Verify is read-only
	before := f.store.writes
	rep, err = f.ix.Verify(f.store)
	require.NoError(t, err)
	assert.False(t, rep.Damage())
	assert.Equal(t, before, f.store.writes, "Verify must not write")

	t.Run("repair right after Save", func(t *testing.T) {
		// the in-memory index, not the reloaded one: Save refreshed goodRaw
		store, c, cfg := newMemStore(), testCrypter(), testConfig()
		ix := NewIndex(cfg)
		addFile(t, ix, store, c, "f", bytes.Repeat([]byte("f"), 600))
		require.NoError(t, ix.Save(store, c))

		writes := store.writes
		rep, err := ix.Repair(store, store)
		require.NoError(t, err)
		assert.False(t, rep.Damage(), "%+v", rep)
		assert.Empty(t, rep.Rebuilt)
		assert.Equal(t, writes, store.writes, "a clean store needs no writes")
	})
}

func TestVerifyDataDamage(t *testing.T) {
	f := cleanFixture(t, 1024)
	require.Len(t, f.ix.stripes, 2)

	// one fault per stripe: two positions in one stripe are d=2 > M=1, which
	// is the Unrecoverable case of TestVerifyUnrecoverable.
	lost := f.ix.stripes[0].Data[0]
	broken := f.ix.stripes[1].Data[0]
	f.store.lose(lost)             // missing block
	breakShard(t, f.store, broken) // corrupt frame

	rep, err := f.ix.Verify(f.store)
	require.NoError(t, err)
	assert.True(t, rep.Damage())
	require.Len(t, rep.Damaged, 2)
	assert.ElementsMatch(t, []string{lost, broken}, damagedNames(rep, damageData))
	assert.Empty(t, damagedNames(rep, damageParity))
	assert.Empty(t, rep.Unrecoverable, "one loss per stripe is recoverable")
	assert.Empty(t, rep.StaleParity)

	byName := make(map[string]Damage)
	for _, d := range rep.Damaged {
		byName[d.Name] = d
	}
	assert.True(t, errors.Is(byName[lost].Err, os.ErrNotExist), "missing block: %v", byName[lost].Err)
	assert.True(t, errors.Is(byName[broken].Err, ErrCorrupt), "corrupt block: %v", byName[broken].Err)
}

func TestRepairDataAndParity(t *testing.T) {
	f := cleanFixture(t, 1600) // 7 blocks: 3 stripes
	require.Len(t, f.ix.stripes, 3)

	// one fault per stripe, mixing data and parity
	lostData := f.ix.stripes[0].Data[0]
	brokenData := f.ix.stripes[1].Data[1]
	brokenParity := f.ix.stripes[2].Parity[0]
	faulty := []string{lostData, brokenData, brokenParity}
	orig := make(map[string][]byte, len(faulty))
	for _, name := range faulty {
		orig[name] = append([]byte(nil), f.store.files[name]...)
	}
	f.store.lose(lostData)
	breakShard(t, f.store, brokenData)
	breakShard(t, f.store, brokenParity)

	rep, err := f.ix.Verify(f.store)
	require.NoError(t, err)
	require.Len(t, rep.Damaged, 3)
	assert.ElementsMatch(t, []string{lostData, brokenData}, damagedNames(rep, damageData))
	assert.ElementsMatch(t, []string{brokenParity}, damagedNames(rep, damageParity))
	assert.Empty(t, rep.Unrecoverable)
	assert.Empty(t, rep.StaleParity)

	rep, err = f.ix.Repair(f.store, f.store)
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{lostData, brokenData, brokenParity}, rep.Rebuilt)
	for _, name := range faulty {
		assert.Equal(t, orig[name], f.store.files[name], "rebuilt %s is byte-identical to the original frame", name)
	}

	// clean afterwards, and the file still reads back
	fresh, err := LoadIndex(f.store, f.c, f.cfg)
	require.NoError(t, err)
	rep, err = fresh.Verify(f.store)
	require.NoError(t, err)
	assert.False(t, rep.Damage(), "%+v", rep)
	assert.Equal(t, f.data, getFile(t, fresh, f.store, f.c, "f"))
}

func TestVerifyIndexCopyDamage(t *testing.T) {
	// stale needs a second Save, so the cases build their own fixture.
	type inject func(t *testing.T, f *fixture, name string)

	cases := []struct {
		name    string
		copy    int
		inject  inject
		wantErr func(t *testing.T, err error)
	}{
		{"missing", 1, func(t *testing.T, f *fixture, name string) { f.store.lose(name) },
			func(t *testing.T, err error) { assert.True(t, errors.Is(err, os.ErrNotExist), "got %v", err) }},
		{"corrupt", 2, func(t *testing.T, f *fixture, name string) { f.store.corrupt(name, len(MagicIndex)+1) },
			func(t *testing.T, err error) { assert.True(t, errors.Is(err, ErrCorrupt), "got %v", err) }},
		{"stale generation", 0, nil, // set up below: a valid frame at generation 1
			func(t *testing.T, err error) { assert.Contains(t, err.Error(), "generation") }},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := cleanFixture(t, 1024)
			name := indexCopyName(f.cfg.IndexFile, tc.copy)

			if tc.inject != nil {
				tc.inject(t, f, name)
			} else {
				// snapshot generation 1, save generation 2, restore one stale copy
				old := append([]byte(nil), f.store.files[name]...)
				addFile(t, f.ix, f.store, f.c, "g", bytes.Repeat([]byte("g"), 300))
				require.NoError(t, f.ix.Save(f.store, f.c))
				f.store.files[name] = old
				loaded, err := LoadIndex(f.store, f.c, f.cfg)
				require.NoError(t, err)
				f.ix = loaded
				require.Equal(t, uint64(2), f.ix.generation)
			}

			rep, err := f.ix.Verify(f.store)
			require.NoError(t, err)
			require.Len(t, rep.Damaged, 1, "one damaged copy: %+v", rep.Damaged)
			assert.Equal(t, damageIndex, rep.Damaged[0].Kind)
			assert.Equal(t, name, rep.Damaged[0].Name)
			tc.wantErr(t, rep.Damaged[0].Err)
			assert.True(t, rep.Damage())

			writes := f.store.writes
			good := append([]byte(nil), f.ix.goodRaw...)
			gen := f.ix.generation
			rep, err = f.ix.Repair(f.store, f.store)
			require.NoError(t, err)
			assert.Equal(t, []string{name}, rep.Rebuilt)
			assert.Equal(t, writes+1, f.store.writes, "exactly the damaged copy is rewritten")
			assert.Equal(t, f.ix.goodRaw, f.store.files[name], "restored with the newest frame, same generation")
			assert.Equal(t, good, f.ix.goodRaw, "Repair must not mutate the in-memory index frame")
			assert.Equal(t, gen, f.ix.generation, "Repair must not bump the generation")
			storedGen, _, err := unframeIndex(f.store.files[name])
			require.NoError(t, err)
			assert.Equal(t, gen, storedGen, "the restored copy is the pre-repair generation")

			fresh, err := LoadIndex(f.store, f.c, f.cfg)
			require.NoError(t, err)
			rep, err = fresh.Verify(f.store)
			require.NoError(t, err)
			assert.False(t, rep.Damage(), "%+v", rep)
			assert.Equal(t, f.data, getFile(t, fresh, f.store, f.c, "f"))
		})
	}

	t.Run("extras beyond the configured range are ignored", func(t *testing.T) {
		// Copies left by a higher earlier IndexCopies are stale by definition
		// but are never reported or refreshed (design §3).
		f := cleanFixture(t, 1024)
		extra := indexCopyName(f.cfg.IndexFile, f.cfg.IndexCopies)
		require.NoError(t, f.store.Write(extra, frameIndex(f.ix.generation-1, bytes.Repeat([]byte("x"), 32))))

		rep, err := f.ix.Verify(f.store)
		require.NoError(t, err)
		assert.False(t, rep.Damage(), "an out-of-range copy is not damage: %+v", rep)

		writes := f.store.writes
		_, err = f.ix.Repair(f.store, f.store)
		require.NoError(t, err)
		assert.Equal(t, writes, f.store.writes, "an out-of-range copy is not written")
	})
}

// tamperParity rewrites stripe si's parity from Encode of its stored data
// bodies, with one byte flipped: a valid frame covering the wrong bytes.
func tamperParity(t *testing.T, ix *Index, si int, store *memStore) string {
	t.Helper()
	st := &ix.stripes[si]
	data := make([][]byte, st.K)
	for i := range data {
		if i >= len(st.Data) {
			data[i] = make([]byte, int(st.ShardLen))
			continue
		}
		body, err := readShard(st.Data[i], MagicData, store)
		require.NoError(t, err)
		data[i] = body
	}
	coder, err := ix.coder(st.K, st.M)
	require.NoError(t, err)
	want, err := coder.Encode(data)
	require.NoError(t, err)
	want[0][0] ^= 0xff
	require.NoError(t, store.Write(st.Parity[0], frame(MagicParity, want[0])))
	return st.Parity[0]
}

func TestRepairStaleParity(t *testing.T) {
	f := cleanFixture(t, 1024)
	parity := tamperParity(t, f.ix, 0, f.store)

	rep, err := f.ix.Verify(f.store)
	require.NoError(t, err)
	assert.Equal(t, []int{0}, rep.StaleParity)
	assert.Empty(t, rep.Damaged, "stale parity is not damage")
	assert.Empty(t, rep.Unrecoverable)
	assert.True(t, rep.Damage(), "stale parity alone counts as damage")

	rep, err = f.ix.Repair(f.store, f.store)
	require.NoError(t, err)
	assert.Equal(t, []string{parity}, rep.Rebuilt)

	fresh, err := LoadIndex(f.store, f.c, f.cfg)
	require.NoError(t, err)
	rep, err = fresh.Verify(f.store)
	require.NoError(t, err)
	assert.False(t, rep.Damage(), "%+v", rep)
	assert.Equal(t, f.data, getFile(t, fresh, f.store, f.c, "f"))
}

func TestVerifyUnrecoverable(t *testing.T) {
	f := cleanFixture(t, 1024) // one file, 4 blocks, healthy copies, no stale stripe
	data, _ := stripeNames(f.ix, 0)
	require.Greater(t, len(data), 1)

	// two losses in a stripe with M=1
	f.store.lose(data[0])
	f.store.lose(data[1])

	rep, err := f.ix.Verify(f.store)
	require.NoError(t, err)
	assert.True(t, rep.Damage())
	assert.ElementsMatch(t, []string{data[0], data[1]}, damagedNames(rep, damageData))
	assert.ElementsMatch(t, []string{data[0], data[1]}, rep.Unrecoverable)
	assert.Empty(t, rep.StaleParity)
	assert.Equal(t, []string{"f"}, rep.AffectedFiles)

	// AffectedFiles really comes from the file's block locations
	require.NotEmpty(t, locsOf(f.ix, "f"))
	found := false
	for _, loc := range locsOf(f.ix, "f") {
		if loc.Block == data[0] || loc.Block == data[1] {
			found = true
		}
	}
	require.True(t, found, "the file must actually sit on the lost blocks")

	writes := f.store.writes
	rep, err = f.ix.Repair(f.store, f.store)
	require.NoError(t, err, "unrecoverable damage is not an error")
	assert.Empty(t, rep.Rebuilt)
	assert.Equal(t, writes, f.store.writes, "Repair writes nothing it cannot rebuild")
}

func TestVerifyUnprotectedLegacy(t *testing.T) {
	cfg, c := testConfig(), testCrypter()
	store := newMemStore()

	// a legacy store: raw ciphertext blocks, one unfussed index file
	blocks := []string{"blk-a", "blk-b", "blk-c"}
	writeLegacyIndex(t, store, c, cfg, indexJson{
		Files: []FileMetadata{{Filename: "old", Size: 30}},
		Blocks: map[string]BlockMetadata{
			"blk-a": {Filename: "blk-a", Size: 256, Next: "blk-b"},
			"blk-b": {Filename: "blk-b", Size: 256, Next: "blk-c"},
			"blk-c": {Filename: "blk-c", Size: 256},
		},
		StartBlock: "blk-a",
	})
	for _, name := range blocks {
		enc, err := c.Encrypt(bytes.Repeat([]byte("x"), 256))
		require.NoError(t, err)
		require.NoError(t, store.Write(name, enc))
	}

	ix, err := LoadIndex(store, c, cfg)
	require.NoError(t, err)
	require.True(t, ix.legacyIndex)

	rep, err := ix.Verify(store)
	require.NoError(t, err)
	assert.True(t, rep.IndexLegacy)
	assert.ElementsMatch(t, blocks, rep.Unprotected)
	assert.Zero(t, rep.BlocksChecked, "legacy blocks carry no checksum, so they are not read")
	assert.Empty(t, rep.Damaged)
	assert.Empty(t, rep.Unrecoverable)
	assert.False(t, rep.Damage(), "Unprotected and IndexLegacy are advice")

	writes := store.writes
	rep, err = ix.Repair(store, store)
	require.NoError(t, err)
	assert.Empty(t, rep.Rebuilt)
	assert.Equal(t, writes, store.writes, "a legacy index has nothing to rewrite")
}

func TestVerifyUnprotectedNoParity(t *testing.T) {
	cfg := testConfig()
	cfg.ParityShards = 0 // framed blocks, no stripes
	f := cleanFixtureCfg(t, cfg, 512)
	require.Empty(t, f.ix.stripes)

	rep, err := f.ix.Verify(f.store)
	require.NoError(t, err)
	require.Len(t, rep.Unprotected, 2)
	assert.Equal(t, 2, rep.BlocksChecked, "unstriped framed blocks are checked")
	assert.Empty(t, rep.Damaged)
	assert.False(t, rep.Damage())

	// Unprotected lists the chain in order; drop its first block
	writes := f.store.writes
	lost := rep.Unprotected[0]
	f.store.lose(rep.Unprotected[0])
	rep, err = f.ix.Verify(f.store)
	require.NoError(t, err)
	assert.Equal(t, []string{lost}, damagedNames(rep, damageData))
	assert.Equal(t, []string{lost}, rep.Unrecoverable)
	assert.True(t, rep.Damage())
	assert.Equal(t, []string{"f"}, rep.AffectedFiles, "an unstriped block's file is named too")

	rep, err = f.ix.Repair(f.store, f.store)
	require.NoError(t, err)
	assert.Empty(t, rep.Rebuilt, "an unstriped block has no redundancy")
	assert.Equal(t, writes, f.store.writes, "nothing is written for it")
}

func TestVerifyConfigChange(t *testing.T) {
	f := cleanFixture(t, 1024)

	// reload with a different geometry: the stripes keep their own K and M
	other := testConfig()
	other.DataShards = 2
	other.ParityShards = 3
	ix, err := LoadIndex(f.store, f.c, other)
	require.NoError(t, err)

	rep, err := ix.Verify(f.store)
	require.NoError(t, err)
	assert.False(t, rep.Damage(), "a config change must not invent damage: %+v", rep)
	require.Len(t, ix.stripes, 2)
	assert.Equal(t, 3, ix.stripes[0].K)
	assert.Equal(t, 1, ix.stripes[0].M)

	// still repairable per the stripe's own M
	broken := ix.stripes[0].Data[0]
	breakShard(t, f.store, broken)
	rep, err = ix.Verify(f.store)
	require.NoError(t, err)
	assert.Equal(t, []string{broken}, damagedNames(rep, damageData))
	assert.Empty(t, rep.Unrecoverable)

	rep, err = ix.Repair(f.store, f.store)
	require.NoError(t, err)
	assert.Equal(t, []string{broken}, rep.Rebuilt)

	fresh, err := LoadIndex(f.store, f.c, other)
	require.NoError(t, err)
	rep, err = fresh.Verify(f.store)
	require.NoError(t, err)
	assert.False(t, rep.Damage(), "%+v", rep)
	assert.Equal(t, f.data, getFile(t, fresh, f.store, f.c, "f"))
}

func TestRepairWriteFailure(t *testing.T) {
	f := cleanFixture(t, 1024)
	lost := f.ix.stripes[0].Data[0]
	f.store.lose(lost)
	f.store.failWrites[lost] = true // the repair write cannot land

	writes := f.store.writes
	rep, err := f.ix.Repair(f.store, f.store)
	require.Error(t, err, "a failed write is an error, not damage")
	assert.Contains(t, err.Error(), lost)
	require.NotNil(t, rep)
	assert.Equal(t, []string{lost}, damagedNames(rep, damageData), "the fault stays reported")
	assert.NotContains(t, rep.Rebuilt, lost)
	assert.Greater(t, f.store.writes, writes, "the write was attempted")

	// with the store healthy again, the same repair succeeds
	f.store.failWrites = map[string]bool{}
	rep, err = f.ix.Repair(f.store, f.store)
	require.NoError(t, err)
	assert.Equal(t, []string{lost}, rep.Rebuilt)
}
