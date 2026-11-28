package enstore

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// chainBlocks creates n blocks along the Next chain starting from prev
// ("" for the first) and returns them.
func chainBlocks(t *testing.T, ix *Index, prev string, n int) []*BlockMetadata {
	t.Helper()
	blocks := make([]*BlockMetadata, 0, n)
	for i := 0; i < n; i++ {
		b, isNew := ix.nextBlock(prev)
		require.True(t, isNew, "nextBlock should create a new block")
		blocks = append(blocks, b)
		prev = b.Filename
	}
	return blocks
}

// TestStripesFillToKThenNewStripe: blocks fill a stripe up to its K, then a
// new stripe starts.
func TestStripesFillToKThenNewStripe(t *testing.T) {
	cfg, ix := testConfig(), NewIndex(testConfig())
	require.Equal(t, formatRedundant, ix.format)
	blocks := chainBlocks(t, ix, "", 5) // K=3, M=1

	require.Len(t, ix.stripes, 2)
	assert.Equal(t, []string{blocks[0].Filename, blocks[1].Filename, blocks[2].Filename}, ix.stripes[0].Data)
	assert.Equal(t, []string{blocks[3].Filename, blocks[4].Filename}, ix.stripes[1].Data)
	for _, s := range ix.stripes {
		assert.Len(t, s.Parity, 1)
		assert.Equal(t, 3, s.K)
		assert.Equal(t, 1, s.M)
		assert.Equal(t, int64(cfg.BlockSize), s.Size)
		assert.Equal(t, int64(0), s.ShardLen, "nothing written yet")
	}

	want := []stripeRef{{0, 0}, {0, 1}, {0, 2}, {1, 0}, {1, 1}}
	for i, b := range blocks {
		si, pos, ok := ix.stripeOf(b.Filename)
		require.True(t, ok, b.Filename)
		assert.Equal(t, want[i], stripeRef{si, pos})
	}
}

// TestStripesPersistAcrossSaveLoad: Format and Stripes survive Save/Load.
func TestStripesPersistAcrossSaveLoad(t *testing.T) {
	store, c, cfg := newMemStore(), testCrypter(), testConfig()
	ix := NewIndex(cfg)
	blocks := chainBlocks(t, ix, "", 4) // K=3: stripe 0 full, stripe 1 has 1
	require.NoError(t, ix.Save(store, c))

	loaded, err := LoadIndex(store, c, cfg)
	require.NoError(t, err)
	assert.Equal(t, formatRedundant, loaded.format)
	assert.Equal(t, ix.stripes, loaded.stripes) // deep-equal, parity names included
	for _, b := range blocks {
		si0, pos0, _ := ix.stripeOf(b.Filename)
		si, pos, ok := loaded.stripeOf(b.Filename)
		require.True(t, ok)
		assert.Equal(t, si, si0)
		assert.Equal(t, pos, pos0)
	}

	// the saved JSON really carries the format: decrypt a copy of the body,
	// since AESCrypter.Decrypt mutates its input (crypt.go:75).
	_, body, err := unframeIndex(store.files[cfg.IndexFile])
	require.NoError(t, err)
	dec, err := c.Decrypt(append([]byte(nil), body...))
	require.NoError(t, err)
	assert.Contains(t, string(dec), `"Format":1`)
}

// legacyDoc is the pre-redundancy index JSON: no Format, no Stripes.
type legacyDoc struct {
	Files      []FileMetadata
	Blocks     map[string]BlockMetadata
	StartBlock string
}

// writeLegacyDoc stores an old-shape JSON document, encrypted and unframed,
// at cfg.IndexFile.
func writeLegacyDoc(t *testing.T, store *memStore, c *AESCrypter, cfg *Config) {
	t.Helper()
	body, err := json.Marshal(legacyDoc{
		Files:  []FileMetadata{{Filename: "old", Size: 3}},
		Blocks: map[string]BlockMetadata{"blk": {Filename: "blk", Size: 256}},
	})
	require.NoError(t, err)
	enc, err := c.Encrypt(body)
	require.NoError(t, err)
	require.NoError(t, store.Write(cfg.IndexFile, enc))
}

// TestStripesLegacyJSONLoadsAsLegacy: JSON without Format/Stripes loads as
// formatLegacy with no stripes.
func TestStripesLegacyJSONLoadsAsLegacy(t *testing.T) {
	store, c, cfg := newMemStore(), testCrypter(), testConfig()
	writeLegacyDoc(t, store, c, cfg)

	ix, err := LoadIndex(store, c, cfg)
	require.NoError(t, err)
	assert.Equal(t, formatLegacy, ix.format)
	assert.Empty(t, ix.stripes)
	_, _, ok := ix.stripeOf("blk")
	assert.False(t, ok)
}

// TestStripesNoneWhenParityZeroOrLegacy: no stripes when ParityShards is 0
// or the store is legacy, even if the config asks for parity.
func TestStripesNoneWhenParityZeroOrLegacy(t *testing.T) {
	t.Run("parity zero", func(t *testing.T) {
		cfg := testConfig()
		cfg.ParityShards = 0
		ix := NewIndex(cfg)
		blocks := chainBlocks(t, ix, "", 3)
		assert.Empty(t, ix.stripes)
		_, _, ok := ix.stripeOf(blocks[0].Filename)
		assert.False(t, ok)
	})

	t.Run("legacy store", func(t *testing.T) {
		store, c, cfg := newMemStore(), testCrypter(), testConfig()
		writeLegacyDoc(t, store, c, cfg)
		ix, err := LoadIndex(store, c, cfg)
		require.NoError(t, err)
		b, _ := ix.nextBlock("blk") // extends the existing block's chain
		require.NotNil(t, b)
		assert.Empty(t, ix.stripes, "legacy format must not create stripes")
		_, _, ok := ix.stripeOf(b.Filename)
		assert.False(t, ok)
	})
}

// TestStripesDifferentSizesNeverShare: a size change always starts a new
// stripe.
func TestStripesDifferentSizesNeverShare(t *testing.T) {
	cfg := testConfig()
	ix := NewIndex(cfg)
	ix.assignStripe("a", 100)
	ix.assignStripe("b", 100)
	require.Len(t, ix.stripes, 1)
	ix.assignStripe("c", 200)
	require.Len(t, ix.stripes, 2)
	assert.Equal(t, int64(200), ix.stripes[1].Size)
	assert.Equal(t, cfg.dataShards(), ix.stripes[1].K)
	si, pos, ok := ix.stripeOf("c")
	require.True(t, ok)
	assert.Equal(t, stripeRef{si, pos}, stripeRef{1, 0})

	// the same through nextBlock after a BlockSize change
	blocks := chainBlocks(t, ix, "", 1) // new size, so a third stripe
	require.Len(t, ix.stripes, 3)
	assert.Equal(t, int64(cfg.BlockSize), ix.stripes[2].Size)
	assert.Equal(t, []string{blocks[0].Filename}, ix.stripes[2].Data)
}

// TestStripesParityNamesUnique: parity names are distinct from each other
// and from data names, and never indexed or chained.
func TestStripesParityNamesUnique(t *testing.T) {
	ix := NewIndex(testConfig())
	cfg := ix.config
	chainBlocks(t, ix, "", 2*cfg.dataShards()+1) // at least 3 stripes
	require.GreaterOrEqual(t, len(ix.stripes), 3)

	seen := map[string]bool{}
	data := map[string]bool{}
	for _, b := range ix.blocks {
		data[b.Filename] = true
	}
	for _, s := range ix.stripes {
		assert.Len(t, s.Parity, s.M)
		for _, name := range s.Parity {
			assert.False(t, seen[name], "parity name reused: %s", name)
			seen[name] = true
			assert.False(t, data[name], "parity name is also a data block: %s", name)
			_, indexed := ix.blocks[name]
			assert.False(t, indexed, "parity block must not be in ix.blocks")
		}
		for _, name := range s.Data {
			data[name] = true
		}
	}
	for _, b := range ix.blocks {
		assert.False(t, seen[b.Next], "parity name in the Next chain: %s", b.Next)
	}
}

// TestStripesConfigChangeKeepsGeometry: old stripes keep their own K/M; new
// blocks still fill the last stripe; a new stripe uses the new config.
func TestStripesConfigChangeKeepsGeometry(t *testing.T) {
	cfg := testConfig() // K=3, M=1
	ix := NewIndex(cfg)
	chainBlocks(t, ix, "", 4) // stripe 0 full, stripe 1 at position 0
	require.Len(t, ix.stripes, 2)

	cfg.DataShards = 2
	cfg.ParityShards = 2
	blocks := chainBlocks(t, ix, "", 2) // fill stripe 1 at its own K=3
	require.Len(t, ix.stripes, 2)
	assert.Equal(t, []string{blocks[0].Filename}, ix.stripes[1].Data[1:2])
	assert.Equal(t, []string{blocks[1].Filename}, ix.stripes[1].Data[2:])

	blocks = chainBlocks(t, ix, "", 1) // stripe 1 full: new stripe, new geometry
	require.Len(t, ix.stripes, 3)
	assert.Equal(t, 2, ix.stripes[2].K)
	assert.Equal(t, 2, ix.stripes[2].M)
	assert.Equal(t, []string{blocks[0].Filename}, ix.stripes[2].Data)

	store, c := newMemStore(), testCrypter()
	require.NoError(t, ix.Save(store, c))
	loaded, err := LoadIndex(store, c, cfg)
	require.NoError(t, err)
	require.Len(t, loaded.stripes, 3)
	assert.Equal(t, 3, loaded.stripes[0].K)
	assert.Equal(t, 1, loaded.stripes[0].M)
	assert.Equal(t, 3, loaded.stripes[1].K)
	assert.Equal(t, 1, loaded.stripes[1].M)
	assert.Equal(t, 2, loaded.stripes[2].K)
	assert.Equal(t, 2, loaded.stripes[2].M)
}
