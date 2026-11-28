package enstore

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// savedIndex is a new index holding one file "a", saved once (generation 1).
func savedIndex(t *testing.T, store *memStore, c *AESCrypter, cfg *Config) *Index {
	t.Helper()
	ix := NewIndex(cfg)
	addFile(t, ix, store, c, "a", bytes.Repeat([]byte("a"), 40))
	require.NoError(t, ix.Save(store, c))
	return ix
}

// copyNames returns the index copy names of cfg in order.
func copyNames(cfg *Config) []string {
	names := make([]string, 0, cfg.indexCopies())
	for i := 0; i < cfg.indexCopies(); i++ {
		names = append(names, indexCopyName(cfg.IndexFile, i))
	}
	return names
}

// writeLegacyIndex stores an old-style single-file index: Encrypt(JSON) at
// cfg.IndexFile, framed or copied elsewhere by no one.
func writeLegacyIndex(t *testing.T, store *memStore, c *AESCrypter, cfg *Config, doc indexJson) {
	t.Helper()
	body, err := json.Marshal(doc)
	require.NoError(t, err)
	enc, err := c.Encrypt(body)
	require.NoError(t, err)
	require.NoError(t, store.Write(cfg.IndexFile, enc))
}

func TestIndexCopiesRoundTrip(t *testing.T) {
	store, c, cfg := newMemStore(), testCrypter(), testConfig()
	// NewIndex saves nothing besides savedIndex's Save.
	savedIndex(t, store, c, cfg)

	for _, name := range copyNames(cfg) {
		require.True(t, store.Exists(name), "copy %s missing", name)
		gen, _, err := unframeIndex(store.files[name])
		require.NoError(t, err, "copy %s is not a valid frame", name)
		assert.Equal(t, uint64(1), gen, "copy %s generation", name)
	}
	// no copies beyond the configured range
	assert.False(t, store.Exists(indexCopyName(cfg.IndexFile, cfg.indexCopies())))

	loaded, err := LoadIndex(store, c, cfg)
	require.NoError(t, err)
	require.Len(t, loaded.ListFiles(), 1)
	assert.Equal(t, "a", loaded.ListFiles()[0].Filename)
	assert.Equal(t, bytes.Repeat([]byte("a"), 40), getFile(t, loaded, store, c, "a"))
}

func TestIndexCopiesSurviveLoss(t *testing.T) {
	names := []string{"index", "index.1", "index.2"}
	for _, fault := range []string{"lose", "corrupt"} {
		for _, name := range names {
			t.Run(fmt.Sprintf("%s/%s", fault, name), func(t *testing.T) {
				store, c, cfg := newMemStore(), testCrypter(), testConfig()
				savedIndex(t, store, c, cfg)
				if fault == "lose" {
					store.lose(name)
				} else {
					store.corrupt(name, 0)
				}
				loaded, err := LoadIndex(store, c, cfg)
				require.NoError(t, err)
				assert.Equal(t, bytes.Repeat([]byte("a"), 40), getFile(t, loaded, store, c, "a"))
			})
		}
	}
}

func TestIndexCopiesStaleGeneration(t *testing.T) {
	store, c, cfg := newMemStore(), testCrypter(), testConfig()
	ix := savedIndex(t, store, c, cfg)

	// snapshot the generation-1 bytes, then save a generation-2 index
	v1 := make(map[string][]byte)
	for _, name := range copyNames(cfg) {
		v1[name] = append([]byte(nil), store.files[name]...)
	}
	addFile(t, ix, store, c, "b", bytes.Repeat([]byte("b"), 20))
	require.NoError(t, ix.Save(store, c))

	// a stale copy restored onto one name is ignored: newest generation wins
	store.files["index.2"] = v1["index"]
	loaded, err := LoadIndex(store, c, cfg)
	require.NoError(t, err)
	assert.Len(t, loaded.ListFiles(), 2)
	assert.Equal(t, uint64(2), loaded.generation)

	// but a stale copy is used when every newer copy is missing
	store.lose("index")
	store.lose("index.1")
	loaded, err = LoadIndex(store, c, cfg)
	require.NoError(t, err)
	assert.Len(t, loaded.ListFiles(), 1)
	assert.Equal(t, uint64(1), loaded.generation)
}

func TestIndexCopiesAllCorrupt(t *testing.T) {
	store, c, cfg := newMemStore(), testCrypter(), testConfig()
	savedIndex(t, store, c, cfg)
	for _, name := range copyNames(cfg) {
		store.corrupt(name, 0)
	}
	_, err := LoadIndex(store, c, cfg)
	assert.True(t, errors.Is(err, ErrCorrupt), "got %v", err)
}

func TestIndexCopiesLegacyLoadThenSave(t *testing.T) {
	store, c, cfg := newMemStore(), testCrypter(), testConfig()
	writeLegacyIndex(t, store, c, cfg, indexJson{
		Files:      []FileMetadata{{Filename: "old", Size: 3}},
		Blocks:     map[string]BlockMetadata{"blk": {Filename: "blk", Size: 256}},
		StartBlock: "blk",
	})

	ix, err := LoadIndex(store, c, cfg)
	require.NoError(t, err)
	require.Len(t, ix.ListFiles(), 1)
	assert.True(t, ix.legacyIndex)
	assert.Nil(t, ix.goodRaw)
	assert.Equal(t, uint64(0), ix.generation)

	require.NoError(t, ix.Save(store, c))
	for _, name := range copyNames(cfg) {
		gen, _, err := unframeIndex(store.files[name])
		require.NoError(t, err, "copy %s not framed after Save", name)
		assert.Equal(t, uint64(1), gen)
	}

	loaded, err := LoadIndex(store, c, cfg)
	require.NoError(t, err)
	assert.False(t, loaded.legacyIndex)
	assert.Len(t, loaded.ListFiles(), 1)
}

func TestIndexCopiesDegradedSave(t *testing.T) {
	store, c, cfg := newMemStore(), testCrypter(), testConfig()
	ix := NewIndex(cfg)
	addFile(t, ix, store, c, "a", bytes.Repeat([]byte("a"), 40))

	store.failWrites["index.1"] = true
	err := ix.Save(store, c)
	require.Error(t, err)
	assert.True(t, errors.Is(err, ErrIndexDegraded), "got %v", err)
	assert.False(t, store.Exists("index.1"))

	// the two surviving copies carry the new index
	loaded, err := LoadIndex(store, c, cfg)
	require.NoError(t, err)
	assert.Len(t, loaded.ListFiles(), 1)
	assert.Equal(t, uint64(1), loaded.generation)
}

func TestIndexCopiesSaveAllFailKeepsGeneration(t *testing.T) {
	store, c, cfg := newMemStore(), testCrypter(), testConfig()
	ix := savedIndex(t, store, c, cfg) // generation 1
	before := append([]byte(nil), ix.goodRaw...)
	stored := make(map[string][]byte)
	for _, name := range copyNames(cfg) {
		stored[name] = append([]byte(nil), store.files[name]...)
	}

	store.failAfter(0) // dead store
	err := ix.Save(store, c)
	require.Error(t, err)
	assert.False(t, errors.Is(err, ErrIndexDegraded), "zero successes must not report degraded")
	assert.Equal(t, uint64(1), ix.generation, "generation must be restored")
	assert.True(t, bytes.Equal(before, ix.goodRaw), "goodRaw must be kept")
	for _, name := range copyNames(cfg) {
		assert.Equal(t, stored[name], store.files[name], "stored %s changed", name)
	}

	// allow three more writes: the next Save succeeds at generation 2
	store.failAfter(3)
	require.NoError(t, ix.Save(store, c))
	gen, _, err := unframeIndex(ix.goodRaw)
	require.NoError(t, err)
	assert.Equal(t, uint64(2), gen)
}

func TestIndexCopiesWrongKey(t *testing.T) {
	store, c, cfg := newMemStore(), testCrypter(), testConfig()
	savedIndex(t, store, c, cfg)

	other, err := NewAESCrypter([]byte("fedcba9876543210"))
	require.NoError(t, err)
	_, err = LoadIndex(store, other, cfg)
	assert.Error(t, err, "a wrong key must not load")
}

func TestIndexCopiesGoodRawNeverMutated(t *testing.T) {
	store, c, cfg := newMemStore(), testCrypter(), testConfig()
	savedIndex(t, store, c, cfg)

	checkGoodRaw := func(ix *Index, msg string) {
		stored, err := store.Read(indexCopyName(cfg.IndexFile, 0))
		require.NoError(t, err)
		assert.Equal(t, stored, ix.goodRaw, "%s: goodRaw must equal the stored frame", msg)
		// a mutated body would break the frame hash
		gen, body, err := unframeIndex(ix.goodRaw)
		require.NoError(t, err, "%s: goodRaw must still unframe", msg)
		storedGen, storedBody, err := unframeIndex(stored)
		require.NoError(t, err)
		assert.Equal(t, storedGen, gen)
		assert.Equal(t, storedBody, body)
	}

	ix, err := LoadIndex(store, c, cfg)
	require.NoError(t, err)
	checkGoodRaw(ix, "after LoadIndex")

	// loading must have decrypted a copy, not goodRaw itself
	assert.Equal(t, bytes.Repeat([]byte("a"), 40), getFile(t, ix, store, c, "a"))

	addFile(t, ix, store, c, "b", bytes.Repeat([]byte("b"), 20))
	require.NoError(t, ix.Save(store, c))
	checkGoodRaw(ix, "after Save")
}

func TestIndexCopiesSingleCopyDamage(t *testing.T) {
	t.Run("corrupt magic", func(t *testing.T) {
		store, c, cfg := newMemStore(), testCrypter(), testConfig()
		cfg.IndexCopies = 1
		savedIndex(t, store, c, cfg)
		store.corrupt(cfg.IndexFile, 0)
		_, err := LoadIndex(store, c, cfg)
		assert.True(t, errors.Is(err, ErrCorrupt), "got %v", err)
	})
	t.Run("truncated", func(t *testing.T) {
		store, c, cfg := newMemStore(), testCrypter(), testConfig()
		cfg.IndexCopies = 1
		savedIndex(t, store, c, cfg)
		store.files[cfg.IndexFile] = store.files[cfg.IndexFile][:3]
		_, err := LoadIndex(store, c, cfg)
		assert.True(t, errors.Is(err, ErrCorrupt), "got %v", err)
	})
}

func TestIndexCopiesDamagedPrimaryValidCopy(t *testing.T) {
	store, c, cfg := newMemStore(), testCrypter(), testConfig()
	savedIndex(t, store, c, cfg)
	store.corrupt(cfg.IndexFile, 0) // primary magic broken; looks legacy

	loaded, err := LoadIndex(store, c, cfg)
	require.NoError(t, err)
	assert.Len(t, loaded.ListFiles(), 1)
	assert.Equal(t, uint64(1), loaded.generation)
	assert.Equal(t, bytes.Repeat([]byte("a"), 40), getFile(t, loaded, store, c, "a"))
}

func TestIndexCopiesLegacyWithGarbageCopy(t *testing.T) {
	store, c, cfg := newMemStore(), testCrypter(), testConfig()
	writeLegacyIndex(t, store, c, cfg, indexJson{
		Files: []FileMetadata{{Filename: "old", Size: 3}},
	})
	// an index.N beside a legacy primary means a copies store, not legacy
	require.NoError(t, store.Write("index.1", []byte("garbage that is not an index frame at all")))
	_, err := LoadIndex(store, c, cfg)
	assert.True(t, errors.Is(err, ErrCorrupt), "got %v", err)
}

func TestIndexCopiesBeyondRange(t *testing.T) {
	store, c := newMemStore(), testCrypter()
	wide := testConfig()
	wide.IndexCopies = 5
	savedIndex(t, store, c, wide)

	narrow := testConfig()
	narrow.IndexCopies = 2
	store.lose("index")
	store.lose("index.1")

	// the in-range copies are gone, but the probe must find index.2
	loaded, err := LoadIndex(store, c, narrow)
	require.NoError(t, err)
	assert.Len(t, loaded.ListFiles(), 1)
	assert.Equal(t, uint64(1), loaded.generation)
}

func TestIndexCopiesLegacyNullBlocks(t *testing.T) {
	store, c, cfg := newMemStore(), testCrypter(), testConfig()
	writeLegacyIndex(t, store, c, cfg, indexJson{
		Files:      []FileMetadata{{Filename: "a", Size: 4}},
		Blocks:     nil,
		StartBlock: "",
	})

	ix, err := LoadIndex(store, c, cfg)
	require.NoError(t, err)
	require.NotNil(t, ix.blocks, "nil Blocks must become an empty map")
	assert.Len(t, ix.ListFiles(), 1)
	assert.True(t, ix.legacyIndex)

	// nextBlock writes to the blocks map: a nil map would panic
	blk, isNew := ix.nextBlock("")
	require.True(t, isNew)
	assert.Contains(t, ix.blocks, blk.Filename)
}
