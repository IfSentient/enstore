package enstore

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestConfigDefaults(t *testing.T) {
	cfg := NewDefaultConfig()
	assert.Equal(t, DefaultBlockSize, cfg.BlockSize)
	assert.Equal(t, DefaultChunkSize, cfg.ChunkSize)
	assert.Equal(t, DefaultIndexfile, cfg.IndexFile)
	assert.Equal(t, 4, cfg.DataShards)
	assert.Equal(t, 1, cfg.ParityShards)
	assert.Equal(t, 3, cfg.IndexCopies)

	// Old config JSON unmarshals over NewDefaultConfig() in the CLI, so
	// absent new keys must keep their defaults (mirrors main.go:178-186).
	var oldJSON = []byte(`{"BlockSize":1024,"ChunkSize":32,"IndexFile":"idx"}`)
	got := NewDefaultConfig()
	require.NoError(t, json.Unmarshal(oldJSON, got))
	assert.Equal(t, 1024, got.BlockSize)
	assert.Equal(t, 32, got.ChunkSize)
	assert.Equal(t, "idx", got.IndexFile)
	assert.Equal(t, DefaultDataShards, got.DataShards)
	assert.Equal(t, DefaultParityShards, got.ParityShards)
	assert.Equal(t, DefaultIndexCopies, got.IndexCopies)
}

func TestConfigHelpers(t *testing.T) {
	var zero Config
	assert.Equal(t, 1, zero.indexCopies())
	assert.Equal(t, DefaultDataShards, zero.dataShards())

	assert.Equal(t, 1, (&Config{IndexCopies: -3}).indexCopies())
	assert.Equal(t, 5, (&Config{IndexCopies: 5}).indexCopies())

	assert.Equal(t, DefaultDataShards, (&Config{DataShards: -2}).dataShards())
	assert.Equal(t, 3, (&Config{DataShards: 3}).dataShards())
}
