package enstore

const (
	// ConfigfilePath is the default config file path
	ConfigfilePath string = "config.json"
	// DefaultBlockSize is the default block size (5 MB)
	DefaultBlockSize int = 5242880 // 5 MB
	// DefaultChunkSize is the default chunk size (512 bytes)
	DefaultChunkSize int = 512 // 512 bytes
	// DefaultIndexfile is the default index file path
	DefaultIndexfile string = "index"
	// DefaultDataShards is the default number of data shards per stripe (K)
	DefaultDataShards int = 4
	// DefaultParityShards is the default number of parity shards per stripe (M)
	DefaultParityShards int = 1
	// DefaultIndexCopies is the default number of index copies
	DefaultIndexCopies int = 3
)

// Config is the basic configuration for enstore
type Config struct {
	BlockSize int
	ChunkSize int
	IndexFile string
	// DataShards is K, the data shard count of new stripes; 0 means default.
	DataShards int
	// ParityShards is M, the parity shard count of new stripes.
	// ParityShards <= 0 means no parity: blocks are stored framed only.
	ParityShards int
	// IndexCopies is how many index files to write; at least 1.
	IndexCopies int
}

// NewDefaultConfig returns a pointer to a new Config with default values
func NewDefaultConfig() *Config {
	return &Config{
		BlockSize:    DefaultBlockSize,
		ChunkSize:    DefaultChunkSize,
		IndexFile:    DefaultIndexfile,
		DataShards:   DefaultDataShards,
		ParityShards: DefaultParityShards,
		IndexCopies:  DefaultIndexCopies,
	}
}

// indexCopies returns the configured index copy count, at least 1 (a
// zero-value Config means one copy).
func (c *Config) indexCopies() int {
	if c.IndexCopies < 1 {
		return 1
	}
	return c.IndexCopies
}

// dataShards returns the configured data shard count K, or
// DefaultDataShards when DataShards <= 0. There is deliberately no
// parityShards(): ParityShards <= 0 means "no stripes" and is used raw.
func (c *Config) dataShards() int {
	if c.DataShards <= 0 {
		return DefaultDataShards
	}
	return c.DataShards
}
