package enstore

// Index storage formats. formatLegacy is the zero value so old index JSON,
// which has no Format key, loads as legacy.
const (
	formatLegacy    = 0 // no frames, no stripes (all existing stores)
	formatRedundant = 1 // framed blocks; stripes when ParityShards > 0
)

// Stripe is K data blocks plus M parity blocks of equal size. Fields are
// exported so the struct marshals into the index JSON as-is.
type Stripe struct {
	Data     []string // data block names; position = shard index; len <= K
	Parity   []string // M parity block names, chosen at stripe creation
	K, M     int      // fixed at creation: later config changes never break old stripes
	Size     int64    // BlockMetadata.Size of every data block in this stripe
	ShardLen int64    // length of every shard body; 0 until the first data write
}

// stripeRef locates a data block inside ix.stripes.
type stripeRef struct{ Stripe, Pos int }

// assignStripe records block in a stripe: the last one if it has room and the
// same Size, else a fresh stripe using the current config geometry. Pure
// bookkeeping: callers decide whether striping applies (format and parity
// config), and an existing stripe is judged by its own K, never by config.
func (ix *Index) assignStripe(block string, size int64) {
	if n := len(ix.stripes); n > 0 {
		s := &ix.stripes[n-1]
		if len(s.Data) < s.K && s.Size == size {
			s.Data = append(s.Data, block)
			ix.blockStripe[block] = stripeRef{n - 1, len(s.Data) - 1}
			return
		}
	}

	stripe := Stripe{
		Data: []string{block},
		K:    ix.config.dataShards(),
		M:    ix.config.ParityShards,
		Size: size,
	}
	// Parity names come from the same generator as data names; they never
	// enter ix.blocks or the Next chain (design §5).
	for i := 0; i < stripe.M; i++ {
		stripe.Parity = append(stripe.Parity, getNextBlockName(""))
	}
	ix.stripes = append(ix.stripes, stripe)
	ix.blockStripe[block] = stripeRef{len(ix.stripes) - 1, 0}
}

// stripeOf returns the stripe index and data position of a block.
func (ix *Index) stripeOf(block string) (si, pos int, ok bool) {
	r, ok := ix.blockStripe[block]
	return r.Stripe, r.Pos, ok
}

// rebuildStripeMap recreates blockStripe from ix.stripes. Parity names are
// deliberately not entered: parity blocks are not indexed data blocks.
func (ix *Index) rebuildStripeMap() {
	ix.blockStripe = make(map[string]stripeRef)
	for si := range ix.stripes {
		for pos, name := range ix.stripes[si].Data {
			ix.blockStripe[name] = stripeRef{si, pos}
		}
	}
}
