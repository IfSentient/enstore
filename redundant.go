package enstore

import (
	"fmt"
)

// This file is the block I/O layer of design §6, read half: framed reads,
// stripe shard reads and recovery. writeBlock/flush arrive with the write
// half; the exported ReadBlock/WriteBlock stay the legacy raw path.

// readShard returns a private copy of the verified body of a stored block.
// A read error propagates as-is (wrapping os.ErrNotExist for a missing
// name); a frame failure wraps ErrCorrupt.
func readShard(name, magic string, reader BlockReader) ([]byte, error) {
	raw, err := reader.Read(name)
	if err != nil {
		return nil, err
	}
	body, err := unframe(magic, raw)
	if err != nil {
		return nil, err
	}
	// unframe aliases raw; the copy makes "private body" a property of this
	// function rather than of the store behind reader.
	return append([]byte(nil), body...), nil
}

// readStripeShards reads stripe si and returns its K+M shards (data first,
// then parity) and one error per shard: shards[i] == nil means missing,
// corrupt or of the wrong length, and errs[i] says why; otherwise
// errs[i] == nil. Geometry comes from the Stripe, never from config.
// si is the caller's contract: it comes from stripeOf or a range over
// ix.stripes (hence no out-of-range check here).
func (ix *Index) readStripeShards(si int, reader BlockReader, fresh map[string]bool) ([][]byte, []error) {
	st := &ix.stripes[si]
	n := st.K + st.M
	shards := make([][]byte, n)
	errs := make([]error, n)

	// A stripe with ShardLen == 0 holds nothing yet: every position is an
	// empty shard.
	if st.ShardLen == 0 {
		for i := range shards {
			shards[i] = make([]byte, 0)
		}
		return shards, errs
	}
	length := int(st.ShardLen)

	for i := 0; i < n; i++ {
		var name, magic string
		switch {
		case i >= st.K:
			name, magic = st.Parity[i-st.K], MagicParity
		case i >= len(st.Data):
			// A position past the end of the stripe is a zero shard, never
			// stored.
			shards[i] = make([]byte, length)
			continue
		default:
			name, magic = st.Data[i], MagicData
			if _, ok := fresh[name]; ok {
				// Created by this operation: not on storage yet, so zero.
				shards[i] = make([]byte, length)
				continue
			}
		}
		body, err := readShard(name, magic, reader)
		switch {
		case err != nil:
			errs[i] = fmt.Errorf("shard %d (%s): %w", i, name, err)
		case len(body) != length:
			// A stored body of the wrong length is damage, but it is neither
			// a checksum failure nor a read failure, so it wraps neither
			// sentinel: classify damage by the shard being nil.
			errs[i] = fmt.Errorf("shard %d (%s): length %d, want %d", i, name, len(body), length)
		default:
			shards[i] = body
		}
	}
	return shards, errs
}

// blockIO is the per-operation block I/O of design §6. writer nil means
// read-only: reads never write.
type blockIO struct {
	ix      *Index
	reader  BlockReader
	writer  BlockWriter // nil = read-only (set by the write half)
	crypter Crypter
	fresh   map[string]bool // blocks created by this operation, not on storage yet
	open    *openStripe     // the single open stripe (write half); nil on reads
	touched []int           // stripes whose flush was attempted, in order, no repeats
}

// openStripe holds one stripe's K+M bodies in memory while it is being
// written; storage for that stripe only changes at flush.
type openStripe struct {
	si     int
	shards [][]byte // K+M bodies, data then parity
	dirty  []bool   // entries to rewrite at flush
}

// newBlockIO returns the blockIO of one operation. w may be nil for a
// read-only operation.
func (ix *Index) newBlockIO(r BlockReader, w BlockWriter, c Crypter) *blockIO {
	return &blockIO{ix: ix, reader: r, writer: w, crypter: c, fresh: make(map[string]bool)}
}

// markFresh records that name was created by this operation and is not on
// storage yet, so its stripe position reads as a zero shard.
func (b *blockIO) markFresh(name string) {
	if b.fresh == nil {
		b.fresh = make(map[string]bool)
	}
	b.fresh[name] = true
}

// touchedStripes returns the stripe indexes whose flush was attempted, in
// order and without repeats; writes add them there in §6's write half, so
// reads report none.
func (b *blockIO) touchedStripes() []int { return b.touched }

// coder returns the erasure coder of a K+M geometry, cached per (K,M) on the
// Index. Only working geometries are cached, so a bad (K,M) keeps erroring.
func (ix *Index) coder(k, m int) (*erasureCoder, error) {
	key := [2]int{k, m}
	if c, ok := ix.coders[key]; ok {
		return c, nil
	}
	c, err := newErasureCoder(k, m)
	if err != nil {
		return nil, err
	}
	if ix.coders == nil {
		ix.coders = make(map[[2]int]*erasureCoder)
	}
	ix.coders[key] = c
	return c, nil
}

// decrypt returns the block of name from a body, handing the crypter a copy:
// AESCrypter.Decrypt decrypts in place (crypt.go:75), so the body — which a
// stripe shard or a store buffer may still refer to — must not be used.
func (b *blockIO) decrypt(name string, body []byte) (*Block, error) {
	plain, err := b.crypter.Decrypt(append([]byte(nil), body...))
	if err != nil {
		return nil, err
	}
	return &Block{Filename: name, Bytes: plain}, nil
}

// readBlock returns the decrypted block of name, recovering it from its
// stripe when the stored bytes are unusable. It never writes.
func (b *blockIO) readBlock(name string) (*Block, error) {
	ix := b.ix
	// stripeOf resolves data names only, which is what "in the open stripe"
	// means: a data slot.
	si, pos, inStripe := ix.stripeOf(name)

	// 1. The open stripe is authoritative: its stored bytes are stale.
	if b.open != nil && inStripe && si == b.open.si && pos < len(b.open.shards) && b.open.shards[pos] != nil {
		return b.decrypt(name, b.open.shards[pos])
	}

	var (
		body []byte
		err  error
	)
	if ix.format == formatLegacy {
		// Old raw ciphertext, or a framed block written after an Upgrade
		// started: either way, unverified ciphertext is legitimate here.
		var raw []byte
		if raw, err = b.reader.Read(name); err == nil {
			if hasMagic(raw, MagicData) {
				body, err = unframe(MagicData, raw)
			} else {
				body = raw
			}
		}
	} else {
		body, err = readShard(name, MagicData, b.reader)
		// Inside a stripe the body length is part of the check: a short one
		// is damage of the class readStripeShards nils on, and must not
		// decrypt into a wrong-length block.
		if err == nil && inStripe {
			if want := ix.stripes[si].ShardLen; want > 0 && len(body) != int(want) {
				err = fmt.Errorf("block %s: length %d, want %d", name, len(body), want)
			}
		}
	}
	if err == nil {
		return b.decrypt(name, body)
	}

	// 2. Unusable bytes. A block in no stripe has no redundancy, so its read
	// error stands; otherwise reconstruct the stripe (this one is not open).
	if !inStripe {
		return nil, err
	}
	st := &ix.stripes[si]
	shards, _ := ix.readStripeShards(si, b.reader, b.fresh)
	coder, cerr := ix.coder(st.K, st.M)
	if cerr == nil {
		cerr = coder.Reconstruct(shards)
	}
	if cerr != nil {
		return nil, fmt.Errorf("%w: block %s of stripe %d: %v", ErrUnrecoverable, name, si, cerr)
	}
	return b.decrypt(name, shards[pos])
}
