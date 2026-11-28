package enstore

import (
	"errors"
	"fmt"
)

// This file is the block I/O layer of design §6: framed reads, stripe shard
// reads, recovery and the stripe-session writes (writeBlock/flush). The
// exported WriteBlock stays the legacy raw write path; the exported ReadBlock
// also accepts framed blocks, so it keeps working on stores written here
// (design §7).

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
// read-only: no write is attempted, and the write methods say so.
type blockIO struct {
	ix      *Index
	reader  BlockReader
	writer  BlockWriter // nil = read-only
	crypter Crypter
	fresh   map[string]bool // blocks created by this operation, not on storage yet
	open    *openStripe     // the single open stripe; nil when nothing is buffered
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
// order and without repeats: flush records its stripe before its first write,
// so a flush that failed midway is listed too, and reads report none.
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

// errReadOnly is what the write methods return on a blockIO created without a
// writer (design §7: GetFile is read-only).
var errReadOnly = errors.New("enstore: block I/O is read-only")

// writeBlock buffers blk for storage. For a block in a stripe nothing reaches
// storage here (invariant I1): the encrypted body goes into the open stripe and
// waits for flush.
func (b *blockIO) writeBlock(blk *Block) error {
	ix := b.ix
	if b.writer == nil {
		return errReadOnly
	}
	body, err := b.crypter.Encrypt(blk.Bytes)
	if err != nil {
		return err
	}

	if ix.format == formatLegacy {
		return b.writer.Write(blk.Filename, body) // exactly the legacy WriteBlock
	}

	si, pos, inStripe := ix.stripeOf(blk.Filename)
	if !inStripe {
		// A block in no stripe — the ParityShards == 0 store, where no name is
		// ever assigned a stripe — is framed and written straight through: no
		// redundancy, and the open stripe (there is none) is untouched.
		return b.writer.Write(blk.Filename, frame(MagicData, body))
	}
	st := &ix.stripes[si]

	// The shard length is set by the stripe's first data write, and before the
	// stripe is loaded so a new stripe's zero shards get the right length. A
	// crypter whose output length is not a function of the input length cannot
	// be striped (design Risks); AES is.
	if st.ShardLen == 0 {
		st.ShardLen = int64(len(body))
	} else if int64(len(body)) != st.ShardLen {
		return fmt.Errorf("enstore: block %s: encrypted length %d, stripe %d shard length %d",
			blk.Filename, len(body), si, st.ShardLen)
	}

	if b.open == nil || b.open.si != si {
		// One open stripe per blockIO: the previous one goes to storage first,
		// even if this write then fails (design §6, recorded in touched).
		if b.open != nil {
			if err := b.flush(); err != nil {
				return err
			}
		}
		if err := b.loadStripe(si); err != nil {
			return err
		}
	}
	if pos >= len(b.open.shards) {
		// Unreachable while assignStripe keeps pos < len(Data) <= K.
		return fmt.Errorf("enstore: block %s at position %d of stripe %d has %d shards",
			blk.Filename, pos, si, len(b.open.shards))
	}
	b.open.shards[pos] = body
	b.open.dirty[pos] = true
	return nil
}

// loadStripe reads stripe si into b.open, healing what storage has lost. The
// shards are read here and never combined with stored bytes afterwards
// (invariant I2), so recovery only ever sees pre-change data.
func (b *blockIO) loadStripe(si int) error {
	ix := b.ix
	st := &ix.stripes[si]
	shards, errs := ix.readStripeShards(si, b.reader, b.fresh)

	// Only a damaged *data* position needs recovery: flush re-encodes parity
	// anyway, so a missing parity shard is simply rewritten.
	need := false
	for i := 0; i < st.K && i < len(shards); i++ {
		if shards[i] == nil {
			need = true
			break
		}
	}
	if need {
		coder, err := ix.coder(st.K, st.M)
		if err != nil {
			return err
		}
		if err := coder.Reconstruct(shards); err != nil {
			// Nothing has been written: the stripe stays as storage has it.
			return fmt.Errorf("%w: open stripe %d: %w", ErrUnrecoverable, si, err)
		}
	}

	b.open = &openStripe{si: si, shards: shards, dirty: make([]bool, len(shards))}
	// Positions storage lost are rewritten at flush, so a lost block is healed
	// even if the caller never writes it.
	for i := 0; i < st.K && i < len(st.Data) && i < len(errs); i++ {
		if errs[i] != nil || shards[i] == nil {
			b.open.dirty[i] = true
		}
	}
	return nil
}

// rewriteParity re-encodes stripe si's parity from the data bodies on storage
// and writes all M parity frames (design §7a, after a failed AddFile). It writes
// parity and nothing else, and it never deletes: data blocks and parity names
// the failed call created stay on storage, unreferenced.
//
// Membership is whatever ix.stripes[si] lists, so it is called on the restored
// index: positions past the end of Data are zero shards, exactly as in flush,
// and the stripe's own K/M decide the code. The open stripe is not consulted --
// it can still hold bytes of a file that was never committed.
//
// A data shard that is missing, corrupt or of the wrong length stops it: parity
// encoded over the zero standing in for real bytes would destroy the only way
// back to the shards that survived, so it reports ErrUnrecoverable and writes
// nothing. A parity shard in no particular state is a reason to write rather
// than to stop, so parity shards are never read.
func (ix *Index) rewriteParity(si int, reader BlockReader, writer BlockWriter) error {
	if si < 0 || si >= len(ix.stripes) {
		return nil // nothing this call could have made stale
	}
	st := &ix.stripes[si]
	if st.M == 0 || len(st.Parity) == 0 {
		return nil // no parity configured: the restore alone is the rollback
	}
	if st.ShardLen == 0 {
		return nil // no data write ever set a shard length, so nothing is stored
	}

	shards, errs := ix.readStripeShards(si, reader, nil)
	for i := 0; i < st.K && i < len(shards); i++ {
		if shards[i] != nil {
			continue
		}
		if i < len(errs) && errs[i] != nil {
			return fmt.Errorf("enstore: parity re-sync stripe %d: shard %d: %w: %v", si, i, ErrUnrecoverable, errs[i])
		}
		return fmt.Errorf("enstore: parity re-sync stripe %d: shard %d: %w", si, i, ErrUnrecoverable)
	}

	coder, err := ix.coder(st.K, st.M)
	if err != nil {
		return err
	}
	// Encode before writing, like flush: a bad geometry costs no partial write.
	parity, err := coder.Encode(shards[:st.K])
	if err != nil {
		return err
	}
	for j := 0; j < st.M && j < len(st.Parity) && j < len(parity); j++ {
		if err := writer.Write(st.Parity[j], frame(MagicParity, parity[j])); err != nil {
			return fmt.Errorf("enstore: parity re-sync stripe %d parity %d (%s): %w", si, j, st.Parity[j], err)
		}
	}
	return nil
}

// flush writes the open stripe to storage and closes the session: a stripe's
// storage changes only here (I1), in one order — every dirty data frame, then
// all M parity frames — so an interrupted flush leaves parity that is merely
// stale, never parity covering bytes the index does not list. flush reads
// nothing. open is cleared even when a write fails.
func (b *blockIO) flush() error {
	if b.open == nil {
		return nil
	}
	ix := b.ix
	si := b.open.si
	st := &ix.stripes[si]

	// Recorded before the first write, so a flush that dies midway is listed
	// for §7a's parity re-sync; a retried flush adds no second entry.
	seen := false
	for _, t := range b.touched {
		if t == si {
			seen = true
			break
		}
	}
	if !seen {
		b.touched = append(b.touched, si)
	}

	// The data shards come from memory only: a position past the end of the
	// stripe, and one never written, is a zero shard.
	data := make([][]byte, st.K)
	for i := range data {
		if i < len(st.Data) && i < len(b.open.shards) && len(b.open.shards[i]) == int(st.ShardLen) {
			data[i] = b.open.shards[i]
		} else {
			data[i] = make([]byte, int(st.ShardLen))
		}
	}

	// Encode before writing, so a bad geometry or an inconsistent shard length
	// costs no partial write.
	coder, err := ix.coder(st.K, st.M)
	if err != nil {
		b.open = nil
		return err
	}
	parity, err := coder.Encode(data)
	if err != nil {
		b.open = nil
		return err
	}

	// Stop at the first failing write: a stopped flush is then exactly the
	// crash-mid-flush state design Risks describes (new data, stale parity),
	// which Repair can reason about. Pushing new parity over a data block that
	// was not written is a mixture nothing can detect.
	var last error
	for i, name := range st.Data {
		if i >= len(b.open.dirty) || !b.open.dirty[i] {
			continue
		}
		if err := b.writer.Write(name, frame(MagicData, data[i])); err != nil {
			last = fmt.Errorf("enstore: flush stripe %d data %d (%s): %w", si, i, name, err)
			break
		}
	}
	if last == nil {
		for j := 0; j < st.M && j < len(st.Parity) && j < len(parity); j++ {
			if err := b.writer.Write(st.Parity[j], frame(MagicParity, parity[j])); err != nil {
				last = fmt.Errorf("enstore: flush stripe %d parity %d (%s): %w", si, j, st.Parity[j], err)
				break
			}
		}
	}

	// The stripe is storage's business now, including the fresh names no write
	// ever filled: their position is a zero shard that parity covers, and
	// readBlock recovers it.
	for _, name := range st.Data {
		delete(b.fresh, name)
	}
	b.open = nil
	return last
}
