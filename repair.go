package enstore

import (
	"bytes"
	"fmt"
)

// This file is design §8: Verify reports what storage has lost, Repair writes
// back what redundancy can still rebuild. Neither needs a key: parity is
// computed over the stored (encrypted) bodies, so verification and repair work
// on ciphertext. They must not run concurrently with a blockIO operation.

// Damage.Kind values. A kind is a plain string so a Report is easy to print.
const (
	damageData   = "data"
	damageParity = "parity"
	damageIndex  = "index"
)

// Damage is one thing Verify found broken, before any repair.
type Damage struct {
	Name string // block name, or index copy file name
	Kind string // "data", "parity" or "index"
	Err  error  // wraps ErrCorrupt, or the read error for a missing block
}

// Report is the outcome of a Verify (and of the finding half of a Repair).
type Report struct {
	// BlocksChecked counts the block files read and validated: every K+M
	// positions of each stripe with ShardLen > 0 — including the never-stored
	// zero positions past the end of its Data, which parity covers and the
	// coder validates — plus each unstriped block in formatRedundant. Index
	// copies and unread legacy blocks are not counted.
	BlocksChecked int
	Damaged       []Damage // everything found damaged before any repair
	StaleParity   []int    // stripe indexes: all shards valid, parity != Encode(data)
	Unprotected   []string // blocks in no stripe (advice, never damage)
	Unrecoverable []string // damaged blocks (data or parity) of stripes with more than M damaged, and damaged unstriped blocks
	AffectedFiles []string // files with a location on an Unrecoverable data block, each at most once, from ix.files[].Blocks (never ix.blockAllocation)
	Rebuilt       []string // block names and index copy names written by Repair
	IndexLegacy   bool     // index was loaded from a legacy single-file index (advice, never damage)
}

// Damage is the one definition of "the store has damage": Unprotected and
// IndexLegacy are advice and never make it true, StaleParity counts.
func (r *Report) Damage() bool {
	return len(r.Damaged) > 0 || len(r.StaleParity) > 0 || len(r.Unrecoverable) > 0
}

// shardName returns the block name stored at position i of stripe st, and its
// damage kind. Positions past the end of Data are never stored, so they have
// no name; readStripeShards reads them as zero shards and never nils them.
func shardName(st *Stripe, i int) (name, kind string) {
	switch {
	case i >= st.K:
		if i-st.K < len(st.Parity) {
			return st.Parity[i-st.K], damageParity
		}
		return "", damageParity
	case i < len(st.Data):
		return st.Data[i], damageData
	default:
		return "", damageData
	}
}

// Verify reads the store and describes what it finds. It writes nothing and
// needs no key. The returned error reports only a failure of Verify's own
// machinery (an impossible stripe geometry): missing and corrupt blocks and
// copies are damage, described in the Report, not errors.
func (ix *Index) Verify(reader BlockReader) (*Report, error) {
	rep := &Report{}

	// Blocks in no stripe: advice in every format, and checked in
	// formatRedundant, where they are framed. Parity names never enter the
	// chain, so the walk sees data blocks only.
	seen := make(map[string]bool)
	for name := ix.startBlock; name != "" && !seen[name]; name = ix.blocks[name].Next {
		seen[name] = true
		if _, _, inStripe := ix.stripeOf(name); inStripe {
			continue // handled per stripe below, each stripe once
		}
		rep.Unprotected = append(rep.Unprotected, name)
		if ix.format != formatRedundant {
			continue // legacy blocks are raw ciphertext: no checksum to verify
		}
		rep.BlocksChecked++
		if _, err := readShard(name, MagicData, reader); err != nil {
			rep.Damaged = append(rep.Damaged, Damage{Name: name, Kind: damageData, Err: err})
			rep.Unrecoverable = append(rep.Unrecoverable, name) // no redundancy to rebuild it from
		}
	}

	// Stripes, judged by each stripe's own K and M — never by config, so a
	// later config change cannot break an existing stripe.
	for si := range ix.stripes {
		st := &ix.stripes[si]
		if st.ShardLen == 0 {
			continue // never written: nothing stored to check
		}
		shards, errs := ix.readStripeShards(si, reader, nil)
		rep.BlocksChecked += st.K + st.M

		var lost []int
		for i, shard := range shards {
			if shard != nil {
				continue
			}
			lost = append(lost, i)
			name, kind := shardName(st, i)
			rep.Damaged = append(rep.Damaged, Damage{Name: name, Kind: kind, Err: errs[i]})
		}

		switch d := len(lost); {
		case d == 0:
			// Everything readable; the parity either matches or is stale.
			coder, err := ix.coder(st.K, st.M)
			if err != nil {
				return nil, err
			}
			want, err := coder.Encode(shards[:st.K])
			if err != nil {
				return nil, err
			}
			for j := range want {
				if !bytes.Equal(want[j], shards[st.K+j]) {
					rep.StaleParity = append(rep.StaleParity, si)
					break
				}
			}
		case d > st.M:
			// More losses than the stripe's parity can cover.
			for _, i := range lost {
				name, _ := shardName(st, i)
				rep.Unrecoverable = append(rep.Unrecoverable, name)
			}
		}
	}

	// Files that the unrecoverable data blocks carry, from the file metadata
	// only (blockAllocation is derived state and may be mid-update).
	seenFile := make(map[string]bool)
	for _, name := range rep.Unrecoverable {
		if _, ok := ix.blocks[name]; !ok {
			continue // a parity block holds no file bytes
		}
		for i := range ix.files {
			if seenFile[ix.files[i].Filename] {
				continue
			}
			for _, loc := range ix.files[i].Blocks {
				if loc.Block == name {
					seenFile[ix.files[i].Filename] = true
					rep.AffectedFiles = append(rep.AffectedFiles, ix.files[i].Filename)
					break
				}
			}
		}
	}

	// Index copies: only a store that has saved a framed index has copies to
	// probe, and only the configured range (extras are leftovers, §3). A copy
	// is healthy only if it is valid and at the generation in memory.
	switch {
	case ix.goodRaw != nil:
		for i := 0; i < ix.config.indexCopies(); i++ {
			name := indexCopyName(ix.config.IndexFile, i)
			raw, err := reader.Read(name)
			if err != nil {
				rep.Damaged = append(rep.Damaged, Damage{Name: name, Kind: damageIndex, Err: err})
				continue
			}
			gen, _, err := unframeIndex(raw)
			switch {
			case err != nil:
				rep.Damaged = append(rep.Damaged, Damage{Name: name, Kind: damageIndex, Err: err})
			case gen != ix.generation:
				rep.Damaged = append(rep.Damaged, Damage{Name: name, Kind: damageIndex,
					Err: fmt.Errorf("enstore: index copy %s: generation %d, want %d", name, gen, ix.generation)})
			}
		}
	case ix.legacyIndex:
		rep.IndexLegacy = true
	}

	return rep, nil
}

// Repair verifies, then rewrites what it can: stale parity, damaged blocks of
// stripes that lost at most M shards, and index copies that are missing,
// corrupt or stale. Damage beyond a stripe's parity is left untouched. The
// returned Report still describes what was found, with the names written in
// Rebuilt; the returned error is only a failed write (or Verify's own
// machinery), never damage.
//
// Like Verify, it needs no key and must not run concurrently with a blockIO
// operation. It changes neither ix.goodRaw nor ix.generation.
func (ix *Index) Repair(reader BlockReader, writer BlockWriter) (*Report, error) {
	rep, err := ix.Verify(reader)
	if err != nil {
		return nil, err
	}

	// Stale parity: re-encode from the data bodies on storage.
	for _, si := range rep.StaleParity {
		if si < 0 || si >= len(ix.stripes) {
			continue
		}
		if err := ix.rewriteParity(si, reader, writer); err != nil {
			return rep, err
		}
		rep.Rebuilt = append(rep.Rebuilt, ix.stripes[si].Parity...)
	}

	// Damaged shards a stripe can still rebuild. The report says what was
	// found; the shard read decides what to write.
	for si := range ix.stripes {
		st := &ix.stripes[si]
		if st.ShardLen == 0 {
			continue
		}
		shards, _ := ix.readStripeShards(si, reader, nil)
		var lost []int
		for i, shard := range shards {
			if shard == nil {
				lost = append(lost, i)
			}
		}
		if len(lost) == 0 || len(lost) > st.M {
			continue // nothing to do, or nothing recoverable
		}
		coder, err := ix.coder(st.K, st.M)
		if err != nil {
			return rep, err
		}
		if err := coder.Reconstruct(shards); err != nil {
			// Verify already classified this stripe as recoverable; a failure
			// here means storage changed underneath us.
			return rep, fmt.Errorf("enstore: repair stripe %d: %w", si, err)
		}
		for _, i := range lost {
			name, kind := shardName(st, i)
			if name == "" {
				continue // a never-stored position: nothing to write back
			}
			magic := MagicData
			if kind == damageParity {
				magic = MagicParity
			}
			// Framed exactly as flush stores it, so the bytes are identical.
			if err := writer.Write(name, frame(magic, shards[i])); err != nil {
				return rep, fmt.Errorf("enstore: repair stripe %d %s (%s): %w", si, kind, name, err)
			}
			rep.Rebuilt = append(rep.Rebuilt, name)
		}
	}

	// Damaged unstriped blocks have no redundancy: they stay in Unrecoverable.

	// Index copies: the bytes in memory are by definition the newest valid
	// frame, so copies are restored without bumping the generation.
	if ix.goodRaw != nil {
		for _, d := range rep.Damaged {
			if d.Kind != damageIndex {
				continue
			}
			if err := writer.Write(d.Name, ix.goodRaw); err != nil {
				return rep, fmt.Errorf("enstore: repair index copy %s: %w", d.Name, err)
			}
			rep.Rebuilt = append(rep.Rebuilt, d.Name)
		}
	}

	return rep, nil
}
