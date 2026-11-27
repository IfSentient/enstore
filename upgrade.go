package enstore

import (
	"fmt"
	"sort"
)

// This file is design §9: Upgrade converts a store written by the old code
// (formatLegacy, blocks stored as raw ciphertext) into the redundant format:
// every block reframed as frame(MagicData, body) and parity written for the
// stripes assigned here.
//
// No key is needed: a legacy block's raw bytes already are the frame body
// (the Crypter.Encrypt output that WriteBlock stored), so Upgrade reframes and
// encodes the stored bytes as they are, exactly like Verify and Repair work on
// ciphertext.

// Upgrade converts a formatLegacy index to formatRedundant without a key. It
// is a no-op if the index is already formatRedundant; the caller must Save the
// index afterwards, since only the saved index records the new format and the
// stripes.
//
// Every block must be readable: there is no parity yet to rebuild a missing or
// corrupt one from, so a block that cannot be read or verified makes Upgrade
// fail with an error naming it, and the index is restored to exactly what it
// was. Blocks that are already framed are accepted, so an interrupted Upgrade
// can simply be re-run; the parity files written before the failure are left
// unreferenced on storage (BlockWriter has no delete).
//
// Blocks that end up in no stripe — which happens when ParityShards is 0, and
// for a chain block that has no ix.blocks entry (only a damaged index can
// have one) — are only reframed: they stay readable in formatRedundant but no
// parity covers them, so they can never self-heal.
func (ix *Index) Upgrade(reader BlockReader, writer BlockWriter) error {
	// The no-op check comes before the geometry check: a redundant index owns
	// no legacy blocks and each of its stripes keeps its own K and M (§6), so
	// a config geometry that became invalid must not fail it.
	if ix.format == formatRedundant {
		return nil
	}
	// Refuse an impossible geometry before changing anything at all, which is
	// also what AddFile does for new stripes.
	if ix.config.ParityShards > 0 {
		if _, err := newErasureCoder(ix.config.dataShards(), ix.config.ParityShards); err != nil {
			return err
		}
	}
	snap, oldFormat := ix.snapshot(), ix.format
	if err := ix.convertStore(reader, writer); err != nil {
		// Memory goes back to legacy: blocks, stripes and blockStripe via the
		// snapshot, format by hand (indexSnapshot does not carry it). Storage
		// keeps a mix of raw and framed blocks, all of which still read in
		// legacy mode, so the caller may keep using and saving this index.
		ix.restore(snap)
		ix.format = oldFormat
		return err
	}
	ix.format = formatRedundant // only after everything succeeded
	return nil
}

// convertStore does §9 steps 2 to 4: order the blocks, assign stripes, then
// rewrite every block, stripe by stripe.
func (ix *Index) convertStore(reader BlockReader, writer BlockWriter) error {
	names := ix.orderedBlocks()
	if ix.config.ParityShards > 0 {
		// Blocks of different Size never share a stripe. A chain name without
		// an ix.blocks entry has no Size to stripe by, so it stays unstriped
		// and is only reframed below.
		for _, name := range names {
			if bm, ok := ix.blocks[name]; ok {
				ix.assignStripe(name, bm.Size)
			}
		}
	}
	for si := range ix.stripes {
		if err := ix.upgradeStripe(si, reader, writer); err != nil {
			return err
		}
	}
	// Blocks in no stripe are just reframed: all of them when ParityShards is
	// 0, plus the metadata-less chain blocks even when it is not.
	for _, name := range names {
		if _, _, inStripe := ix.stripeOf(name); inStripe {
			continue
		}
		body, err := upgradeBody(reader, name)
		if err != nil {
			return err
		}
		if err := writer.Write(name, frame(MagicData, body)); err != nil {
			return fmt.Errorf("enstore: upgrade block %s: %w", name, err)
		}
	}
	return nil
}

// orderedBlocks returns the block names in upgrade order: along the Next chain
// from startBlock, guarded against the cycles a damaged index can contain,
// then every remaining ix.blocks name in name order. A chain name with no
// ix.blocks entry ends the walk (its Next is "") but stays in the list,
// because files[].Blocks may still allocate to it and its bytes may be stored.
func (ix *Index) orderedBlocks() []string {
	var names []string
	seen := make(map[string]bool)
	for name := ix.startBlock; name != "" && !seen[name]; name = ix.blocks[name].Next {
		seen[name] = true
		names = append(names, name)
	}
	rest := make([]string, 0, len(ix.blocks))
	for name := range ix.blocks {
		if !seen[name] {
			rest = append(rest, name)
		}
	}
	sort.Strings(rest)
	return append(names, rest...)
}

// upgradeStripe converts one stripe: read all of its data blocks, require the
// lengths to agree, encode parity with the stripe's own K and M, then write the
// framed data blocks followed by the framed parity blocks. Only this stripe is
// held in memory, and nothing is written until Encode succeeded.
func (ix *Index) upgradeStripe(si int, reader BlockReader, writer BlockWriter) error {
	st := &ix.stripes[si]
	bodies := make([][]byte, len(st.Data))
	for i, name := range st.Data {
		body, err := upgradeBody(reader, name)
		if err != nil {
			return err
		}
		if i == 0 {
			st.ShardLen = int64(len(body))
		} else if int64(len(body)) != st.ShardLen {
			// Size already decided the stripe, so a mismatch means stored
			// bytes that were truncated or replaced: refuse rather than pad.
			return fmt.Errorf("enstore: upgrade block %s: length %d does not match stripe %d shard length %d",
				name, len(body), si, st.ShardLen)
		}
		bodies[i] = body
	}

	// Positions past the end of Data are zero shards, exactly as flush stores
	// them, so a partly filled last stripe still verifies and reconstructs.
	data := make([][]byte, st.K)
	for i := range data {
		if i < len(bodies) {
			data[i] = bodies[i]
		} else {
			data[i] = make([]byte, st.ShardLen)
		}
	}
	coder, err := ix.coder(st.K, st.M)
	if err != nil {
		return err
	}
	parity, err := coder.Encode(data)
	if err != nil {
		return err
	}
	for i, name := range st.Data {
		if err := writer.Write(name, frame(MagicData, bodies[i])); err != nil {
			return fmt.Errorf("enstore: upgrade block %s: %w", name, err)
		}
	}
	if len(st.Parity) != st.M || len(parity) != st.M {
		return fmt.Errorf("enstore: upgrade stripe %d: %d parity shards for M=%d", si, len(parity), st.M)
	}
	for j, name := range st.Parity {
		if err := writer.Write(name, frame(MagicParity, parity[j])); err != nil {
			return fmt.Errorf("enstore: upgrade parity block %s: %w", name, err)
		}
	}
	return nil
}

// upgradeBody reads a stored block and returns the body Upgrade should frame.
// A legacy block's raw bytes already are the body; a block that already starts
// with MagicData is accepted as upgraded, and one with the magic but a bad
// checksum is an error naming it, because that frame is provably broken. This
// is the acceptance rule of the legacy read path (blockIO.readBlock,
// ReadBlock), which is what makes re-running an interrupted Upgrade work.
func upgradeBody(reader BlockReader, name string) ([]byte, error) {
	raw, err := reader.Read(name)
	if err != nil {
		return nil, fmt.Errorf("enstore: upgrade block %s: %w", name, err)
	}
	if hasMagic(raw, MagicData) {
		body, err := unframe(MagicData, raw)
		if err != nil {
			return nil, fmt.Errorf("enstore: upgrade block %s: %w", name, err)
		}
		return body, nil
	}
	return raw, nil
}
