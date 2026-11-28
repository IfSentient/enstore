package enstore

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
)

// IndexReader exposes BlockReader method(s), and a method to check the existence of a file
type IndexReader interface {
	BlockReader
	Exists(filename string) bool
}

// IndexWriter mirrors BlockWriter
type IndexWriter interface {
	BlockWriter
}

// File contains a file's name and contents
type File interface {
	io.Reader
	Name() string
	Size() int64
}

// Crypter allows for encryption and decryption of bytes
type Crypter interface {
	Encrypt([]byte) ([]byte, error)
	Decrypt([]byte) ([]byte, error)
}

// FileMetadata contains file metadata in the Index
type FileMetadata struct {
	Filename string
	Size     int64
	Blocks   []BlockLocation
}

// BlockLocation describes a section of bytes on a block
type BlockLocation struct {
	Block     string
	StartByte int64
	EndByte   int64
}

type indexJson struct {
	Files      []FileMetadata
	Blocks     map[string]BlockMetadata
	StartBlock string
	// Format is the storage format; absent in old JSON ⇒ formatLegacy (0),
	// and Stripes is nil.
	Format  int
	Stripes []Stripe
}

// Index keeps track of all files and blocks and where all files exist across each block.
// It has methods for adding, removing, getting, and listing files on the blocks.
type Index struct {
	files           []FileMetadata
	blocks          map[string]BlockMetadata
	startBlock      string
	fileMap         map[string]*FileMetadata
	blockAllocation map[string][]BlockLocation
	config          *Config
	// generation is the number of the newest index frame: bumped by Save,
	// restored from the copy chosen by LoadIndex.
	generation uint64
	// goodRaw holds the framed bytes of the newest valid copy, from LoadIndex
	// or the last Save; nil if none. It must never be mutated.
	goodRaw []byte
	// legacyIndex marks an index loaded from an old-style single-file index.
	legacyIndex bool
	// format is formatLegacy or formatRedundant; a loaded index keeps the
	// format it was stored with.
	format int
	// stripes is the append-only stripe list; blockStripe maps each data
	// block name to its stripe and position.
	stripes     []Stripe
	blockStripe map[string]stripeRef
	// coders caches erasure coders per (K,M); unexported, so never
	// serialised.
	coders map[[2]int]*erasureCoder
}

// indexCopyName is the file name of index copy i: the base name for i==0,
// base+".N" otherwise.
func indexCopyName(base string, i int) string {
	if i == 0 {
		return base
	}
	return fmt.Sprintf("%s.%d", base, i)
}

// indexFromJSON builds an Index from decoded index JSON, rebuilding the
// derived maps.
func indexFromJSON(temp *indexJson, cfg *Config) *Index {
	// A legacy index may carry "Blocks": null; nextBlock writes to this map.
	if temp.Blocks == nil {
		temp.Blocks = make(map[string]BlockMetadata)
	}
	index := Index{
		files:           temp.Files,
		blocks:          temp.Blocks,
		startBlock:      temp.StartBlock,
		fileMap:         make(map[string]*FileMetadata),
		blockAllocation: make(map[string][]BlockLocation),
		config:          cfg,
		format:          temp.Format,
		stripes:         temp.Stripes,
		blockStripe:     make(map[string]stripeRef),
	}

	// Build out the block allocation and file maps from the loaded data
	for i := 0; i < len(index.files); i++ {
		file := index.files[i]
		for _, loc := range file.Blocks {
			locations, ok := index.blockAllocation[loc.Block]
			if !ok {
				locations = make([]BlockLocation, 0)
			}
			locations = append(locations, loc)
			sort.Slice(locations, func(i, j int) bool {
				return locations[i].StartByte < locations[j].StartByte
			})
			index.blockAllocation[loc.Block] = locations
		}
	}
	index.rebuildFileMap()
	index.rebuildStripeMap()
	return &index
}

// LoadIndex loads the newest valid index copy, falling back to an old-style
// single-file index. A name whose Exists is false or whose read fails counts
// as missing; if nothing exists it returns an empty index, as before.
func LoadIndex(reader IndexReader, crypter Crypter, cfg *Config) (*Index, error) {
	// A nil cfg means the default configuration.
	if cfg == nil {
		cfg = NewDefaultConfig()
	}

	// Probe set: copies 0..indexCopies()-1 always, then further names while
	// they exist, so copies left by a higher earlier IndexCopies are found.
	// Each probed name is missing, invalid (unframeIndex fails) or valid(gen);
	// the valid copy with the highest generation wins (ties: lowest i).
	anyExists := false
	otherExists := false  // some probed i>=1 name exists and reads
	var primaryRaw []byte // raw bytes of a readable i==0, for the legacy path
	var bestRaw []byte
	var bestGen uint64
	for i := 0; ; i++ {
		name := indexCopyName(cfg.IndexFile, i)
		if i >= cfg.indexCopies() && !reader.Exists(name) {
			break
		}
		raw, err := reader.Read(name)
		if err != nil {
			continue // a read failure counts as missing
		}
		anyExists = true
		if i == 0 {
			primaryRaw = raw
		} else {
			otherExists = true
		}
		gen, _, err := unframeIndex(raw)
		if err != nil {
			continue // invalid frame
		}
		if bestRaw == nil || gen > bestGen {
			bestRaw, bestGen = raw, gen
		}
	}

	// Rule 1: nothing existed, so start an empty store.
	if !anyExists {
		return NewIndex(cfg), nil
	}

	// Rule 2: a framed copy exists; load the newest. A parse failure here
	// (e.g. wrong key) is returned as is; other copies are not tried.
	if bestRaw != nil {
		_, body, err := unframeIndex(bestRaw)
		if err != nil {
			return nil, err // unreachable: bestRaw framed cleanly above
		}
		// Decrypt a copy: the body aliases bestRaw (which becomes goodRaw)
		// and AESCrypter.Decrypt decrypts in place (crypt.go:75).
		decrypted, err := crypter.Decrypt(append([]byte(nil), body...))
		if err != nil {
			return nil, err
		}
		var tempIndex indexJson
		if err := json.Unmarshal(decrypted, &tempIndex); err != nil {
			return nil, err
		}
		index := indexFromJSON(&tempIndex, cfg)
		index.generation = bestGen
		index.goodRaw = bestRaw
		return index, nil
	}

	// Rule 3: legacy single-file index — a readable primary without index
	// frame magic and no index.N copy anywhere. A failure here cannot tell a
	// wrong key from damage (AES-CFB, crypt.go:75), so it wraps ErrCorrupt.
	if primaryRaw != nil && !otherExists && !hasMagic(primaryRaw, MagicIndex) {
		decrypted, err := crypter.Decrypt(primaryRaw)
		if err != nil {
			return nil, fmt.Errorf("%w: wrong key or damaged index: %v", ErrCorrupt, err)
		}
		var tempIndex indexJson
		if err := json.Unmarshal(decrypted, &tempIndex); err != nil {
			return nil, fmt.Errorf("%w: wrong key or damaged index: %v", ErrCorrupt, err)
		}
		index := indexFromJSON(&tempIndex, cfg)
		index.legacyIndex = true // generation 0, goodRaw nil
		return index, nil
	}

	// Rule 4: copies exist but none is usable. Never an empty index here.
	return nil, fmt.Errorf("%w: no usable index copy", ErrCorrupt)
}

// rebuildFileMap re-points fileMap at the current files slice; any append or
// re-slice of files invalidates the stored pointers.
func (ix *Index) rebuildFileMap() {
	ix.fileMap = make(map[string]*FileMetadata, len(ix.files))
	for i := range ix.files {
		ix.fileMap[ix.files[i].Filename] = &ix.files[i]
	}
}

// NewIndex returns an empty index
func NewIndex(cfg *Config) *Index {
	// A nil cfg means the default configuration.
	if cfg == nil {
		cfg = NewDefaultConfig()
	}
	return &Index{
		files:           make([]FileMetadata, 0),
		blocks:          make(map[string]BlockMetadata),
		startBlock:      "",
		fileMap:         make(map[string]*FileMetadata),
		blockAllocation: make(map[string][]BlockLocation),
		config:          cfg,
		format:          formatRedundant,
		blockStripe:     make(map[string]stripeRef),
	}
}

// Save writes the index as a generation-numbered frame to every configured
// index copy, attempting all of them. If none succeeds, generation and
// goodRaw are restored and the joined write error is returned; if only some
// succeed, the index is saved but the error wraps ErrIndexDegraded.
func (ix *Index) Save(writer IndexWriter, crypter Crypter) error {
	ix.generation++

	jsonIndex := indexJson{
		Files:      ix.files,
		Blocks:     ix.blocks,
		StartBlock: ix.startBlock,
		Format:     ix.format,
		Stripes:    ix.stripes,
	}

	jsonBytes, err := json.Marshal(jsonIndex)
	if err != nil {
		ix.generation--
		return err
	}
	data, err := crypter.Encrypt(jsonBytes)
	if err != nil {
		ix.generation--
		return err
	}
	framed := frameIndex(ix.generation, data)

	var errs []error
	ok := 0
	copies := ix.config.indexCopies()
	for i := 0; i < copies; i++ {
		name := indexCopyName(ix.config.IndexFile, i)
		if err := writer.Write(name, framed); err != nil {
			errs = append(errs, fmt.Errorf("write %s: %w", name, err))
		} else {
			ok++
		}
	}
	switch {
	case ok == 0:
		// Nothing reached storage: older copies still match the old state.
		ix.generation--
		return errors.Join(errs...)
	case ok < copies:
		// The new index IS on storage, just in fewer copies than configured.
		ix.goodRaw = framed
		return fmt.Errorf("%w: %w", ErrIndexDegraded, errors.Join(errs...))
	default:
		ix.goodRaw = framed
		return nil
	}
}

// ListFiles returns a slice of all the files in the index.
// This slice is a copy of the internal store, so manipulations can be performed on it
func (ix *Index) ListFiles() []FileMetadata {
	files := make([]FileMetadata, len(ix.files))
	copy(files, ix.files)
	return files
}

// GetFile will read all blocks a file in the index is stored on, and assemble and return the unencrypted file
func (ix *Index) GetFile(filename string, destination io.Writer, reader BlockReader, crypter Crypter) error {
	fileMeta, ok := ix.fileMap[filename]
	if !ok {
		return errors.New("file does not exist in the index")
	}

	// Read-only blockIO: a block healed from its stripe stays in memory, and
	// nothing is ever written back here.
	bio := ix.newBlockIO(reader, nil, crypter)

	// Locations on the same block are consecutive, so one carried block
	// reads each distinct block exactly once.
	var cur *Block
	curName := ""
	for _, loc := range fileMeta.Blocks {
		if loc.Block != curName {
			block, err := bio.readBlock(loc.Block)
			if err != nil {
				return err
			}
			cur, curName = block, loc.Block
		}
		if _, err := destination.Write(cur.Bytes[loc.StartByte:loc.EndByte]); err != nil {
			return err
		}
	}

	return nil
}

// indexSnapshot is the state a failed AddFile goes back to (design §7a): a deep
// copy of the four fields AddFile changes before it commits, with nothing in it
// aliasing the live index.
//
// files and fileMap are deliberately absent: AddFile reaches them only after its
// flush returned nil, so no error path has touched them. Snapshotting them
// would mean rewriting committed file metadata on a path that must not.
type indexSnapshot struct {
	blocks          map[string]BlockMetadata
	startBlock      string
	stripes         []Stripe
	blockAllocation map[string][]BlockLocation
}

// snapshot deep-copies the mutable index state. Stripe name slices and
// allocation slices are copied element by element because both are grown in
// place: assignStripe appends to a live stripe's Data, and addBlockAllocations
// appends to a live allocation slice, either of which would clobber a snapshot
// that only copied the slice header.
func (ix *Index) snapshot() *indexSnapshot {
	s := &indexSnapshot{
		blocks:          make(map[string]BlockMetadata, len(ix.blocks)),
		startBlock:      ix.startBlock,
		stripes:         make([]Stripe, len(ix.stripes)),
		blockAllocation: make(map[string][]BlockLocation, len(ix.blockAllocation)),
	}
	for name, meta := range ix.blocks {
		s.blocks[name] = meta
	}
	for i, st := range ix.stripes {
		st.Data = append([]string(nil), st.Data...)
		st.Parity = append([]string(nil), st.Parity...)
		s.stripes[i] = st
	}
	for name, locs := range ix.blockAllocation {
		s.blockAllocation[name] = append([]BlockLocation(nil), locs...)
	}
	return s
}

// restore puts a snapshot back. It copies out of the snapshot rather than
// assigning its containers, so the snapshot stays pristine and two restores of
// one snapshot cannot share anything with each other or with the index.
// blockStripe is derived from ix.stripes, so it is rebuilt here.
func (ix *Index) restore(s *indexSnapshot) {
	blocks := make(map[string]BlockMetadata, len(s.blocks))
	for name, meta := range s.blocks {
		blocks[name] = meta
	}
	stripes := make([]Stripe, len(s.stripes))
	for i, st := range s.stripes {
		st.Data = append([]string(nil), st.Data...)
		st.Parity = append([]string(nil), st.Parity...)
		stripes[i] = st
	}
	alloc := make(map[string][]BlockLocation, len(s.blockAllocation))
	for name, locs := range s.blockAllocation {
		alloc[name] = append([]BlockLocation(nil), locs...)
	}

	ix.blocks = blocks
	ix.startBlock = s.startBlock
	ix.stripes = stripes
	ix.blockAllocation = alloc
	ix.rebuildStripeMap()
}

// rollback undoes a failed AddFile (design §7a): the index returns to snap, then
// every stripe whose flush was attempted gets its parity re-encoded from the
// bytes actually on storage, so parity matches the membership the restore put
// back. touched is taken from the blockIO before the restore, and a stripe at or
// past len(snap.stripes) is one this call created: restore dropped it, so
// re-syncing it would store parity for membership nothing lists.
//
// Re-syncing is best-effort: a failure is appended to err, keeping err's own
// identity reachable through errors.Is.
func (ix *Index) rollback(snap *indexSnapshot, touched []int, reader BlockReader, writer BlockWriter, err error) error {
	ix.restore(snap)
	for _, si := range touched {
		if si >= len(snap.stripes) {
			continue
		}
		if rerr := ix.rewriteParity(si, reader, writer); rerr != nil {
			err = fmt.Errorf("%w (parity re-sync of stripe %d also failed: %v)", err, si, rerr)
		}
	}
	return err
}

// AddFile will add a file to the index and write it to any blocks with space, creating new blocks as necessary
func (ix *Index) AddFile(file File, reader BlockReader, writer BlockWriter, crypter Crypter) error {
	// A stripe geometry that cannot be encoded must fail before the index
	// changes or anything is written.
	if ix.format == formatRedundant && ix.config.ParityShards > 0 {
		if _, err := ix.coder(ix.config.dataShards(), ix.config.ParityShards); err != nil {
			return err
		}
	}

	bio := ix.newBlockIO(reader, writer, crypter)

	// Design §7a: the index starts changing below this line, so the state to go
	// back to is taken here, and every error return after it goes through fail.
	snap := ix.snapshot()
	fail := func(err error) error {
		return ix.rollback(snap, bio.touchedStripes(), reader, writer, err)
	}

	blockLocations := make([]BlockLocation, 0)
	newBlocks := make(map[string]bool, 0)
	fileSize := file.Size()
	remainingSize := fileSize

	// Iterate through the blocks looking for open chunks
	var block *BlockMetadata
	if ix.startBlock == "" {
		block, _ = ix.nextBlock("")
		ix.startBlock = block.Filename
		newBlocks[block.Filename] = true
		bio.markFresh(block.Filename)
	} else {
		b := ix.blocks[ix.startBlock]
		block = &b
	}
	for remainingSize > 0 {
		locs, spaceFound := ix.findSpaceInBlock(block, int(remainingSize))
		remainingSize -= int64(spaceFound)
		blockLocations = append(blockLocations, locs...)
		ix.addBlockAllocations(block.Filename, locs)

		if remainingSize > 0 {
			var isNew bool
			block, isNew = ix.nextBlock(block.Filename)
			if isNew {
				newBlocks[block.Filename] = true
				bio.markFresh(block.Filename)
			}
		}
	}

	// Locations on one block are consecutive, so each distinct block is read
	// once, patched with all of its ranges, and staged once (design §7).
	var cur *Block
	curName := ""
	for _, loc := range blockLocations {
		if loc.Block != curName {
			if cur != nil {
				if err := bio.writeBlock(cur); err != nil {
					return fail(err)
				}
			}
			var err error
			if newBlocks[loc.Block] {
				cur, err = NewBlock(loc.Block, ix.blocks[loc.Block].Size)
			} else {
				cur, err = bio.readBlock(loc.Block)
			}
			if err != nil {
				return fail(err)
			}
			curName = loc.Block
		}

		buf := make([]byte, loc.EndByte-loc.StartByte)
		n, err := file.Read(buf)
		if err != nil {
			return fail(err)
		}
		if n != len(buf) {
			return fail(fmt.Errorf("expected to read %d bytes from file, only read %d bytes", len(buf), n))
		}
		if _, err = cur.Update(int(loc.StartByte), buf); err != nil {
			return fail(err)
		}
	}
	if cur != nil {
		if err := bio.writeBlock(cur); err != nil {
			return fail(err)
		}
	}

	// A new block no location was written to — the one a zero-size file
	// creates — still has to reach storage so parity covers it.
	for name := range newBlocks {
		used := false
		for _, loc := range blockLocations {
			if loc.Block == name {
				used = true
				break
			}
		}
		if used {
			continue
		}
		block, err := NewBlock(name, ix.blocks[name].Size)
		if err != nil {
			return fail(err)
		}
		if err := bio.writeBlock(block); err != nil {
			return fail(err)
		}
	}

	// The stripe's data and parity go to storage before the index lists the
	// file (design I3: errors return without a flush).
	if err := bio.flush(); err != nil {
		return fail(err)
	}

	ix.files = append(ix.files, FileMetadata{
		Filename: file.Name(),
		Size:     file.Size(),
		Blocks:   blockLocations,
	})
	ix.rebuildFileMap()

	return nil
}

func (ix *Index) addBlockAllocations(block string, newAllocations []BlockLocation) {
	bAlloc := append(ix.blockAllocation[block], newAllocations...)
	sort.Slice(bAlloc, func(i, j int) bool {
		return bAlloc[i].StartByte < bAlloc[j].StartByte
	})
	ix.blockAllocation[block] = bAlloc
}

func (ix *Index) findSpaceInBlock(block *BlockMetadata, space int) ([]BlockLocation, int) {
	remainingSize := int64(space)
	blockLocations := make([]BlockLocation, 0)

	allocations, ok := ix.blockAllocation[block.Filename]
	// If there are no allocations on this block, we can use as much of it as we need
	if !ok || len(allocations) == 0 {
		writeLength := remainingSize
		if writeLength > block.Size {
			writeLength = block.Size
		}
		remainingSize -= writeLength
		allocation := BlockLocation{
			Block:     block.Filename,
			StartByte: 0,
			EndByte:   writeLength,
		}
		blockLocations = append(blockLocations, allocation)
	} else {
		// Otherwise, look for gaps in the allocations of at least CHUNKSIZE,
		// and create allocations for bits of the file there
		last := int64(0)
		for _, allocation := range allocations {
			if allocation.StartByte-last >= int64(ix.config.ChunkSize) {
				// We can add a chunk
				chunkSize := allocation.StartByte - last
				if chunkSize > remainingSize {
					chunkSize = remainingSize
					if chunkSize == 0 {
						return blockLocations, space
					}
				}
				newAllocation := BlockLocation{
					Block:     block.Filename,
					StartByte: last,
					EndByte:   last + chunkSize,
				}
				blockLocations = append(blockLocations, newAllocation)
				remainingSize -= chunkSize
			}
			last = allocation.EndByte
		}

		// If we've found all the space we need, we can stop here
		if remainingSize == 0 {
			return blockLocations, space
		}

		// Check the end of the block for space
		if block.Size-last >= int64(ix.config.ChunkSize) {
			// We can add a chunk
			chunkSize := block.Size - last
			if chunkSize > remainingSize {
				chunkSize = remainingSize
				if chunkSize == 0 {
					return blockLocations, space
				}
			}
			newAllocation := BlockLocation{
				Block:     block.Filename,
				StartByte: last,
				EndByte:   last + chunkSize,
			}
			blockLocations = append(blockLocations, newAllocation)
			remainingSize -= chunkSize
		}
	}

	return blockLocations, space - int(remainingSize)
}

func (ix *Index) DeleteFile(filename string, reader BlockReader, writer BlockWriter, crypter Crypter, zeroOut bool) error {
	fileMeta, ok := ix.fileMap[filename]
	if !ok {
		return errors.New("file does not exist in the index")
	}

	var block *Block
	var err error
	// A zero-size file has no locations, so there is nothing to read or zero:
	// no block I/O at all, and no stripe to flush.
	zeroBlocks := zeroOut && len(fileMeta.Blocks) > 0
	var bio *blockIO
	if zeroBlocks {
		bio = ix.newBlockIO(reader, writer, crypter)
		block, err = bio.readBlock(fileMeta.Blocks[0].Block)
		if err != nil {
			return err
		}
	}
	for _, allocation := range fileMeta.Blocks {
		if zeroBlocks {
			if block.Filename != allocation.Block {
				err = bio.writeBlock(block)
				if err != nil {
					return err
				}
				block, err = bio.readBlock(allocation.Block)
				if err != nil {
					return err
				}
			}

			bytes := make([]byte, allocation.EndByte-allocation.StartByte)
			block.Update(int(allocation.StartByte), bytes)
		}

		allocations := ix.blockAllocation[allocation.Block]
		for idx, all := range allocations {
			if all.Block == allocation.Block && all.StartByte == allocation.StartByte && all.EndByte == allocation.EndByte {
				ix.blockAllocation[allocation.Block] = append(allocations[:idx], allocations[idx+1:]...)
				break
			}
		}
	}
	if zeroBlocks {
		err = bio.writeBlock(block)
		if err != nil {
			return err
		}
		// Zeroed data and its parity reach storage together.
		if err := bio.flush(); err != nil {
			return err
		}
	}

	delete(ix.fileMap, fileMeta.Filename)
	for i, f := range ix.files {
		if f.Filename == fileMeta.Filename {
			ix.files = append(ix.files[:i], ix.files[i+1:]...)
			break
		}
	}
	ix.rebuildFileMap()

	return nil
}

func (ix *Index) nextBlock(curBlock string) (*BlockMetadata, bool) {
	if curBlock == "" {
		newBlock := BlockMetadata{
			Filename: getNextBlockName(""),
			Size:     int64(ix.config.BlockSize),
			Next:     "",
		}
		ix.blocks[newBlock.Filename] = newBlock
		if ix.format == formatRedundant && ix.config.ParityShards > 0 {
			ix.assignStripe(newBlock.Filename, newBlock.Size)
		}
		return &newBlock, true
	}
	curBlockMeta := ix.blocks[curBlock]
	if curBlockMeta.Next != "" {
		nextBlock := ix.blocks[curBlockMeta.Next]
		return &nextBlock, false
	}

	curBlockMeta.Next = getNextBlockName(curBlock)
	ix.blocks[curBlock] = curBlockMeta
	newBlock := BlockMetadata{
		Filename: curBlockMeta.Next,
		Size:     int64(ix.config.BlockSize),
		Next:     "",
	}
	ix.blocks[newBlock.Filename] = newBlock
	if ix.format == formatRedundant && ix.config.ParityShards > 0 {
		ix.assignStripe(newBlock.Filename, newBlock.Size)
	}
	return &newBlock, true
}
