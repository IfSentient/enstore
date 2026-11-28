package main

import (
	"bytes"
	"crypto/md5"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/IfSentient/enstore"
)

// Store settings used by every test: small enough that a test store is a few
// hundred bytes, big enough that files have to share and spill blocks.
const (
	testBlockSize     = 256
	testChunkSize     = 16
	testDataShards    = 3
	testParityShards  = 1
	testIndexCopies   = 3
	testKey           = "test-key"
	testIndexFileName = "index"
)

// runCLI runs the CLI in-process and hands back what it returned and printed.
// A panic in run is a test failure: every caller gets that check for free.
func runCLI(t *testing.T, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("run panicked: %v", r)
		}
	}()
	var out, errOut bytes.Buffer
	code = run(args, &out, &errOut)
	return code, out.String(), errOut.String()
}

// writeFile writes a source file to be added to a store and returns its path.
func writeFile(t *testing.T, dir, name string, data []byte) string {
	t.Helper()
	if err := os.MkdirAll(dir, 0755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

// writeKeyFile writes the key file run() reads. No trailing newline: run()
// hashes exactly these bytes, as md5.Sum([]byte(key)).
func writeKeyFile(t *testing.T, dir, key string) string {
	t.Helper()
	if err := os.MkdirAll(dir, 0755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "key")
	if err := os.WriteFile(path, []byte(key), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

// writeConfig writes the test config JSON and returns its path. The config
// lives next to the store, never inside it: block files and index copies must
// be the only things in StoreDir.
func writeConfig(t *testing.T, storeDir, keyFile string) string {
	t.Helper()
	cfg := struct {
		KeyFile      string `json:"keyfile"`
		StoreDir     string `json:"storeDir"`
		BlockSize    int    `json:"blocksize"`
		ChunkSize    int    `json:"chunksize"`
		DataShards   int    `json:"datashards"`
		ParityShards int    `json:"parityshards"`
		IndexCopies  int    `json:"indexcopies"`
	}{keyFile, storeDir, testBlockSize, testChunkSize, testDataShards, testParityShards, testIndexCopies}
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

// newStore creates an empty store directory plus the config and key file
// pointing at it. The store directory has to exist: LocalFileReadWriter.Write
// does not create parent directories.
func newStore(t *testing.T, key string) (storeDir, configPath, keyPath string) {
	t.Helper()
	root := t.TempDir()
	storeDir = filepath.Join(root, "store")
	if err := os.MkdirAll(storeDir, 0755); err != nil {
		t.Fatal(err)
	}
	keyPath = writeKeyFile(t, filepath.Join(root, "keys"), key)
	configPath = writeConfig(t, storeDir, keyPath)
	return storeDir, configPath, keyPath
}

// blockFiles returns the entries of dir named by exactly 64 hex characters,
// sorted: the same predicate run()'s orphan guard uses. Both data blocks and
// parity shards are named this way, so both are counted.
func blockFiles(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		if isBlockName(e.Name()) {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	return names
}

func indexCopyPaths(t *testing.T, storeDir string) []string {
	t.Helper()
	matches, err := filepath.Glob(filepath.Join(storeDir, testIndexFileName+"*"))
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(matches)
	return matches
}

// writeLegacyStore builds a store in the pre-redundancy format, using only the
// exported API: blocks stored raw (no frame, no parity), one file per block,
// and a single unframed index JSON at dir/index - never index.N, whose
// presence would make LoadIndex treat index as a damaged copy instead.
//
// Files are laid one after another over the chain of blocks, so they may share
// a block; EndByte is exclusive. Block.Update silently truncates a write that
// runs past the end of a block, so every chunk is clipped to the block and the
// accepted byte count is checked.
func writeLegacyStore(t *testing.T, dir, key string, files map[string][]byte) {
	t.Helper()
	sum := md5.Sum([]byte(key))
	crypter, err := enstore.NewAESCrypter(sum[:])
	if err != nil {
		t.Fatal(err)
	}

	names := make([]string, 0, len(files))
	total := 0
	for name, data := range files {
		names = append(names, name)
		total += len(data)
	}
	sort.Strings(names)

	count := (total + testBlockSize - 1) / testBlockSize
	if count < 1 {
		count = 1
	}
	blockNames := make([]string, count)
	blocks := make([]*enstore.Block, count)
	for i := range blockNames {
		blockSum := sha256.Sum256([]byte(fmt.Sprintf("blk%d", i)))
		blockNames[i] = hex.EncodeToString(blockSum[:])
		b, err := enstore.NewBlock(blockNames[i], testBlockSize)
		if err != nil {
			t.Fatal(err)
		}
		blocks[i] = b
	}

	indexFiles := make([]enstore.FileMetadata, 0, len(names))
	offset := 0 // running position in the chain of blocks
	for _, name := range names {
		data := files[name]
		var chunks []enstore.BlockLocation
		for placed := 0; placed < len(data); {
			i := (offset + placed) / testBlockSize
			start := (offset + placed) % testBlockSize
			want := testBlockSize - start
			if remaining := len(data) - placed; remaining < want {
				want = remaining
			}
			n, err := blocks[i].Update(start, data[placed:placed+want])
			if err != nil {
				t.Fatal(err)
			}
			if n != want {
				t.Fatalf("block %s accepted %d of %d bytes", blockNames[i], n, want)
			}
			chunks = append(chunks, enstore.BlockLocation{
				Block:     blockNames[i],
				StartByte: int64(start),
				EndByte:   int64(start + n),
			})
			placed += n
		}
		indexFiles = append(indexFiles, enstore.FileMetadata{
			Filename: name,
			Size:     int64(len(data)),
			Blocks:   chunks,
		})
		offset += len(data)
	}

	blocksMeta := make(map[string]enstore.BlockMetadata, count)
	for i, name := range blockNames {
		next := ""
		if i+1 < count {
			next = blockNames[i+1]
		}
		blocksMeta[name] = enstore.BlockMetadata{
			Filename: name,
			Size:     testBlockSize,
			Next:     next,
		}
	}

	rw := &enstore.LocalFileReadWriter{BasePath: dir}
	for _, b := range blocks {
		if err := enstore.WriteBlock(b, crypter, rw); err != nil {
			t.Fatal(err)
		}
	}

	// Old index shape: no format field, no stripes.
	raw, err := json.Marshal(struct {
		Files      []enstore.FileMetadata
		Blocks     map[string]enstore.BlockMetadata
		StartBlock string
	}{Files: indexFiles, Blocks: blocksMeta, StartBlock: blockNames[0]})
	if err != nil {
		t.Fatal(err)
	}
	encrypted, err := crypter.Encrypt(raw)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, testIndexFileName), encrypted, 0600); err != nil {
		t.Fatal(err)
	}
}

func listing(names ...string) string {
	var b strings.Builder
	b.WriteString("Files:\n")
	for _, name := range names {
		b.WriteString("\t" + name + "\n")
	}
	return b.String()
}

func TestRunAddFile(t *testing.T) {
	storeDir, configPath, _ := newStore(t, testKey)
	src := writeFile(t, filepath.Join(t.TempDir(), "src"), "a", []byte("hi"))

	code, stdout, stderr := runCLI(t, "-config", configPath, "-add-file", src)
	if code != 0 || stdout != "" {
		t.Fatalf("add: code %d stdout %q stderr %q", code, stdout, stderr)
	}

	if code, stdout, stderr := runCLI(t, "-config", configPath); code != 0 || stdout != listing(src) {
		t.Fatalf("list: code %d stdout %q want %q stderr %q", code, stdout, listing(src), stderr)
	}

	// One data block plus its parity shard; the file is far smaller than both.
	if got := blockFiles(t, storeDir); len(got) != 2 {
		t.Fatalf("block files: got %d (%v), want 2", len(got), got)
	}
	for _, name := range []string{"index", "index.1", "index.2"} {
		if _, err := os.Stat(filepath.Join(storeDir, name)); err != nil {
			t.Fatalf("index copy %s: %v", name, err)
		}
	}
}

func TestRunList(t *testing.T) {
	_, configPath, _ := newStore(t, testKey)

	// Empty store: a header and nothing else.
	if code, stdout, stderr := runCLI(t, "-config", configPath); code != 0 || stdout != "Files:\n" {
		t.Fatalf("empty list: code %d stdout %q want %q stderr %q", code, stdout, "Files:\n", stderr)
	}

	srcDir := filepath.Join(t.TempDir(), "src")
	pa := writeFile(t, srcDir, "a", []byte("aaa"))
	pb := writeFile(t, srcDir, "b", []byte("bbb"))
	for _, path := range []string{pa, pb} {
		if code, stdout, stderr := runCLI(t, "-config", configPath, "-add-file", path); code != 0 || stdout != "" {
			t.Fatalf("add %s: code %d stdout %q stderr %q", path, code, stdout, stderr)
		}
	}

	// Names are stored exactly as -add-file spelled them, so the listing shows
	// the full paths, in name order.
	code, stdout, stderr := runCLI(t, "-config", configPath)
	if code != 0 || stdout != listing(pa, pb) {
		t.Fatalf("list: code %d stdout %q want %q stderr %q", code, stdout, listing(pa, pb), stderr)
	}
}

func TestRunGetFile(t *testing.T) {
	_, configPath, _ := newStore(t, testKey)
	data := []byte("hi")
	src := writeFile(t, filepath.Join(t.TempDir(), "src"), "a", data)
	if code, _, stderr := runCLI(t, "-config", configPath, "-add-file", src); code != 0 {
		t.Fatalf("add: code %d stderr %q", code, stderr)
	}

	outPath := filepath.Join(t.TempDir(), "out")
	code, stdout, stderr := runCLI(t, "-config", configPath, "-get-file", src, "-o", outPath)
	if code != 0 || stdout != "" {
		t.Fatalf("get -o: code %d stdout %q stderr %q", code, stdout, stderr)
	}
	got, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, data) {
		t.Fatalf("output %q, want %q", got, data)
	}

	// Without -o the bytes go to stdout as a decimal list, and only on success.
	// Before this refactor the print was a deferred fmt.Println of an empty
	// buffer, so HEAD printed "[]" for every get, success or failure.
	code, stdout, stderr = runCLI(t, "-config", configPath, "-get-file", src)
	if want := fmt.Sprintln(data); code != 0 || stdout != want {
		t.Fatalf("get: code %d stdout %q want %q stderr %q", code, stdout, want, stderr)
	}
}

func TestRunDeleteFile(t *testing.T) {
	_, configPath, _ := newStore(t, testKey)
	srcDir := filepath.Join(t.TempDir(), "src")
	// Sizes chosen so a and b share a block and c spills onto the next ones.
	pa := writeFile(t, srcDir, "a.bin", bytes.Repeat([]byte("a"), 100))
	pb := writeFile(t, srcDir, "b.bin", bytes.Repeat([]byte("b"), 200))
	pc := writeFile(t, srcDir, "c.bin", bytes.Repeat([]byte("c"), 700))
	for _, path := range []string{pa, pb, pc} {
		if code, _, stderr := runCLI(t, "-config", configPath, "-add-file", path); code != 0 {
			t.Fatalf("add %s: code %d stderr %q", path, code, stderr)
		}
	}

	code, stdout, stderr := runCLI(t, "-config", configPath, "-delete-file", pb)
	if code != 0 || stdout != "" {
		t.Fatalf("delete: code %d stdout %q stderr %q", code, stdout, stderr)
	}

	code, stdout, stderr = runCLI(t, "-config", configPath)
	if code != 0 || stdout != listing(pa, pc) {
		t.Fatalf("list: code %d stdout %q want %q stderr %q", code, stdout, listing(pa, pc), stderr)
	}

	// The deleted name is gone: an error on stderr, nothing on stdout.
	code, stdout, stderr = runCLI(t, "-config", configPath, "-get-file", pb)
	if code != 1 || stdout != "" || stderr == "" {
		t.Fatalf("get deleted: code %d stdout %q stderr %q", code, stdout, stderr)
	}
}

func TestRunErrors(t *testing.T) {
	t.Run("missing file", func(t *testing.T) {
		_, configPath, _ := newStore(t, testKey)
		src := writeFile(t, filepath.Join(t.TempDir(), "src"), "a", []byte("aaa"))
		if code, _, stderr := runCLI(t, "-config", configPath, "-add-file", src); code != 0 {
			t.Fatalf("add: code %d stderr %q", code, stderr)
		}
		code, stdout, stderr := runCLI(t, "-config", configPath, "-get-file", "nosuchfile")
		if code != 1 || stdout != "" || stderr == "" {
			t.Fatalf("code %d stdout %q stderr %q", code, stdout, stderr)
		}
	})

	t.Run("missing key", func(t *testing.T) {
		storeDir := filepath.Join(t.TempDir(), "store")
		if err := os.MkdirAll(storeDir, 0755); err != nil {
			t.Fatal(err)
		}
		configPath := writeConfig(t, storeDir, "")
		code, stdout, stderr := runCLI(t, "-config", configPath)
		if code != 1 || stdout != "" || !strings.Contains(stderr, "key") {
			t.Fatalf("code %d stdout %q stderr %q", code, stdout, stderr)
		}
	})

	t.Run("bad config path", func(t *testing.T) {
		code, stdout, stderr := runCLI(t, "-config", "/nonexistent/path/config.json", "-key", testKey)
		if code != 1 || stdout != "" || stderr == "" {
			t.Fatalf("code %d stdout %q stderr %q", code, stdout, stderr)
		}
	})

	t.Run("unreadable config", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "config.json")
		if err := os.WriteFile(path, []byte("{not json"), 0600); err != nil {
			t.Fatal(err)
		}
		code, stdout, stderr := runCLI(t, "-config", path, "-key", testKey)
		if code != 1 || stdout != "" || stderr == "" {
			t.Fatalf("code %d stdout %q stderr %q", code, stdout, stderr)
		}
	})

	t.Run("unknown flag", func(t *testing.T) {
		code, stdout, stderr := runCLI(t, "-nosuchflag")
		if code != 1 || stdout != "" || stderr == "" {
			t.Fatalf("code %d stdout %q stderr %q", code, stdout, stderr)
		}
	})

	// flag.ErrHelp is just another parse failure here, so -h exits 1 with its
	// usage on stderr instead of the old exit 2.
	t.Run("help", func(t *testing.T) {
		code, stdout, stderr := runCLI(t, "-h")
		if code != 1 || stdout != "" || !strings.Contains(stderr, "-add-file") {
			t.Fatalf("code %d stdout %q stderr %q", code, stdout, stderr)
		}
	})

	t.Run("missing key file", func(t *testing.T) {
		storeDir := filepath.Join(t.TempDir(), "store")
		if err := os.MkdirAll(storeDir, 0755); err != nil {
			t.Fatal(err)
		}
		configPath := writeConfig(t, storeDir, filepath.Join(t.TempDir(), "absent"))
		code, stdout, stderr := runCLI(t, "-config", configPath)
		if code != 1 || stdout != "" || !strings.Contains(stderr, "key") {
			t.Fatalf("code %d stdout %q stderr %q", code, stdout, stderr)
		}
	})
}

// TestRunNoConfigFile is the only test that uses the default config: with no
// config.json in the working directory the store is the working directory
// itself, so the defaults apply (5 MB blocks) and one small add writes a data
// block and its parity shard, about 10 MB.
func TestRunNoConfigFile(t *testing.T) {
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.Chdir(cwd); err != nil {
			t.Fatal(err)
		}
	})
	if _, err := os.Stat(enstore.ConfigfilePath); !os.IsNotExist(err) {
		t.Fatalf("expected no %s in %s", enstore.ConfigfilePath, dir)
	}

	src := writeFile(t, filepath.Join(dir, "src"), "a", []byte("hi"))
	// -key is hashed with md5, so any non-empty string is a valid AES-128 key.
	if code, stdout, stderr := runCLI(t, "-key", "k", "-add-file", src); code != 0 || stdout != "" {
		t.Fatalf("add: code %d stdout %q stderr %q", code, stdout, stderr)
	}

	code, stdout, stderr := runCLI(t, "-key", "k")
	if code != 0 || stdout != listing(src) {
		t.Fatalf("list: code %d stdout %q want %q stderr %q", code, stdout, listing(src), stderr)
	}
}

func TestRunLegacyStore(t *testing.T) {
	root := t.TempDir()
	storeDir := filepath.Join(root, "store")
	if err := os.MkdirAll(storeDir, 0755); err != nil {
		t.Fatal(err)
	}
	contents := map[string][]byte{
		"a": bytes.Repeat([]byte("a"), 200), // blocks 0
		"b": bytes.Repeat([]byte("b"), 100), // blocks 0 and 1: shares a block with a
		"c": bytes.Repeat([]byte("c"), 600), // blocks 1 through 3
	}
	writeLegacyStore(t, storeDir, testKey, contents)
	keyPath := writeKeyFile(t, filepath.Join(root, "keys"), testKey)
	configPath := writeConfig(t, storeDir, keyPath)

	// A legacy store is read as it stands, before any add upgrades it.
	code, stdout, stderr := runCLI(t, "-config", configPath)
	if code != 0 || stdout != listing("a", "b", "c") {
		t.Fatalf("list: code %d stdout %q want %q stderr %q", code, stdout, listing("a", "b", "c"), stderr)
	}
	for name, want := range contents {
		outPath := filepath.Join(t.TempDir(), "out")
		code, stdout, stderr := runCLI(t, "-config", configPath, "-get-file", name, "-o", outPath)
		if code != 0 || stdout != "" {
			t.Fatalf("get %s: code %d stdout %q stderr %q", name, code, stdout, stderr)
		}
		got, err := os.ReadFile(outPath)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("file %s: got %d bytes, want %d", name, len(got), len(want))
		}
	}

	// Adding to a legacy store keeps the old files readable. Added names are
	// stored as given, so the listing mixes the bare legacy names with the full
	// path of the new file; assert membership rather than one fixed listing.
	src := writeFile(t, filepath.Join(t.TempDir(), "src"), "new", []byte("brand new"))
	if code, stdout, stderr := runCLI(t, "-config", configPath, "-add-file", src); code != 0 || stdout != "" {
		t.Fatalf("add: code %d stdout %q stderr %q", code, stdout, stderr)
	}

	code, stdout, stderr = runCLI(t, "-config", configPath)
	if code != 0 {
		t.Fatalf("list: code %d stderr %q", code, stderr)
	}
	written := map[string]bool{"a": false, "b": false, "c": false, src: false}
	for _, line := range strings.Split(strings.TrimSuffix(stdout, "\n"), "\n") {
		delete(written, strings.TrimPrefix(line, "\t"))
	}
	for name := range written {
		t.Errorf("listing is missing %q: %q", name, stdout)
	}

	outPath := filepath.Join(t.TempDir(), "out")
	if code, _, stderr := runCLI(t, "-config", configPath, "-get-file", src, "-o", outPath); code != 0 {
		t.Fatalf("get %s: code %d stderr %q", src, code, stderr)
	}
	got, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "brand new" {
		t.Fatalf("added file reads %q", got)
	}
	for name, want := range contents {
		outPath := filepath.Join(t.TempDir(), "out")
		if code, _, stderr := runCLI(t, "-config", configPath, "-get-file", name, "-o", outPath); code != 0 {
			t.Fatalf("re-get %s: code %d stderr %q", name, code, stderr)
		}
		got, err := os.ReadFile(outPath)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Errorf("legacy file %s changed after add", name)
		}
	}
}

func TestRunOrphanGuard(t *testing.T) {
	storeDir, configPath, _ := newStore(t, testKey)
	src := writeFile(t, filepath.Join(t.TempDir(), "src"), "a", []byte("hi"))
	if code, _, stderr := runCLI(t, "-config", configPath, "-add-file", src); code != 0 {
		t.Fatalf("add: code %d stderr %q", code, stderr)
	}
	if len(blockFiles(t, storeDir)) == 0 {
		t.Fatal("store has no block files")
	}
	for _, path := range indexCopyPaths(t, storeDir) {
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
	}

	// Blocks without any index copy: every action refuses, including a plain
	// listing, and none of them writes an index back.
	second := writeFile(t, filepath.Join(t.TempDir(), "src2"), "b", []byte("hi"))
	actions := [][]string{
		{},
		{"-get-file", src},
		{"-delete-file", src},
		{"-add-file", second},
	}
	for _, action := range actions {
		args := append([]string{"-config", configPath}, action...)
		code, stdout, stderr := runCLI(t, args...)
		if code != 1 || stdout != "" {
			t.Fatalf("%v: code %d stdout %q stderr %q", action, code, stdout, stderr)
		}
		if !strings.Contains(stderr, "index") || !strings.Contains(stderr, "restore") {
			t.Fatalf("%v: stderr %q, want the guard message", action, stderr)
		}
		if got := indexCopyPaths(t, storeDir); len(got) != 0 {
			t.Fatalf("%v: guard wrote %v", action, got)
		}
	}
}

func TestRunEmptyStoreDir(t *testing.T) {
	_, configPath, _ := newStore(t, testKey)
	code, stdout, stderr := runCLI(t, "-config", configPath)
	if code != 0 || stdout != "Files:\n" {
		t.Fatalf("code %d stdout %q want %q stderr %q", code, stdout, "Files:\n", stderr)
	}

	// A store directory that does not exist yet is just as empty. Listing only:
	// LocalFileReadWriter.Write creates no parents, so writing there fails.
	root := t.TempDir()
	storeDir := filepath.Join(root, "absent")
	missingConfig := writeConfig(t, storeDir, writeKeyFile(t, root, testKey))
	code, stdout, stderr = runCLI(t, "-config", missingConfig)
	if code != 0 || stdout != "Files:\n" {
		t.Fatalf("absent dir: code %d stdout %q want %q stderr %q", code, stdout, "Files:\n", stderr)
	}
}

// testData makes n bytes whose value varies with position, so a flipped byte
// or a mis-reconstructed block changes the file.
func testData(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i*7 + i/13)
	}
	return b
}

// addOneFile adds a single 600-byte file, which fits in exactly K=3 data
// blocks, so the store ends up with one stripe of 3 data + 1 parity: four
// block files, any of them in the same stripe. That is what lets these tests
// treat "any one block file" as recoverable and "any two" as not, without
// being able to read the index.
// It returns the bytes and the stored name (exactly what -add-file was given).
func addOneFile(t *testing.T, configPath string) (data []byte, name string) {
	t.Helper()
	data = testData(600)
	src := writeFile(t, filepath.Join(t.TempDir(), "src"), "data.bin", data)
	if code, stdout, stderr := runCLI(t, "-config", configPath, "-add-file", src); code != 0 || stdout != "" {
		t.Fatalf("add: code %d stdout %q stderr %q", code, stdout, stderr)
	}
	return data, src
}

// reportHasDamage reports whether a -verify/-repair report names any damage;
// the summary line mentions "damaged" even for a clean store, so look at the
// per-item lines only.
func reportHasDamage(stdout string) bool {
	for _, line := range strings.Split(stdout, "\n") {
		if strings.HasPrefix(line, "damaged ") || strings.HasPrefix(line, "unrecoverable ") ||
			strings.HasPrefix(line, "stale parity") {
			return true
		}
	}
	return false
}

func TestFlagsMutuallyExclusive(t *testing.T) {
	storeDir, configPath, _ := newStore(t, testKey)
	src := writeFile(t, filepath.Join(t.TempDir(), "src"), "a", []byte("hi"))

	pairs := [][]string{
		{"-verify", "-repair"},
		{"-repair", "-upgrade"},
		{"-verify", "-upgrade"},
		{"-verify", "-delete-file", src},
		{"-add-file", src, "-get-file", src},
		{"-get-file", src, "-delete-file", src},
	}
	for _, action := range pairs {
		args := append([]string{"-config", configPath}, action...)
		code, stdout, stderr := runCLI(t, args...)
		if code != 1 || stdout != "" || !strings.Contains(stderr, "action") {
			t.Fatalf("%v: code %d stdout %q stderr %q", action, code, stdout, stderr)
		}
	}

	// The refusal happens before the store is touched.
	if got := blockFiles(t, storeDir); len(got) != 0 {
		t.Fatalf("store written to: %v", got)
	}
	if got := indexCopyPaths(t, storeDir); len(got) != 0 {
		t.Fatalf("store written to: %v", got)
	}
}

func TestFlagsVerifyClean(t *testing.T) {
	_, configPath, _ := newStore(t, testKey)

	// Empty store: nothing to damage.
	if code, stdout, stderr := runCLI(t, "-config", configPath, "-verify"); code != 0 || reportHasDamage(stdout) || stderr != "" {
		t.Fatalf("empty: code %d stdout %q stderr %q", code, stdout, stderr)
	}

	addOneFile(t, configPath)
	code, stdout, stderr := runCLI(t, "-config", configPath, "-verify")
	if code != 0 || stderr != "" {
		t.Fatalf("clean store: code %d stdout %q stderr %q", code, stdout, stderr)
	}
	if reportHasDamage(stdout) || !strings.Contains(stdout, "store OK") {
		t.Fatalf("report %q, want a clean summary", stdout)
	}
}

func TestFlagsBlockLoss(t *testing.T) {
	storeDir, configPath, _ := newStore(t, testKey)
	data, name := addOneFile(t, configPath)

	blocks := blockFiles(t, storeDir)
	if len(blocks) != 4 {
		t.Fatalf("block files: got %d (%v), want 4 (one stripe of 3 data + 1 parity)", len(blocks), blocks)
	}

	for _, victim := range blocks {
		t.Run(victim[:8], func(t *testing.T) {
			if err := os.Remove(filepath.Join(storeDir, victim)); err != nil {
				t.Fatal(err)
			}

			// Reads recover the lost block from parity.
			outPath := filepath.Join(t.TempDir(), "out")
			if code, stdout, stderr := runCLI(t, "-config", configPath, "-get-file", name, "-o", outPath); code != 0 || stdout != "" {
				t.Fatalf("get: code %d stdout %q stderr %q", code, stdout, stderr)
			}
			if got, err := os.ReadFile(outPath); err != nil || !bytes.Equal(got, data) {
				t.Fatalf("recovered file wrong (%v)", err)
			}

			// Verify names the missing block and fails.
			code, stdout, stderr := runCLI(t, "-config", configPath, "-verify")
			if code != 1 || !reportHasDamage(stdout) || !strings.Contains(stdout, victim) || stderr != "" {
				t.Fatalf("verify: code %d stdout %q stderr %q", code, stdout, stderr)
			}

			// Repair rebuilds it byte-identically.
			code, stdout, stderr = runCLI(t, "-config", configPath, "-repair")
			if code != 0 || !strings.Contains(stdout, "rebuilt "+victim) || stderr != "" {
				t.Fatalf("repair: code %d stdout %q stderr %q", code, stdout, stderr)
			}
			if got := blockFiles(t, storeDir); len(got) != 4 {
				t.Fatalf("after repair: %v", got)
			}

			code, stdout, stderr = runCLI(t, "-config", configPath, "-verify")
			if code != 0 || reportHasDamage(stdout) || stderr != "" {
				t.Fatalf("re-verify: code %d stdout %q stderr %q", code, stdout, stderr)
			}

			outPath = filepath.Join(t.TempDir(), "out")
			if code, _, stderr := runCLI(t, "-config", configPath, "-get-file", name, "-o", outPath); code != 0 {
				t.Fatalf("re-get: code %d stderr %q", code, stderr)
			}
			if got, err := os.ReadFile(outPath); err != nil || !bytes.Equal(got, data) {
				t.Fatalf("file wrong after repair (%v)", err)
			}
		})
	}
}

func TestFlagsBlockCorrupt(t *testing.T) {
	storeDir, configPath, _ := newStore(t, testKey)
	data, name := addOneFile(t, configPath)

	blocks := blockFiles(t, storeDir)
	if len(blocks) != 4 {
		t.Fatalf("block files: got %d (%v), want 4", len(blocks), blocks)
	}
	victim := blocks[0]
	path := filepath.Join(storeDir, victim)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) < 20 {
		t.Fatalf("block file too short: %d bytes", len(raw))
	}
	raw[len(raw)/2] ^= 0xff // one flipped byte inside the frame body
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}

	// The frame's checksum catches it: verify fails naming the block.
	code, stdout, stderr := runCLI(t, "-config", configPath, "-verify")
	if code != 1 || !reportHasDamage(stdout) || !strings.Contains(stdout, victim) || stderr != "" {
		t.Fatalf("verify: code %d stdout %q stderr %q", code, stdout, stderr)
	}

	code, stdout, stderr = runCLI(t, "-config", configPath, "-repair")
	if code != 0 || !strings.Contains(stdout, "rebuilt "+victim) || stderr != "" {
		t.Fatalf("repair: code %d stdout %q stderr %q", code, stdout, stderr)
	}

	if code, stdout, stderr := runCLI(t, "-config", configPath, "-verify"); code != 0 || reportHasDamage(stdout) || stderr != "" {
		t.Fatalf("re-verify: code %d stdout %q stderr %q", code, stdout, stderr)
	}

	outPath := filepath.Join(t.TempDir(), "out")
	if code, _, stderr := runCLI(t, "-config", configPath, "-get-file", name, "-o", outPath); code != 0 {
		t.Fatalf("get: code %d stderr %q", code, stderr)
	}
	if got, err := os.ReadFile(outPath); err != nil || !bytes.Equal(got, data) {
		t.Fatalf("file wrong after repair (%v)", err)
	}
}

func TestFlagsIndexCopy(t *testing.T) {
	// A missing copy and a corrupt one are the same damage to Verify.
	cases := map[string]func(t *testing.T, path string){
		"deleted": func(t *testing.T, path string) {
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
		},
		"corrupted": func(t *testing.T, path string) {
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			raw[len(raw)/2] ^= 0xff
			if err := os.WriteFile(path, raw, 0600); err != nil {
				t.Fatal(err)
			}
		},
	}
	for caseName, damage := range cases {
		t.Run(caseName, func(t *testing.T) {
			storeDir, configPath, _ := newStore(t, testKey)
			data, fileName := addOneFile(t, configPath)

			victim := filepath.Join(storeDir, "index.1")
			if caseName == "corrupted" {
				victim = filepath.Join(storeDir, "index.2")
			}
			damage(t, victim)

			// A copy is damage like any block: verify fails and names it.
			code, stdout, stderr := runCLI(t, "-config", configPath, "-verify")
			if code != 1 || !strings.Contains(stdout, "damaged index") || !strings.Contains(stdout, "index.") || stderr != "" {
				t.Fatalf("verify: code %d stdout %q stderr %q", code, stdout, stderr)
			}

			code, stdout, stderr = runCLI(t, "-config", configPath, "-repair")
			if code != 0 || !strings.Contains(stdout, "rebuilt index.") || stderr != "" {
				t.Fatalf("repair: code %d stdout %q stderr %q", code, stdout, stderr)
			}
			raw, err := os.ReadFile(victim)
			if err != nil {
				t.Fatalf("copy not restored: %v", err)
			}
			if len(raw) == 0 {
				t.Fatal("restored copy is empty")
			}

			if code, stdout, stderr := runCLI(t, "-config", configPath, "-verify"); code != 0 || reportHasDamage(stdout) || stderr != "" {
				t.Fatalf("re-verify: code %d stdout %q stderr %q", code, stdout, stderr)
			}

			// The store still reads after the copy round trip.
			outPath := filepath.Join(t.TempDir(), "out")
			if code, _, stderr := runCLI(t, "-config", configPath, "-get-file", fileName, "-o", outPath); code != 0 {
				t.Fatalf("get: code %d stderr %q", code, stderr)
			}
			if got, err := os.ReadFile(outPath); err != nil || !bytes.Equal(got, data) {
				t.Fatalf("file wrong (%v)", err)
			}
		})
	}
}

func TestFlagsTwoBlocksLost(t *testing.T) {
	storeDir, configPath, _ := newStore(t, testKey)
	_, name := addOneFile(t, configPath)

	blocks := blockFiles(t, storeDir)
	if len(blocks) != 4 {
		t.Fatalf("block files: got %d (%v), want 4", len(blocks), blocks)
	}
	// Any two of the four are in the same stripe, past its 1 parity shard.
	for _, victim := range blocks[:2] {
		if err := os.Remove(filepath.Join(storeDir, victim)); err != nil {
			t.Fatal(err)
		}
	}

	code, stdout, stderr := runCLI(t, "-config", configPath, "-repair")
	if code != 1 || !strings.Contains(stdout, "unrecoverable") || !strings.Contains(stdout, "affected file") {
		t.Fatalf("repair: code %d stdout %q stderr %q", code, stdout, stderr)
	}

	outPath := filepath.Join(t.TempDir(), "out")
	if code, stdout, stderr := runCLI(t, "-config", configPath, "-get-file", name, "-o", outPath); code != 1 || stdout != "" || stderr == "" {
		t.Fatalf("get: code %d stdout %q stderr %q", code, stdout, stderr)
	}
}

func TestFlagsLegacyUpgrade(t *testing.T) {
	root := t.TempDir()
	storeDir := filepath.Join(root, "store")
	if err := os.MkdirAll(storeDir, 0755); err != nil {
		t.Fatal(err)
	}
	data := testData(600) // 3 legacy blocks, one stripe after the upgrade
	writeLegacyStore(t, storeDir, testKey, map[string][]byte{"f": data})
	configPath := writeConfig(t, storeDir, writeKeyFile(t, filepath.Join(root, "keys"), testKey))

	// A legacy store verifies clean: its blocks are unprotected advice and a
	// legacy index is advice too, neither is damage.
	if got := blockFiles(t, storeDir); len(got) != 3 {
		t.Fatalf("legacy block files: %v", got)
	}
	code, stdout, stderr := runCLI(t, "-config", configPath, "-verify")
	if code != 0 || reportHasDamage(stdout) || stderr != "" {
		t.Fatalf("verify legacy: code %d stdout %q stderr %q", code, stdout, stderr)
	}

	code, stdout, stderr = runCLI(t, "-config", configPath, "-upgrade")
	if code != 0 || stderr != "" {
		t.Fatalf("upgrade: code %d stdout %q stderr %q", code, stdout, stderr)
	}
	if got := blockFiles(t, storeDir); len(got) != 4 {
		t.Fatalf("after upgrade: %d block files (%v), want 3 data + 1 parity", len(got), got)
	}
	for _, name := range []string{"index", "index.1", "index.2"} {
		if _, err := os.Stat(filepath.Join(storeDir, name)); err != nil {
			t.Fatalf("index copy %s after upgrade: %v", name, err)
		}
	}

	if code, stdout, stderr := runCLI(t, "-config", configPath, "-verify"); code != 0 || reportHasDamage(stdout) || stderr != "" {
		t.Fatalf("verify upgraded: code %d stdout %q stderr %q", code, stdout, stderr)
	}

	outPath := filepath.Join(t.TempDir(), "out")
	if code, _, stderr := runCLI(t, "-config", configPath, "-get-file", "f", "-o", outPath); code != 0 {
		t.Fatalf("get: code %d stderr %q", code, stderr)
	}
	if got, err := os.ReadFile(outPath); err != nil || !bytes.Equal(got, data) {
		t.Fatalf("upgraded file wrong (%v)", err)
	}

	// Block redundancy is live: a lost block now rebuilds.
	blocks := blockFiles(t, storeDir)
	if err := os.Remove(filepath.Join(storeDir, blocks[0])); err != nil {
		t.Fatal(err)
	}
	outPath = filepath.Join(t.TempDir(), "out")
	if code, _, stderr := runCLI(t, "-config", configPath, "-get-file", "f", "-o", outPath); code != 0 {
		t.Fatalf("get after loss: code %d stderr %q", code, stderr)
	}
	if got, err := os.ReadFile(outPath); err != nil || !bytes.Equal(got, data) {
		t.Fatalf("recovered file wrong (%v)", err)
	}
	if code, stdout, stderr := runCLI(t, "-config", configPath, "-repair"); code != 0 || !strings.Contains(stdout, "rebuilt "+blocks[0]) || stderr != "" {
		t.Fatalf("repair: code %d stdout %q stderr %q", code, stdout, stderr)
	}
	if code, stdout, stderr := runCLI(t, "-config", configPath, "-verify"); code != 0 || reportHasDamage(stdout) || stderr != "" {
		t.Fatalf("final verify: code %d stdout %q stderr %q", code, stdout, stderr)
	}
}
