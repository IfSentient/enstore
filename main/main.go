package main

import (
	"bytes"
	"crypto/md5"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"io/ioutil"
	"os"
	"sort"
	"strings"

	"github.com/IfSentient/enstore"
)

type fileWrapper struct {
	file io.Reader
	size int64
	name string
}

func (f *fileWrapper) Read(b []byte) (int, error) {
	return f.file.Read(b)
}

func (f *fileWrapper) Size() int64 {
	return f.size
}

// Name is the name stored in the index: exactly the string -add-file was given,
// directory prefix included. -get-file and -delete-file look files up by that
// same string, so they have to be given it unchanged.
func (f *fileWrapper) Name() string {
	return f.name
}

type cliConfig struct {
	KeyFile  string
	StoreDir string
}

// run is the whole CLI: it writes to stdout and stderr and returns the exit code
// main() exits with. Every expected failure - bad flag, unreadable config, no
// key, missing file, a store that cannot be read or written, an index that
// cannot be found while blocks are there - is one line on stderr and exit 1.
func run(args []string, stdout, stderr io.Writer) int {
	// ContinueOnError, so a bad flag (or -h) prints its message on stderr and
	// comes back as an error instead of exiting the process out from under us.
	fs := flag.NewFlagSet("enstore", flag.ContinueOnError)
	fs.SetOutput(stderr)
	keyArg := fs.String("key", "", "key")
	keyFileArg := fs.String("keyfile", "", "key file")
	addFileArg := fs.String("add-file", "", "file to add")
	getFileArg := fs.String("get-file", "", "filename to retrieve")
	delFileArg := fs.String("delete-file", "", "filemame to delete")
	configFileArg := fs.String("config", "", "config file path")
	outputArg := fs.String("o", "", "output file")
	if err := fs.Parse(args); err != nil {
		return 1 // its usage text is already on stderr
	}

	// fail is how every expected error leaves: a line on stderr, exit 1.
	fail := func(err error) int {
		fmt.Fprintln(stderr, err)
		return 1
	}

	var cfg *enstore.Config
	var keyFile, storeDir string
	if *configFileArg != "" {
		var err error
		cfg, keyFile, storeDir, err = loadConfig(*configFileArg)
		if err != nil {
			return fail(err)
		}
	} else if _, err := os.Stat(enstore.ConfigfilePath); os.IsNotExist(err) {
		// No config file at all: plain defaults, so the store is the working
		// directory and the index is the default name.
		cfg = enstore.NewDefaultConfig()
	} else {
		// Look in the default config file location, "config.json"
		var err error
		cfg, keyFile, storeDir, err = loadConfig(enstore.ConfigfilePath)
		if err != nil {
			return fail(err)
		}
	}

	if *keyFileArg != "" {
		keyFile = *keyFileArg
	}

	var initialKey []byte
	if *keyArg != "" {
		initialKey = []byte(*keyArg)
	} else if keyFile != "" {
		var err error
		initialKey, err = ioutil.ReadFile(keyFile)
		if err != nil {
			return fail(fmt.Errorf("error reading key file: %w", err))
		}
	} else {
		return fail(fmt.Errorf("either -key or -keyfile is required or KeyFile must be specified in the config"))
	}

	// The key is the md5 of the key bytes, so any non-empty -key string makes a
	// valid AES-128 key.
	sum := md5.Sum(initialKey)
	crypter, err := enstore.NewAESCrypter(sum[:])
	if err != nil {
		return fail(err)
	}

	// A store of blocks whose index copies are all gone would otherwise look
	// like an empty store, report no files, and then be written into - leaving
	// blocks nothing can find. The library cannot see the directory, so this
	// check belongs to the CLI.
	if code := guardOrphanStore(storeDir, cfg.IndexFile, stderr, fail); code != 0 {
		return code
	}

	// File I/O
	blockInterfacer := enstore.LocalFileReadWriter{
		BasePath: storeDir,
	}

	// Index
	index, err := enstore.LoadIndex(&blockInterfacer, crypter, cfg)
	if err != nil {
		return fail(err)
	}

	if *addFileArg != "" {
		finfo, err := os.Stat(*addFileArg)
		if err != nil {
			return fail(err)
		}
		file, err := os.OpenFile(*addFileArg, os.O_RDONLY, 0644)
		if err != nil {
			return fail(err)
		}
		defer file.Close()

		if err := index.AddFile(&fileWrapper{file, finfo.Size(), *addFileArg}, &blockInterfacer, &blockInterfacer, crypter); err != nil {
			return fail(err)
		}
		// Nothing counts as stored until the index is on storage.
		if err := index.Save(&blockInterfacer, crypter); err != nil {
			return fail(err)
		}
		return 0
	}

	if *getFileArg != "" {
		if *outputArg != "" {
			// O_WRONLY|O_CREATE without O_TRUNC, kept deliberately: writing a
			// shorter file leaves the tail of whatever was there before.
			file, err := os.OpenFile(*outputArg, os.O_WRONLY|os.O_CREATE, 0644)
			if err != nil {
				return fail(err)
			}
			defer file.Close()
			if err := index.GetFile(*getFileArg, file, &blockInterfacer, crypter); err != nil {
				return fail(err)
			}
			return 0
		}
		// Without -o the bytes go to stdout as a decimal list, once and only
		// when the file was read. The old code deferred
		// fmt.Println(buffer.Bytes()), which printed the empty list the buffer
		// held at that moment - for every get, found or not.
		buffer := &bytes.Buffer{}
		if err := index.GetFile(*getFileArg, buffer, &blockInterfacer, crypter); err != nil {
			return fail(err)
		}
		fmt.Fprintln(stdout, buffer.Bytes())
		return 0
	}

	if *delFileArg != "" {
		if err := index.DeleteFile(*delFileArg, &blockInterfacer, &blockInterfacer, crypter, true); err != nil {
			return fail(err)
		}
		if err := index.Save(&blockInterfacer, crypter); err != nil {
			return fail(err)
		}
		return 0
	}

	fmt.Fprintln(stdout, "Files:")
	files := index.ListFiles()
	sort.Slice(files, func(i, j int) bool {
		return files[i].Filename < files[j].Filename
	})
	for _, file := range files {
		fmt.Fprintln(stdout, "\t"+file.Filename)
	}

	return 0
}

// guardOrphanStore returns 1, after printing on stderr, when the store holds
// block files but no index file of any kind; 0 means carry on. A store directory
// that does not exist yet is simply empty, but any other failure to list it is
// an error: the store cannot be judged safe to write to.
func guardOrphanStore(storeDir, indexFile string, stderr io.Writer, fail func(error) int) int {
	if indexFile == "" {
		indexFile = enstore.DefaultIndexfile
	}
	dir := storeDir
	if dir == "" {
		dir = "."
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return 0
		}
		return fail(err)
	}
	blocks, indexes := 0, 0
	for _, entry := range entries {
		name := entry.Name()
		switch {
		case name == indexFile || strings.HasPrefix(name, indexFile+"."):
			indexes++
		case isBlockName(name):
			blocks++
		}
	}
	if blocks > 0 && indexes == 0 {
		fmt.Fprintln(stderr, "enstore: index file(s) missing while block files exist in the store; restore an index copy from backup")
		return 1
	}
	return 0
}

// isBlockName reports whether name is exactly 64 hex characters, the shape both
// data block and parity shard files have.
func isBlockName(name string) bool {
	if len(name) != 64 {
		return false
	}
	_, err := hex.DecodeString(name)
	return err == nil
}

// LoadConfig attempts to load a JSON file at a path into a new default Config
func loadConfig(path string) (*enstore.Config, string, string, error) {
	cfg := enstore.NewDefaultConfig()
	bytes, err := ioutil.ReadFile(path)
	if err != nil {
		return nil, "", "", err
	}
	err = json.Unmarshal(bytes, cfg)
	if err != nil {
		return nil, "", "", err
	}
	ccfg := &cliConfig{}
	if err := json.Unmarshal(bytes, ccfg); err != nil {
		return nil, "", "", err
	}

	return cfg, ccfg.KeyFile, ccfg.StoreDir, nil
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}
