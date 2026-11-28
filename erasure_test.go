package enstore

import (
	"errors"
	"math/rand"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func popcount(x int) int {
	n := 0
	for x > 0 {
		n += x & 1
		x >>= 1
	}
	return n
}

// randShards builds k deterministic pseudo-random data shards of length n.
func randShards(k, n, seed int) [][]byte {
	rng := rand.New(rand.NewSource(int64(seed)))
	data := make([][]byte, k)
	for i := range data {
		data[i] = make([]byte, n)
		rng.Read(data[i])
	}
	return data
}

// copyShards deep-copies a shard set, keeping empty shards non-nil and nil
// shards nil.
func copyShards(src [][]byte) [][]byte {
	out := make([][]byte, len(src))
	for i, s := range src {
		if s == nil {
			continue
		}
		out[i] = make([]byte, len(s))
		copy(out[i], s)
	}
	return out
}

func TestErasureInvalidGeometry(t *testing.T) {
	for _, g := range [][2]int{{0, 1}, {-1, 2}, {1, 0}, {1, -1}, {200, 57}, {256, 1}, {300, 1}} {
		c, err := newErasureCoder(g[0], g[1])
		assert.Error(t, err, "geometry %v must fail", g)
		assert.Nil(t, c)
	}
	// K+M == 256 is valid.
	for _, g := range [][2]int{{1, 1}, {4, 1}, {3, 2}, {10, 4}, {200, 56}, {255, 1}} {
		c, err := newErasureCoder(g[0], g[1])
		assert.NoError(t, err, "geometry %v must succeed", g)
		if assert.NotNil(t, c) {
			assert.Equal(t, g[0], c.k)
			assert.Equal(t, g[1], c.m)
		}
	}
}

func TestErasureEncode(t *testing.T) {
	for _, g := range [][2]int{{1, 1}, {4, 1}, {3, 2}, {10, 4}} {
		c, err := newErasureCoder(g[0], g[1])
		require.NoError(t, err)

		// Wrong shard count.
		_, err = c.Encode(randShards(g[0]-1, 10, 1))
		assert.Error(t, err)

		// Unequal and nil shards are argument errors.
		if g[0] > 1 { // k == 1: one shard is trivially equal-length
			unequal := randShards(g[0], 10, 2)
			unequal[g[0]-1] = unequal[g[0]-1][:5]
			_, err = c.Encode(unequal)
			assert.Error(t, err)
		}
		nils := randShards(g[0], 10, 3)
		nils[0] = nil
		_, err = c.Encode(nils)
		assert.Error(t, err)

		// Encode leaves its input untouched and returns m correct shards.
		for _, n := range []int{0, 1, 100} {
			data := randShards(g[0], n, 4)
			saved := copyShards(data)
			parity, err := c.Encode(data)
			require.NoError(t, err)
			require.Len(t, parity, g[1])
			for i := range data {
				assert.Equal(t, saved[i], data[i], "input shard %d modified", i)
			}
			for j := range parity {
				require.NotNil(t, parity[j], "parity shard %d nil (n=%d)", j, n)
				require.Len(t, parity[j], n)
			}
		}
	}
}

func TestErasureReconstruct(t *testing.T) {
	geom := [][2]int{{1, 1}, {4, 1}, {3, 2}, {10, 4}}
	for _, g := range geom {
		k, m := g[0], g[1]
		c, err := newErasureCoder(k, m)
		require.NoError(t, err)
		for _, n := range []int{0, 1, 100} {
			data := randShards(k, n, 5)
			parity, err := c.Encode(data)
			require.NoError(t, err)

			// Expected bytes of every shard after recovery.
			want := append(append([][]byte(nil), data...), parity...)

			// Every subset of shards of size 0..m goes missing.
			for mask := 0; mask < 1<<(k+m); mask++ {
				if popcount(mask) > m {
					continue
				}
				shards := copyShards(want)
				// Address of the first byte of each present shard, to prove
				// Reconstruct neither replaces nor modifies present shards.
				presentAddr := make([]*byte, k+m)
				for i := 0; i < k+m; i++ {
					if mask&(1<<i) != 0 {
						shards[i] = nil
					} else if n > 0 {
						presentAddr[i] = &shards[i][0]
					}
				}
				require.NoError(t, c.Reconstruct(shards),
					"k=%d m=%d n=%d mask=%b", k, m, n, mask)
				for i := 0; i < k+m; i++ {
					require.NotNil(t, shards[i], "shard %d still nil, mask=%b", i, mask)
					assert.Equal(t, want[i], shards[i],
						"k=%d m=%d n=%d mask=%b shard %d", k, m, n, mask, i)
					// Present shards must be untouched: same slice, same bytes.
					if presentAddr[i] != nil {
						assert.True(t, presentAddr[i] == &shards[i][0],
							"present shard %d replaced or moved, mask=%b", i, mask)
					}
				}
			}
		}
	}
}

func TestErasureTooManyMissing(t *testing.T) {
	for _, g := range [][2]int{{1, 1}, {4, 1}, {3, 2}, {10, 4}} {
		k, m := g[0], g[1]
		c, err := newErasureCoder(k, m)
		require.NoError(t, err)
		data := randShards(k, 10, 6)
		parity, err := c.Encode(data)
		require.NoError(t, err)
		want := append(append([][]byte(nil), data...), parity...)

		// Several ways to lose exactly m+1 shards: first ones, last ones,
		// all parity plus one data.
		low := 0
		high := 0
		for i := 0; i < m+1; i++ {
			low |= 1 << i
			high |= 1 << (k + m - 1 - i)
		}
		// All parity shards plus the last data shard.
		parPlusOne := 0
		for j := 0; j < m; j++ {
			parPlusOne |= 1 << (k + j)
		}
		parPlusOne |= 1 << (k - 1)

		for _, mask := range []int{low, high, parPlusOne} {
			require.Equal(t, m+1, popcount(mask))
			require.Less(t, mask, 1<<(k+m))
			shards := copyShards(want)
			for i := 0; i < k+m; i++ {
				if mask&(1<<i) != 0 {
					shards[i] = nil
				}
			}
			err := c.Reconstruct(shards)
			assert.Error(t, err)
			assert.True(t, errors.Is(err, ErrUnrecoverable),
				"k=%d m=%d mask=%b: got %v", k, m, mask, err)
		}
	}
}

func TestErasurePresentShardsUnchanged(t *testing.T) {
	for _, g := range [][2]int{{4, 1}, {3, 2}, {10, 4}} {
		k, m := g[0], g[1]
		c, err := newErasureCoder(k, m)
		require.NoError(t, err)
		data := randShards(k, 50, 7)
		parity, err := c.Encode(data)
		require.NoError(t, err)
		want := append(append([][]byte(nil), data...), parity...)

		// Drop one data and one parity shard (for m >= 2) or one shard.
		drop := map[int]bool{1: true}
		if m >= 2 {
			drop[k+m-1] = true
		}
		shards := copyShards(want)
		for i := range drop {
			shards[i] = nil
		}
		present := copyShards(shards)
		require.NoError(t, c.Reconstruct(shards))
		for i := 0; i < k+m; i++ {
			if present[i] != nil {
				assert.Equal(t, present[i], shards[i], "present shard %d changed", i)
			} else {
				assert.Equal(t, want[i], shards[i], "recovered shard %d wrong", i)
			}
		}
	}
}
