package enstore

import "fmt"

// Systematic Reed-Solomon erasure coder over GF(2^8) with primitive
// polynomial 0x11d. The encoding matrix is [I; C] with the Cauchy parity
// rows C[j][i] = inv(j XOR (M+i)) (j < M, i < K); every square submatrix of
// [I; C] is invertible, so any K of the K+M shards recover the data.
//
// GF multiply uses the plain log/exp tables,
// gfMul(a,b) = exp[(log[a]+log[b]) mod 255]; per-coefficient 256-byte
// multiply tables were considered and rejected: the log/exp form is simpler
// to get right and fast enough for 5 MB blocks.
//
// Encode and Reconstruct require non-nil, equal-length shard slices; a
// Encode requires non-nil, equal-length shards. Reconstruct reads nil as
// "missing". A zero-length shard is a valid empty stripe position.

// gfPolynomial is the primitive polynomial of GF(2^8).
const gfPolynomial = 0x11d

var (
	// gfExp[i] = 2^i in GF(2^8); filled past 255 so log sums up to 508
	// need no modular reduction.
	gfExp [512]byte
	// gfLog[x] = discrete log base 2 of x (x != 0).
	gfLog [256]byte
)

func init() {
	x := byte(1)
	for i := 0; i < 255; i++ {
		gfExp[i] = x
		gfLog[x] = byte(i)
		// Multiply by the generator 2, reducing by 0x11d when bit 7 carries out.
		if x&0x80 != 0 {
			x = (x << 1) ^ (gfPolynomial & 0xff)
		} else {
			x <<= 1
		}
	}
	for i := 255; i < len(gfExp); i++ {
		gfExp[i] = gfExp[i-255]
	}
}

// gfMul multiplies two field elements.
func gfMul(a, b byte) byte {
	if a == 0 || b == 0 {
		return 0
	}
	return gfExp[int(gfLog[a])+int(gfLog[b])]
}

// gfInv returns the multiplicative inverse of a. Panics on 0, which cannot
// occur in correct use (Cauchy matrix entries never divide by zero).
func gfInv(a byte) byte {
	if a == 0 {
		panic("enstore: zero has no inverse in GF(2^8)")
	}
	return gfExp[255-gfLog[a]]
}

// erasureCoder encodes K data shards into M parity shards.
type erasureCoder struct {
	k, m   int
	parity [][]byte // m x k Cauchy coefficients
}

// newErasureCoder builds a coder for geometry K data + M parity shards.
// Requires K >= 1, M >= 1 and K+M <= 256.
func newErasureCoder(k, m int) (*erasureCoder, error) {
	if k < 1 || m < 1 {
		return nil, fmt.Errorf("enstore: invalid erasure geometry K=%d M=%d", k, m)
	}
	if k+m > 256 {
		return nil, fmt.Errorf("enstore: invalid erasure geometry K=%d M=%d: K+M exceeds 256", k, m)
	}
	c := &erasureCoder{k: k, m: m, parity: make([][]byte, m)}
	for j := 0; j < m; j++ {
		row := make([]byte, k)
		for i := 0; i < k; i++ {
			// j < m <= m+i, so j XOR (m+i) is never 0.
			row[i] = gfInv(byte(j ^ (m + i)))
		}
		c.parity[j] = row
	}
	return c, nil
}

// Encode computes M parity shards from K equal-length data shards. The
// input shards are only read.
func (c *erasureCoder) Encode(data [][]byte) ([][]byte, error) {
	if len(data) != c.k {
		return nil, fmt.Errorf("enstore: Encode needs %d data shards, got %d", c.k, len(data))
	}
	n, err := shardLength(data, false)
	if err != nil {
		return nil, err
	}
	parity := make([][]byte, c.m)
	for j := 0; j < c.m; j++ {
		p := make([]byte, n)
		for i := 0; i < c.k; i++ {
			for b := 0; b < n; b++ {
				p[b] ^= gfMul(c.parity[j][i], data[i][b])
			}
		}
		parity[j] = p
	}
	return parity, nil
}

// Reconstruct takes K+M shards (data first, then parity); nil means
// missing. Non-nil shards must all have the same length. Missing shards are
// allocated and stored into the slice in place; present shards are never
// modified. Fewer than K present shards yields an error wrapping
// ErrUnrecoverable.
func (c *erasureCoder) Reconstruct(shards [][]byte) error {
	if len(shards) != c.k+c.m {
		return fmt.Errorf("enstore: Reconstruct needs %d shards, got %d", c.k+c.m, len(shards))
	}
	n, err := shardLength(shards, true) // nil entries are the missing shards
	if err != nil {
		return err
	}
	// Collect indices of the first K present shards; any K of the K+M
	// encoding rows are invertible, so the choice does not matter.
	chosen := make([]int, 0, c.k)
	present := 0
	for i, s := range shards {
		if s == nil {
			continue
		}
		present++
		if len(chosen) < c.k {
			chosen = append(chosen, i)
		}
	}
	if present < c.k {
		return fmt.Errorf("%w: %d of %d shards present, need %d", ErrUnrecoverable, present, len(shards), c.k)
	}

	// A is the k x k matrix of chosen encoding rows: identity rows for
	// data shards, Cauchy rows for parity shards.
	A := make([][]byte, c.k)
	for r, idx := range chosen {
		row := make([]byte, c.k)
		if idx < c.k {
			row[idx] = 1
		} else {
			copy(row, c.parity[idx-c.k])
		}
		A[r] = row
	}
	// Invert A by Gauss-Jordan, applying the same operations to T = I.
	T := make([][]byte, c.k)
	for r := 0; r < c.k; r++ {
		T[r] = make([]byte, c.k)
		T[r][r] = 1
	}
	for col := 0; col < c.k; col++ {
		p := -1
		for r := col; r < c.k; r++ {
			if A[r][col] != 0 {
				p = r
				break
			}
		}
		if p < 0 {
			// Impossible with a Cauchy [I; C] matrix.
			return fmt.Errorf("enstore: singular reconstruction matrix")
		}
		A[col], A[p] = A[p], A[col]
		T[col], T[p] = T[p], T[col]
		inv := gfInv(A[col][col])
		for q := 0; q < c.k; q++ {
			A[col][q] = gfMul(A[col][q], inv)
			T[col][q] = gfMul(T[col][q], inv)
		}
		for r := 0; r < c.k; r++ {
			if r == col || A[r][col] == 0 {
				continue
			}
			f := A[r][col]
			for q := 0; q < c.k; q++ {
				A[r][q] ^= gfMul(f, A[col][q])
				T[r][q] ^= gfMul(f, T[col][q])
			}
		}
	}

	// recovered data row r = sum_s T[r][s] * shards[chosen[s]] bytewise.
	data := make([][]byte, c.k)
	for r := 0; r < c.k; r++ {
		out := make([]byte, n)
		for s, idx := range chosen {
			f := T[r][s]
			if f == 0 {
				continue
			}
			src := shards[idx]
			for b := 0; b < n; b++ {
				out[b] ^= gfMul(f, src[b])
			}
		}
		data[r] = out
		if shards[r] == nil {
			shards[r] = out // fill in place; non-nil data slots are left untouched
		}
	}
	// Recompute missing parity from the complete data set.
	for j := 0; j < c.m; j++ {
		if shards[c.k+j] != nil {
			continue
		}
		p := make([]byte, n)
		for i := 0; i < c.k; i++ {
			for b := 0; b < n; b++ {
				p[b] ^= gfMul(c.parity[j][i], data[i][b])
			}
		}
		shards[c.k+j] = p
	}
	return nil
}

// shardLength returns the common length of non-nil shards, or an error if
// any shard is nil (when nils are disallowed) or lengths differ.
func shardLength(shards [][]byte, allowNil bool) (int, error) {
	n := -1
	for _, s := range shards {
		if s == nil {
			if allowNil {
				continue
			}
			return 0, fmt.Errorf("enstore: nil shard (Encode requires non-nil shards)")
		}
		if n < 0 {
			n = len(s)
		} else if len(s) != n {
			return 0, fmt.Errorf("enstore: shard lengths differ (%d and %d)", n, len(s))
		}
	}
	if n < 0 {
		n = 0
	}
	return n, nil
}
