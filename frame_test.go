package enstore

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestFrameRoundTrip(t *testing.T) {
	magics := []string{MagicData, MagicParity, MagicIndex}
	for _, magic := range magics {
		for _, n := range []int{0, 1, 1000} {
			body := make([]byte, n)
			for i := range body {
				body[i] = byte(i * 7)
			}
			raw := frame(magic, body)
			require.Len(t, raw, n+frameOverhead)

			got, err := unframe(magic, raw)
			require.NoError(t, err)
			assert.Equal(t, body, got)

			// Aliasing contract: unframe returns a view into raw, so
			// mutating raw after a successful unframe changes the body.
			if n > 0 {
				raw[len(magic)] ^= 0xff
				assert.Equal(t, body[0]^0xff, got[0])
			}
		}
	}
}

func TestFrameCorruptDetection(t *testing.T) {
	body := make([]byte, 100)
	for i := range body {
		body[i] = byte(i)
	}
	full := frame(MagicData, body)
	n := len(full)

	bad := func(raw []byte) {
		got, err := unframe(MagicData, raw)
		assert.Nil(t, got)
		assert.True(t, errors.Is(err, ErrCorrupt), "want ErrCorrupt, got %v", err)
	}

	// Flip one byte in the magic, in the body and in the hash.
	for _, off := range []int{0, 3, 8, 50, n - 1, n - 20} {
		raw := append([]byte(nil), full...)
		raw[off] ^= 0x01
		bad(raw)
	}
	// Truncation to every shorter length (lengths >= frameOverhead are
	// caught by the hash check, on a sha256 non-collision assumption).
	for l := 0; l < n; l++ {
		bad(full[:l])
	}
	bad(nil)
}

func TestUnframeWrongMagic(t *testing.T) {
	raw := frame(MagicData, []byte("payload"))
	_, err := unframe(MagicParity, raw)
	assert.True(t, errors.Is(err, ErrCorrupt))

	_, err = unframe(MagicData, append([]byte("GARBAGE!"), raw[8:]...))
	assert.True(t, errors.Is(err, ErrCorrupt))
}

func TestHasMagic(t *testing.T) {
	raw := frame(MagicData, []byte("x"))
	assert.True(t, hasMagic(raw, MagicData))
	assert.True(t, hasMagic(raw[:8], MagicData))
	// Damaged hash still has the magic: hasMagic does not check it.
	broken := append([]byte(nil), raw...)
	broken[len(broken)-1] ^= 0xff
	assert.True(t, hasMagic(broken, MagicData))

	assert.False(t, hasMagic(raw, MagicParity))
	assert.False(t, hasMagic(raw[:7], MagicData))
	assert.False(t, hasMagic(nil, MagicData))
	assert.False(t, hasMagic([]byte("ENSTBLK"), MagicData))
}

func TestFrameIndexRoundTrip(t *testing.T) {
	for _, n := range []int{0, 5, 200} {
		body := make([]byte, n)
		for i := range body {
			body[i] = byte(i + 1)
		}
		gen := uint64(1) << 40
		raw := frameIndex(gen, body)
		gotGen, gotBody, err := unframeIndex(raw)
		require.NoError(t, err)
		assert.Equal(t, gen, gotGen)
		assert.Equal(t, body, gotBody)
	}
}

func TestUnframeIndexErrors(t *testing.T) {
	raw := frameIndex(7, []byte("idx"))
	// Truncated below the 8-byte generation prefix but above the frame
	// minimum would fail the hash first; truncate inside the gen field.
	_, _, err := unframeIndex(raw[:frameOverhead+7])
	assert.True(t, errors.Is(err, ErrCorrupt))

	_, _, err = unframeIndex(frame(MagicData, []byte("not an index")))
	assert.True(t, errors.Is(err, ErrCorrupt))

	broken := append([]byte(nil), raw...)
	broken[len(broken)-1] ^= 0xff
	_, _, err = unframeIndex(broken)
	assert.True(t, errors.Is(err, ErrCorrupt))
}
