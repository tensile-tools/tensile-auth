package main

// qr.go: a QR code encoder for the approval link, ported from the
// elements' encoder in client/src/elements/qr.ts: byte mode, error
// correction level M, versions 1 to 15, and the mask with the lowest
// penalty. Both follow the reference algorithm of Project Nayuki's QR
// Code generator (MIT).

import (
	"errors"
	"math"
	"strings"
)

// Error correction codewords per block, and blocks, at level M, by
// version.
var (
	qrECCPerBlock = [...]int{-1, 10, 16, 26, 18, 24, 16, 18, 22, 22, 26, 30, 22, 22, 24, 24}
	qrBlocks      = [...]int{-1, 1, 1, 1, 2, 2, 4, 4, 4, 5, 5, 5, 8, 9, 9, 10}
)

const qrMaxVersion = 15

// errQRTooLong means the text doesn't fit version 15.
var errQRTooLong = errors.New("qr: the text is too long")

// qrCode is a QR code: size modules square, dark[y][x] true for a dark
// module.
type qrCode struct {
	size int
	dark [][]bool
}

func qrRawModules(ver int) int {
	n := (16*ver+128)*ver + 64
	if ver >= 2 {
		align := ver/7 + 2
		n -= (25*align-10)*align - 55
		if ver >= 7 {
			n -= 36
		}
	}
	return n
}

func qrDataCodewords(ver int) int {
	return qrRawModules(ver)/8 - qrECCPerBlock[ver]*qrBlocks[ver]
}

func gfMul(x, y int) int {
	z := 0
	for i := 7; i >= 0; i-- {
		z = (z << 1) ^ ((z >> 7) * 0x11d)
		z ^= ((y >> i) & 1) * x
	}
	return z
}

func qrDivisor(degree int) []int {
	out := make([]int, degree)
	out[degree-1] = 1
	root := 1
	for range degree {
		for j := range degree {
			out[j] = gfMul(out[j], root)
			if j+1 < degree {
				out[j] ^= out[j+1]
			}
		}
		root = gfMul(root, 0x02)
	}
	return out
}

func qrRemainder(data, div []int) []int {
	out := make([]int, len(div))
	for _, b := range data {
		factor := b ^ out[0]
		copy(out, out[1:])
		out[len(out)-1] = 0
		for i, c := range div {
			out[i] ^= gfMul(c, factor)
		}
	}
	return out
}

func qrAlignmentPositions(ver int) []int {
	if ver == 1 {
		return nil
	}
	n := ver/7 + 2
	step := int(math.Ceil(float64(ver*4+4)/float64(n*2-2))) * 2
	out := []int{6}
	for pos := ver*4 + 17 - 7; len(out) < n; pos -= step {
		out = append(out[:1], append([]int{pos}, out[1:]...)...)
	}
	return out
}

func qrBit(x, i int) bool { return (x>>i)&1 != 0 }

// encodeQR encodes text as bytes. It fails when the text is too long for
// version 15. It follows the reference algorithm step by step, so it stays
// one function, like the original.
//
//nolint:gocognit,cyclop // a line-by-line port, kept comparable with qr.ts
func encodeQR(text string) (*qrCode, error) {
	data := []byte(text)
	ver := 1
	for ; ver <= qrMaxVersion; ver++ {
		countBits := 8
		if ver >= 10 {
			countBits = 16
		}
		if 4+countBits+len(data)*8 <= qrDataCodewords(ver)*8 {
			break
		}
	}
	if ver > qrMaxVersion {
		return nil, errQRTooLong
	}

	// Data bits: byte mode, the count, the bytes, a terminator, and
	// padding.
	var bits []int
	put := func(v, n int) {
		for i := n - 1; i >= 0; i-- {
			bits = append(bits, (v>>i)&1)
		}
	}
	put(4, 4)
	if ver < 10 {
		put(len(data), 8)
	} else {
		put(len(data), 16)
	}
	for _, b := range data {
		put(int(b), 8)
	}
	capBits := qrDataCodewords(ver) * 8
	put(0, min(4, capBits-len(bits)))
	put(0, (8-len(bits)%8)%8)
	for pad := 0xec; len(bits) < capBits; pad ^= 0xec ^ 0x11 {
		put(pad, 8)
	}
	words := make([]int, 0, len(bits)/8)
	for i := 0; i < len(bits); i += 8 {
		w := 0
		for _, b := range bits[i : i+8] {
			w = w<<1 | b
		}
		words = append(words, w)
	}

	// Error correction, in blocks, interleaved.
	nBlocks, eccLen := qrBlocks[ver], qrECCPerBlock[ver]
	raw := qrRawModules(ver) / 8
	nShort := nBlocks - raw%nBlocks
	shortLen := raw / nBlocks
	div := qrDivisor(eccLen)
	parts := make([][]int, 0, nBlocks)
	for i, k := 0, 0; i < nBlocks; i++ {
		n := shortLen - eccLen
		if i >= nShort {
			n++
		}
		dat := append([]int(nil), words[k:k+n]...)
		k += n
		ecc := qrRemainder(dat, div)
		if i < nShort {
			dat = append(dat, 0)
		}
		parts = append(parts, append(dat, ecc...))
	}
	var codewords []int
	for i := range parts[0] {
		for j, p := range parts {
			if i != shortLen-eccLen || j >= nShort {
				codewords = append(codewords, p[i])
			}
		}
	}

	// Function patterns.
	size := ver*4 + 17
	dark := make([][]bool, size)
	fixed := make([][]bool, size)
	for y := range size {
		dark[y] = make([]bool, size)
		fixed[y] = make([]bool, size)
	}
	set := func(x, y int, on bool) { dark[y][x] = on; fixed[y][x] = true }
	for i := range size {
		set(6, i, i%2 == 0)
		set(i, 6, i%2 == 0)
	}
	for _, c := range [][2]int{{3, 3}, {size - 4, 3}, {3, size - 4}} {
		for dy := -4; dy <= 4; dy++ {
			for dx := -4; dx <= 4; dx++ {
				d := max(abs(dx), abs(dy))
				x, y := c[0]+dx, c[1]+dy
				if x >= 0 && x < size && y >= 0 && y < size {
					set(x, y, d != 2 && d != 4)
				}
			}
		}
	}
	al := qrAlignmentPositions(ver)
	for i, ax := range al {
		for j, ay := range al {
			if (i == 0 && j == 0) || (i == 0 && j == len(al)-1) || (i == len(al)-1 && j == 0) {
				continue
			}
			for dy := -2; dy <= 2; dy++ {
				for dx := -2; dx <= 2; dx++ {
					set(ax+dx, ay+dy, max(abs(dx), abs(dy)) != 1)
				}
			}
		}
	}
	format := func(mask int) {
		rem := mask // level M is 0b00
		for range 10 {
			rem = (rem << 1) ^ ((rem >> 9) * 0x537)
		}
		b := (mask<<10 | rem) ^ 0x5412
		for i := range 6 {
			set(8, i, qrBit(b, i))
		}
		set(8, 7, qrBit(b, 6))
		set(8, 8, qrBit(b, 7))
		set(7, 8, qrBit(b, 8))
		for i := 9; i < 15; i++ {
			set(14-i, 8, qrBit(b, i))
		}
		for i := range 8 {
			set(size-1-i, 8, qrBit(b, i))
		}
		for i := 8; i < 15; i++ {
			set(8, size-15+i, qrBit(b, i))
		}
		set(8, size-8, true)
	}
	format(0)
	if ver >= 7 {
		rem := ver
		for range 12 {
			rem = (rem << 1) ^ ((rem >> 11) * 0x1f25)
		}
		b := ver<<12 | rem
		for i := range 18 {
			a, c := size-11+i%3, i/3
			set(a, c, qrBit(b, i))
			set(c, a, qrBit(b, i))
		}
	}

	// Codewords, in the zigzag.
	i := 0
	for right := size - 1; right >= 1; right -= 2 {
		if right == 6 {
			right = 5
		}
		for vert := range size {
			for j := range 2 {
				x := right - j
				y := vert
				if (right+1)&2 == 0 {
					y = size - 1 - vert
				}
				if !fixed[y][x] && i < len(codewords)*8 {
					dark[y][x] = qrBit(codewords[i>>3], 7-(i&7))
					i++
				}
			}
		}
	}

	// The mask with the lowest penalty.
	flip := func(mask int) {
		for y := range size {
			for x := range size {
				if fixed[y][x] {
					continue
				}
				var inv bool
				switch mask {
				case 0:
					inv = (x+y)%2 == 0
				case 1:
					inv = y%2 == 0
				case 2:
					inv = x%3 == 0
				case 3:
					inv = (x+y)%3 == 0
				case 4:
					inv = (x/3+y/2)%2 == 0
				case 5:
					inv = (x*y)%2+(x*y)%3 == 0
				case 6:
					inv = ((x*y)%2+(x*y)%3)%2 == 0
				default:
					inv = ((x+y)%2+(x*y)%3)%2 == 0
				}
				if inv {
					dark[y][x] = !dark[y][x]
				}
			}
		}
	}
	best, least := 0, math.MaxInt
	for m := range 8 {
		flip(m)
		format(m)
		if p := qrPenalty(dark, size); p < least {
			least, best = p, m
		}
		flip(m)
	}
	flip(best)
	format(best)
	return &qrCode{size: size, dark: dark}, nil
}

func abs(x int) int {
	if x < 0 {
		return -x
	}
	return x
}

//nolint:gocognit,cyclop // a line-by-line port, kept comparable with qr.ts
func qrPenalty(m [][]bool, size int) int {
	score := 0
	addHistory := func(n int, h []int) {
		if h[0] == 0 {
			n += size
		}
		copy(h[1:], h[:len(h)-1])
		h[0] = n
	}
	count := func(h []int) int {
		n := h[1]
		core := n > 0 && h[2] == n && h[3] == n*3 && h[4] == n && h[5] == n
		c := 0
		if core && h[0] >= n*4 && h[6] >= n {
			c++
		}
		if core && h[6] >= n*4 && h[0] >= n {
			c++
		}
		return c
	}
	line := func(get func(int) bool) {
		color := false
		run := 0
		h := make([]int, 7)
		for i := range size {
			if get(i) == color {
				run++
				if run == 5 {
					score += 3
				} else if run > 5 {
					score++
				}
			} else {
				addHistory(run, h)
				if !color {
					score += count(h) * 40
				}
				color = get(i)
				run = 1
			}
		}
		if color {
			addHistory(run, h)
			run = 0
		}
		run += size
		addHistory(run, h)
		score += count(h) * 40
	}
	for y := range size {
		line(func(x int) bool { return m[y][x] })
	}
	for x := range size {
		line(func(y int) bool { return m[y][x] })
	}
	darkCount := 0
	for y := range size {
		for x := range size {
			if m[y][x] {
				darkCount++
			}
			if y < size-1 && x < size-1 {
				if same2x2(m, x, y) {
					score += 3
				}
			}
		}
	}
	total := size * size
	score += (int(math.Ceil(math.Abs(float64(darkCount*20-total*10))/float64(total))) - 1) * 10
	return score
}

// same2x2 reports whether the 2 by 2 modules at x, y all have one color.
func same2x2(m [][]bool, x, y int) bool {
	n := 0
	for _, on := range []bool{m[y][x], m[y][x+1], m[y+1][x], m[y+1][x+1]} {
		if on {
			n++
		}
	}
	return n == 0 || n == 4
}

// terminal draws q for a terminal with half blocks, two rows of modules a
// line, black on white with a 4-module quiet zone, whatever the
// terminal's own colors.
func (q *qrCode) terminal() string {
	const quiet = 4
	n := q.size + 2*quiet
	at := func(x, y int) bool {
		x, y = x-quiet, y-quiet
		return x >= 0 && y >= 0 && x < q.size && y < q.size && q.dark[y][x]
	}
	var b strings.Builder
	for y := 0; y < n; y += 2 {
		b.WriteString("\x1b[30;47m")
		for x := range n {
			top, bottom := at(x, y), y+1 < n && at(x, y+1)
			switch {
			case top && bottom:
				b.WriteString("█")
			case top:
				b.WriteString("▀")
			case bottom:
				b.WriteString("▄")
			default:
				b.WriteString(" ")
			}
		}
		b.WriteString("\x1b[0m\n")
	}
	return b.String()
}
