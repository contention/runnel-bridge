package main

import (
	"errors"
	"strings"
)

// QRCode holds a square boolean matrix of dark modules (true = dark, false = light).
type QRCode struct {
	Version int
	Size    int
	Modules [][]bool
}

type qrVersionSpec struct {
	version    int
	totalCode  int
	ecPerBlock int
	g1Blocks   int
	g1Data     int
	g2Blocks   int
	g2Data     int
	align      []int
}

// ISO/IEC 18004 Version 1..10 Error Correction Level L specifications.
var qrVersionsL = []qrVersionSpec{
	{1, 26, 7, 1, 19, 0, 0, nil},
	{2, 44, 10, 1, 34, 0, 0, []int{6, 18}},
	{3, 70, 15, 1, 55, 0, 0, []int{6, 22}},
	{4, 100, 20, 1, 80, 0, 0, []int{6, 26}},
	{5, 134, 26, 1, 108, 0, 0, []int{6, 30}},
	{6, 172, 18, 2, 68, 0, 0, []int{6, 34}},
	{7, 196, 20, 2, 78, 0, 0, []int{6, 22, 38}},
	{8, 242, 24, 2, 97, 0, 0, []int{6, 24, 42}},
	{9, 292, 30, 2, 116, 0, 0, []int{6, 26, 46}},
	{10, 346, 18, 2, 68, 2, 69, []int{6, 28, 50}},
}

func (s qrVersionSpec) dataCapacityBytes() int {
	return s.g1Blocks*s.g1Data + s.g2Blocks*s.g2Data
}

// EncodeQR encodes data into a standard ISO/IEC 18004 Byte-mode QR code (EC Level L).
func EncodeQR(data []byte) (*QRCode, error) {
	if len(data) == 0 {
		return nil, errors.New("qr payload cannot be empty")
	}

	var spec *qrVersionSpec
	for i := range qrVersionsL {
		v := &qrVersionsL[i]
		countBits := 8
		if v.version >= 10 {
			countBits = 16
		}
		neededBits := 4 + countBits + len(data)*8
		if neededBits <= v.dataCapacityBytes()*8 {
			spec = v
			break
		}
	}
	if spec == nil {
		return nil, errors.New("qr payload exceeds maximum supported length (271 bytes)")
	}

	dataCodewords := encodeQRDataCodewords(data, *spec)
	codewords := interleaveWithEC(dataCodewords, *spec)

	size := spec.version*4 + 17
	base := makeBoolGrid(size)
	reserved := makeBoolGrid(size)

	placeFinderPatterns(base, reserved, size)
	placeAlignmentPatterns(base, reserved, spec.align)
	placeTimingPatterns(base, reserved, size)
	reserveFormatAndVersionAreas(base, reserved, spec.version, size)
	placeDataBits(base, reserved, codewords, size)

	bestMask := 0
	bestPenalty := -1
	var bestGrid [][]bool

	for mask := 0; mask < 8; mask++ {
		grid := cloneBoolGrid(base)
		applyMask(grid, reserved, mask, size)
		writeFormatInfo(grid, mask, size)
		if spec.version >= 7 {
			writeVersionInfo(grid, spec.version, size)
		}
		p := evaluateMaskPenalty(grid, size)
		if bestPenalty < 0 || p < bestPenalty {
			bestPenalty = p
			bestMask = mask
			bestGrid = grid
		}
	}
	_ = bestMask

	return &QRCode{
		Version: spec.version,
		Size:    size,
		Modules: bestGrid,
	}, nil
}

// RenderTerminal renders the QR code using compact Unicode half-block characters
// with a standard ISO/IEC 18004 4-module quiet zone so iOS Camera and Vision scanners read it reliably.
func (q *QRCode) RenderTerminal() string {
	const quiet = 4
	total := q.Size + quiet*2
	isDark := func(r, c int) bool {
		rr := r - quiet
		cc := c - quiet
		if rr < 0 || rr >= q.Size || cc < 0 || cc >= q.Size {
			return false
		}
		return q.Modules[rr][cc]
	}

	// Render with white quiet zone / light modules using inverted colors:
	// On dark terminal backgrounds, a bright glyph (█/▀/▄) represents LIGHT (white)
	// and space represents DARK (black), matching standard terminal QR tools.
	var sb strings.Builder
	for r := 0; r < total; r += 2 {
		for c := 0; c < total; c++ {
			topLight := !isDark(r, c)
			botLight := true
			if r+1 < total {
				botLight = !isDark(r+1, c)
			}
			switch {
			case topLight && botLight:
				sb.WriteRune('█')
			case topLight && !botLight:
				sb.WriteRune('▀')
			case !topLight && botLight:
				sb.WriteRune('▄')
			default:
				sb.WriteRune(' ')
			}
		}
		sb.WriteByte('\n')
	}
	return sb.String()
}

func encodeQRDataCodewords(data []byte, spec qrVersionSpec) []byte {
	capBytes := spec.dataCapacityBytes()
	bits := make([]bool, 0, capBytes*8)
	appendBits := func(val uint32, n int) {
		for i := n - 1; i >= 0; i-- {
			bits = append(bits, ((val>>i)&1) != 0)
		}
	}

	// Mode indicator: Byte mode = 0100
	appendBits(0b0100, 4)
	if spec.version >= 10 {
		appendBits(uint32(len(data)), 16)
	} else {
		appendBits(uint32(len(data)), 8)
	}
	for _, b := range data {
		appendBits(uint32(b), 8)
	}

	// Terminator: up to 4 zero bits
	rem := capBytes*8 - len(bits)
	term := 4
	if rem < term {
		term = rem
	}
	appendBits(0, term)

	// Pad to byte boundary
	for len(bits)%8 != 0 {
		bits = append(bits, false)
	}

	out := make([]byte, 0, capBytes)
	for i := 0; i < len(bits); i += 8 {
		var b byte
		for j := 0; j < 8; j++ {
			b <<= 1
			if bits[i+j] {
				b |= 1
			}
		}
		out = append(out, b)
	}

	padBytes := []byte{0xEC, 0x11}
	for i := 0; len(out) < capBytes; i++ {
		out = append(out, padBytes[i%2])
	}
	return out
}

func interleaveWithEC(data []byte, spec qrVersionSpec) []byte {
	totalBlocks := spec.g1Blocks + spec.g2Blocks
	dataBlocks := make([][]byte, 0, totalBlocks)
	ecBlocks := make([][]byte, 0, totalBlocks)

	offset := 0
	for i := 0; i < spec.g1Blocks; i++ {
		blk := data[offset : offset+spec.g1Data]
		offset += spec.g1Data
		dataBlocks = append(dataBlocks, blk)
		ecBlocks = append(ecBlocks, rsComputeRemainder(blk, spec.ecPerBlock))
	}
	for i := 0; i < spec.g2Blocks; i++ {
		blk := data[offset : offset+spec.g2Data]
		offset += spec.g2Data
		dataBlocks = append(dataBlocks, blk)
		ecBlocks = append(ecBlocks, rsComputeRemainder(blk, spec.ecPerBlock))
	}

	maxDataLen := spec.g1Data
	if spec.g2Data > maxDataLen {
		maxDataLen = spec.g2Data
	}

	result := make([]byte, 0, spec.totalCode)
	for i := 0; i < maxDataLen; i++ {
		for _, blk := range dataBlocks {
			if i < len(blk) {
				result = append(result, blk[i])
			}
		}
	}
	for i := 0; i < spec.ecPerBlock; i++ {
		for _, ec := range ecBlocks {
			result = append(result, ec[i])
		}
	}
	return result
}

// Reed-Solomon over GF(256) with primitive polynomial x^8 + x^4 + x^3 + x^2 + 1 (0x11d).
var (
	gfExp [512]byte
	gfLog [256]byte
)

func init() {
	x := 1
	for i := 0; i < 255; i++ {
		gfExp[i] = byte(x)
		gfLog[x] = byte(i)
		x <<= 1
		if x&0x100 != 0 {
			x ^= 0x11d
		}
	}
	for i := 255; i < 512; i++ {
		gfExp[i] = gfExp[i-255]
	}
}

func gfMul(a, b byte) byte {
	if a == 0 || b == 0 {
		return 0
	}
	return gfExp[int(gfLog[a])+int(gfLog[b])]
}

func rsGeneratorPoly(degree int) []byte {
	poly := []byte{1}
	for i := 0; i < degree; i++ {
		next := make([]byte, len(poly)+1)
		factor := gfExp[i]
		for j, coef := range poly {
			next[j] ^= coef
			next[j+1] ^= gfMul(coef, factor)
		}
		poly = next
	}
	return poly
}

func rsComputeRemainder(data []byte, degree int) []byte {
	gen := rsGeneratorPoly(degree)
	rem := make([]byte, degree)
	for _, b := range data {
		factor := b ^ rem[0]
		copy(rem, rem[1:])
		rem[degree-1] = 0
		if factor != 0 {
			for j := 0; j < degree; j++ {
				rem[j] ^= gfMul(gen[j+1], factor)
			}
		}
	}
	return rem
}

func makeBoolGrid(size int) [][]bool {
	g := make([][]bool, size)
	for i := range g {
		g[i] = make([]bool, size)
	}
	return g
}

func cloneBoolGrid(src [][]bool) [][]bool {
	out := make([][]bool, len(src))
	for i := range src {
		out[i] = make([]bool, len(src[i]))
		copy(out[i], src[i])
	}
	return out
}

func placeFinderPatterns(grid, reserved [][]bool, size int) {
	centers := [][2]int{
		{3, 3},
		{3, size - 4},
		{size - 4, 3},
	}
	for _, center := range centers {
		cr, cc := center[0], center[1]
		for dr := -4; dr <= 4; dr++ {
			for dc := -4; dc <= 4; dc++ {
				r, c := cr+dr, cc+dc
				if r < 0 || r >= size || c < 0 || c >= size {
					continue
				}
				dist := max(absInt(dr), absInt(dc))
				grid[r][c] = dist != 2 && dist != 4
				reserved[r][c] = true
			}
		}
	}
}

func placeAlignmentPatterns(grid, reserved [][]bool, coords []int) {
	for _, cr := range coords {
		for _, cc := range coords {
			if reserved[cr][cc] {
				continue
			}
			for dr := -2; dr <= 2; dr++ {
				for dc := -2; dc <= 2; dc++ {
					dist := max(absInt(dr), absInt(dc))
					grid[cr+dr][cc+dc] = dist != 1
					reserved[cr+dr][cc+dc] = true
				}
			}
		}
	}
}

func placeTimingPatterns(grid, reserved [][]bool, size int) {
	for i := 8; i < size-8; i++ {
		dark := i%2 == 0
		if !reserved[6][i] {
			grid[6][i] = dark
			reserved[6][i] = true
		}
		if !reserved[i][6] {
			grid[i][6] = dark
			reserved[i][6] = true
		}
	}
}

func reserveFormatAndVersionAreas(grid, reserved [][]bool, version, size int) {
	// Format info around top-left finder
	for i := 0; i <= 8; i++ {
		reserved[8][i] = true
		reserved[i][8] = true
	}
	// Format info top-right & bottom-left + dark module
	for i := size - 8; i < size; i++ {
		reserved[8][i] = true
		reserved[i][8] = true
	}
	grid[size-8][8] = true
	reserved[size-8][8] = true

	// Version info blocks for version >= 7
	if version >= 7 {
		for i := 0; i < 6; i++ {
			for j := 0; j < 3; j++ {
				reserved[i][size-11+j] = true
				reserved[size-11+j][i] = true
			}
		}
	}
}

func placeDataBits(grid, reserved [][]bool, codewords []byte, size int) {
	bitIdx := 0
	totalBits := len(codewords) * 8
	upward := true

	for rightCol := size - 1; rightCol >= 1; rightCol -= 2 {
		if rightCol == 6 {
			rightCol = 5
		}
		for step := 0; step < size; step++ {
			r := step
			if upward {
				r = size - 1 - step
			}
			for dx := 0; dx < 2; dx++ {
				c := rightCol - dx
				if reserved[r][c] {
					continue
				}
				var bit bool
				if bitIdx < totalBits {
					b := codewords[bitIdx/8]
					bit = ((b >> (7 - (bitIdx % 8))) & 1) != 0
					bitIdx++
				}
				grid[r][c] = bit
			}
		}
		upward = !upward
	}
}

func applyMask(grid, reserved [][]bool, mask, size int) {
	for r := 0; r < size; r++ {
		for c := 0; c < size; c++ {
			if reserved[r][c] {
				continue
			}
			var invert bool
			switch mask {
			case 0:
				invert = (r+c)%2 == 0
			case 1:
				invert = r%2 == 0
			case 2:
				invert = c%3 == 0
			case 3:
				invert = (r+c)%3 == 0
			case 4:
				invert = (r/2+c/3)%2 == 0
			case 5:
				invert = (r*c)%2+(r*c)%3 == 0
			case 6:
				invert = ((r*c)%2+(r*c)%3)%2 == 0
			case 7:
				invert = ((r+c)%2+(r*c)%3)%2 == 0
			}
			if invert {
				grid[r][c] = !grid[r][c]
			}
		}
	}
}

func formatInfoBits(mask int) uint32 {
	// EC Level L = 01 (binary)
	data := uint32((0b01 << 3) | (mask & 0x7))
	rem := data << 10
	for i := 14; i >= 10; i-- {
		if (rem & (1 << i)) != 0 {
			rem ^= 0x537 << (i - 10)
		}
	}
	return ((data << 10) | rem) ^ 0x5412
}

func writeFormatInfo(grid [][]bool, mask, size int) {
	bits := formatInfoBits(mask)
	bit := func(idx int) bool {
		return ((bits >> idx) & 1) != 0
	}

	// Copy 1 around top-left finder (bits 14 down to 0)
	topLeftCoords := [15][2]int{
		{8, 0}, {8, 1}, {8, 2}, {8, 3}, {8, 4}, {8, 5}, {8, 7}, {8, 8},
		{7, 8}, {5, 8}, {4, 8}, {3, 8}, {2, 8}, {1, 8}, {0, 8},
	}
	for i, pos := range topLeftCoords {
		grid[pos[0]][pos[1]] = bit(14 - i)
	}

	// Copy 2: bottom-left (bits 14..8) and top-right (bits 7..0)
	for i := 0; i < 7; i++ {
		grid[size-1-i][8] = bit(14 - i)
	}
	for i := 0; i < 8; i++ {
		grid[8][size-8+i] = bit(7 - i)
	}
}

func versionInfoBits(version int) uint32 {
	data := uint32(version)
	rem := data << 12
	for i := 17; i >= 12; i-- {
		if (rem & (1 << i)) != 0 {
			rem ^= 0x1F25 << (i - 12)
		}
	}
	return (data << 12) | rem
}

func writeVersionInfo(grid [][]bool, version, size int) {
	bits := versionInfoBits(version)
	for i := 0; i < 18; i++ {
		dark := ((bits >> i) & 1) != 0
		a := size - 11 + (i % 3)
		b := i / 3
		grid[a][b] = dark
		grid[b][a] = dark
	}
}

func evaluateMaskPenalty(grid [][]bool, size int) int {
	penalty := 0

	// Rule 1: 5+ consecutive same-color modules in rows and columns.
	for r := 0; r < size; r++ {
		runColor := grid[r][0]
		runLen := 1
		for c := 1; c < size; c++ {
			if grid[r][c] == runColor {
				runLen++
				if runLen == 5 {
					penalty += 3
				} else if runLen > 5 {
					penalty++
				}
			} else {
				runColor = grid[r][c]
				runLen = 1
			}
		}
	}
	for c := 0; c < size; c++ {
		runColor := grid[0][c]
		runLen := 1
		for r := 1; r < size; r++ {
			if grid[r][c] == runColor {
				runLen++
				if runLen == 5 {
					penalty += 3
				} else if runLen > 5 {
					penalty++
				}
			} else {
				runColor = grid[r][c]
				runLen = 1
			}
		}
	}

	// Rule 2: 2x2 blocks of same color.
	for r := 0; r < size-1; r++ {
		for c := 0; c < size-1; c++ {
			v := grid[r][c]
			if grid[r][c+1] == v && grid[r+1][c] == v && grid[r+1][c+1] == v {
				penalty += 3
			}
		}
	}

	// Rule 3: Finder-like 1:1:3:1:1 patterns preceded or followed by 4 light modules.
	matchesFinderLike := func(seq [11]bool) bool {
		// 10111010000 or 00001011101
		patA := [11]bool{true, false, true, true, true, false, true, false, false, false, false}
		patB := [11]bool{false, false, false, false, true, false, true, true, true, false, true}
		return seq == patA || seq == patB
	}
	for r := 0; r < size; r++ {
		for c := 0; c <= size-11; c++ {
			var seq [11]bool
			for k := 0; k < 11; k++ {
				seq[k] = grid[r][c+k]
			}
			if matchesFinderLike(seq) {
				penalty += 40
			}
		}
	}
	for c := 0; c < size; c++ {
		for r := 0; r <= size-11; r++ {
			var seq [11]bool
			for k := 0; k < 11; k++ {
				seq[k] = grid[r+k][c]
			}
			if matchesFinderLike(seq) {
				penalty += 40
			}
		}
	}

	// Rule 4: balance of dark vs light modules.
	darkCount := 0
	for r := 0; r < size; r++ {
		for c := 0; c < size; c++ {
			if grid[r][c] {
				darkCount++
			}
		}
	}
	total := size * size
	k := absInt(darkCount*20-total*10) / total
	penalty += k * 10

	return penalty
}

func absInt(x int) int {
	if x < 0 {
		return -x
	}
	return x
}
