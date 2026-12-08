package main

import (
	"encoding/binary"
	"encoding/hex"
	"flag"
	"fmt"
	"math"
	"math/bits"
	"os"
	"slices"
	"time"
)

const maxDigests = 4096

var sha256K = [64]uint32{
	0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
	0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
	0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
	0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
	0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
	0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
	0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
	0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
}

type sha256Ctx struct {
	state   [8]uint32
	bitlen  uint64
	data    [64]byte
	datalen int
}

func sha256Ch(x, y, z uint32) uint32  { return (x & y) ^ (^x & z) }
func sha256Maj(x, y, z uint32) uint32 { return (x & y) ^ (x & z) ^ (y & z) }
func sha256Ep0(x uint32) uint32 {
	return bits.RotateLeft32(x, -2) ^ bits.RotateLeft32(x, -13) ^ bits.RotateLeft32(x, -22)
}
func sha256Ep1(x uint32) uint32 {
	return bits.RotateLeft32(x, -6) ^ bits.RotateLeft32(x, -11) ^ bits.RotateLeft32(x, -25)
}
func sha256Sig0(x uint32) uint32 {
	return bits.RotateLeft32(x, -7) ^ bits.RotateLeft32(x, -18) ^ (x >> 3)
}
func sha256Sig1(x uint32) uint32 {
	return bits.RotateLeft32(x, -17) ^ bits.RotateLeft32(x, -19) ^ (x >> 10)
}

func newSha256() sha256Ctx {
	return sha256Ctx{
		state: [8]uint32{
			0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
			0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
		},
	}
}

//go:noinline
func (ctx *sha256Ctx) compress(block *[64]byte) {
	var w [64]uint32
	for i := 0; i < 16; i++ {
		w[i] = binary.BigEndian.Uint32(block[i*4 : i*4+4])
	}
	for i := 16; i < 64; i++ {
		w[i] = sha256Sig1(w[i-2]) + w[i-7] + sha256Sig0(w[i-15]) + w[i-16]
	}

	a, b, c, d := ctx.state[0], ctx.state[1], ctx.state[2], ctx.state[3]
	e, f, g, h := ctx.state[4], ctx.state[5], ctx.state[6], ctx.state[7]
	for i := 0; i < 64; i++ {
		t1 := h + sha256Ep1(e) + sha256Ch(e, f, g) + sha256K[i] + w[i]
		t2 := sha256Ep0(a) + sha256Maj(a, b, c)
		h = g
		g = f
		f = e
		e = d + t1
		d = c
		c = b
		b = a
		a = t1 + t2
	}

	ctx.state[0] += a
	ctx.state[1] += b
	ctx.state[2] += c
	ctx.state[3] += d
	ctx.state[4] += e
	ctx.state[5] += f
	ctx.state[6] += g
	ctx.state[7] += h
}

func (ctx *sha256Ctx) update(b []byte) {
	for _, ch := range b {
		ctx.data[ctx.datalen] = ch
		ctx.datalen++
		if ctx.datalen == 64 {
			ctx.compress(&ctx.data)
			ctx.bitlen += 512
			ctx.datalen = 0
		}
	}
}

func (ctx *sha256Ctx) finalize() [32]byte {
	i := ctx.datalen
	ctx.data[i] = 0x80
	i++
	if i > 56 {
		for i < 64 {
			ctx.data[i] = 0
			i++
		}
		ctx.compress(&ctx.data)
		i = 0
	}
	for i < 56 {
		ctx.data[i] = 0
		i++
	}
	ctx.bitlen += uint64(ctx.datalen) * 8
	binary.BigEndian.PutUint64(ctx.data[56:64], ctx.bitlen)
	ctx.compress(&ctx.data)

	var out [32]byte
	for idx, w := range ctx.state {
		binary.BigEndian.PutUint32(out[idx*4:idx*4+4], w)
	}
	return out
}

func mix64(x uint64) uint64 {
	x += 0x9e3779b97f4a7c15
	x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9
	x = (x ^ (x >> 27)) * 0x94d049bb133111eb
	return x ^ (x >> 31)
}

type parser struct {
	buf         []byte
	pos         int
	digests     [maxDigests]uint64
	digestCount int
}

func (p *parser) skipWS() {
	for p.pos < len(p.buf) {
		switch p.buf[p.pos] {
		case ' ', '\t', '\n', '\r':
			p.pos++
		default:
			return
		}
	}
}

func (p *parser) pushDigest(v uint64) {
	if p.digestCount < maxDigests {
		p.digests[p.digestCount] = v
		p.digestCount++
	}
}

//go:noinline
func digestStringNode(s []byte, depth uint32) uint64 {
	d := [1]byte{byte(depth & 0xff)}
	ctx := newSha256()
	ctx.update(s)
	ctx.update(d[:])
	first := ctx.finalize()

	ctx2 := newSha256()
	ctx2.update(first[:])
	ctx2.update(s)
	out := ctx2.finalize()
	return binary.LittleEndian.Uint64(out[:8])
}

//go:noinline
func parseString(p *parser, depth uint32) uint64 {
	if p.pos >= len(p.buf) || p.buf[p.pos] != '"' {
		return 0
	}
	p.pos++
	start := p.pos
	for p.pos < len(p.buf) && p.buf[p.pos] != '"' {
		if p.buf[p.pos] == '\\' && p.pos+1 < len(p.buf) {
			p.pos += 2
		} else {
			p.pos++
		}
	}
	end := p.pos
	if p.pos < len(p.buf) && p.buf[p.pos] == '"' {
		p.pos++
	}
	return digestStringNode(p.buf[start:end], depth)
}

//go:noinline
func parseNumber(p *parser, depth uint32) uint64 {
	neg := false
	if p.pos < len(p.buf) && p.buf[p.pos] == '-' {
		neg = true
		p.pos++
	}
	var val uint64
	for p.pos < len(p.buf) && p.buf[p.pos] >= '0' && p.buf[p.pos] <= '9' {
		val = val*10 + uint64(p.buf[p.pos]-'0')
		p.pos++
	}
	signedBits := val
	if neg {
		signedBits = uint64(-int64(val))
	}
	return mix64(signedBits ^ (uint64(depth) * 0x9e3779b97f4a7c15))
}

//go:noinline
func parseArray(p *parser, depth uint32) uint64 {
	p.pos++
	p.skipWS()
	acc := mix64(0x1111111111111111 ^ uint64(depth))
	if p.pos < len(p.buf) && p.buf[p.pos] == ']' {
		p.pos++
		p.pushDigest(acc)
		return acc
	}
	for p.pos < len(p.buf) {
		p.skipWS()
		elem := parseValue(p, depth+1)
		acc = mix64(acc ^ elem)
		p.skipWS()
		if p.pos < len(p.buf) && p.buf[p.pos] == ',' {
			p.pos++
		} else if p.pos < len(p.buf) && p.buf[p.pos] == ']' {
			p.pos++
			break
		} else {
			break
		}
	}
	p.pushDigest(acc)
	return acc
}

//go:noinline
func parseObject(p *parser, depth uint32) uint64 {
	p.pos++
	p.skipWS()
	acc := mix64(0x2222222222222222 ^ uint64(depth))
	if p.pos < len(p.buf) && p.buf[p.pos] == '}' {
		p.pos++
		p.pushDigest(acc)
		return acc
	}
	for p.pos < len(p.buf) {
		p.skipWS()
		k := parseString(p, depth+1)
		p.skipWS()
		if p.pos < len(p.buf) && p.buf[p.pos] == ':' {
			p.pos++
		}
		p.skipWS()
		v := parseValue(p, depth+1)
		acc = mix64(acc ^ mix64(k^v))
		p.skipWS()
		if p.pos < len(p.buf) && p.buf[p.pos] == ',' {
			p.pos++
		} else if p.pos < len(p.buf) && p.buf[p.pos] == '}' {
			p.pos++
			break
		} else {
			break
		}
	}
	p.pushDigest(acc)
	return acc
}

//go:noinline
func parseValue(p *parser, depth uint32) uint64 {
	p.skipWS()
	if p.pos >= len(p.buf) {
		return 0
	}
	switch p.buf[p.pos] {
	case '{':
		return parseObject(p, depth)
	case '[':
		return parseArray(p, depth)
	case '"':
		return parseString(p, depth)
	case '-', '0', '1', '2', '3', '4', '5', '6', '7', '8', '9':
		return parseNumber(p, depth)
	case 't':
		if p.pos+4 <= len(p.buf) {
			p.pos += 4
			return mix64(0x74727565 ^ uint64(depth))
		}
	case 'f':
		if p.pos+5 <= len(p.buf) {
			p.pos += 5
			return mix64(0x66616c7365 ^ uint64(depth))
		}
	case 'n':
		if p.pos+4 <= len(p.buf) {
			p.pos += 4
			return mix64(0x6e756c6c ^ uint64(depth))
		}
	}
	p.pos++
	return 0
}

//go:noinline
func stageSortDigests(digests []uint64) {
	slices.Sort(digests)
}

//go:noinline
func stageFinalizeIter(digests []uint64, rootHash uint64, iterIdx uint64, running *[32]byte) {
	var le8 [8]byte
	ctx := newSha256()
	ctx.update(running[:])
	for _, v := range digests {
		binary.LittleEndian.PutUint64(le8[:], v)
		ctx.update(le8[:])
	}
	binary.LittleEndian.PutUint64(le8[:], rootHash)
	ctx.update(le8[:])
	binary.LittleEndian.PutUint64(le8[:], iterIdx)
	ctx.update(le8[:])
	*running = ctx.finalize()
}

//go:noinline
func stageParseAndEval(corpus []byte, iterIdx uint64, running *[32]byte) {
	var p parser
	p.buf = corpus
	root := parseValue(&p, 0)
	stageSortDigests(p.digests[:p.digestCount])
	stageFinalizeIter(p.digests[:p.digestCount], root, iterIdx, running)
}

//go:noinline
func processBatch(corpus []byte, iterIdx uint64, running *[32]byte) {
	stageParseAndEval(corpus, iterIdx, running)
}

//go:noinline
func runBenchmarkLoop(corpus []byte, maxIters uint64, durationS float64, running *[32]byte) uint64 {
	start := time.Now()
	var iter uint64
	for iter < maxIters {
		processBatch(corpus, iter, running)
		iter++
		if durationS > 0 && (iter&7) == 0 {
			if time.Since(start).Seconds() >= durationS {
				break
			}
		}
	}
	return iter
}

func main() {
	corpusPath := flag.String("corpus", "/corpus/payload.json", "path to JSON corpus")
	iterations := flag.Uint64("iterations", 0, "number of iterations")
	durationS := flag.Float64("duration", 0, "duration in seconds")
	flag.Parse()

	maxIters := *iterations
	if maxIters == 0 && *durationS <= 0 {
		maxIters = 100
	}
	if maxIters == 0 {
		maxIters = math.MaxUint64
	}

	corpus, err := os.ReadFile(*corpusPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "read corpus: %v\n", err)
		os.Exit(1)
	}

	fmt.Printf("READY pid=%d\n", os.Getpid())

	var running [32]byte
	t0 := time.Now()
	done := runBenchmarkLoop(corpus, maxIters, *durationS, &running)
	elapsedMs := float64(time.Since(t0).Nanoseconds()) / 1e6
	opsS := 0.0
	if elapsedMs > 0 {
		opsS = float64(done) / (elapsedMs / 1000.0)
	}

	fmt.Printf("DONE iterations=%d elapsed_ms=%.2f ops_per_sec=%.2f checksum=%s\n",
		done, elapsedMs, opsS, hex.EncodeToString(running[:]))
}
