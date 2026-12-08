#include <stdint.h>
#include <stddef.h>

#define NOINLINE __attribute__((noinline))

static const uint32_t K[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u,
    0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
    0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
    0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
    0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
    0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u,
    0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u,
    0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
    0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

static inline uint32_t rotr32(uint32_t x, uint32_t n) {
    return (x >> n) | (x << (32u - n));
}

static NOINLINE uint64_t c_sha256_mix_leaf(uint64_t seed, int rounds) {
    uint32_t a = (uint32_t)(seed ^ 0x6a09e667u);
    uint32_t b = (uint32_t)((seed >> 32) ^ 0xbb67ae85u);
    uint32_t c = 0x3c6ef372u;
    uint32_t d = 0xa54ff53au;
    uint32_t e = 0x510e527fu;
    uint32_t f = 0x9b05688cu;
    uint32_t g = 0x1f83d9abu;
    uint32_t h = 0x5be0cd19u;

    for (int r = 0; r < rounds; ++r) {
        for (int i = 0; i < 64; ++i) {
            uint32_t ep1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
            uint32_t ch  = (e & f) ^ (~e & g);
            uint32_t t1  = h + ep1 + ch + K[i] + (uint32_t)(r * 64 + i);
            uint32_t ep0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
            uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            uint32_t t2  = ep0 + maj;
            h = g; g = f; f = e; e = d + t1;
            d = c; c = b; b = a; a = t1 + t2;
        }
    }
    return ((uint64_t)(a ^ c ^ e ^ g) << 32) | (uint64_t)(b ^ d ^ f ^ h);
}

static NOINLINE uint64_t c_recurse_work(uint64_t seed, int depth, int rounds) {
    if (depth <= 0) {
        return c_sha256_mix_leaf(seed, rounds);
    }
    uint64_t sub = c_recurse_work(seed ^ (0x9e3779b97f4a7c15ULL * (uint64_t)depth), depth - 1, rounds);
    return sub ^ (sub >> 17) ^ (uint64_t)depth;
}

NOINLINE uint64_t cgo_compute_deep(uint64_t seed, int depth, int rounds) {
    return c_recurse_work(seed, depth, rounds);
}
