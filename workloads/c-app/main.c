#define _POSIX_C_SOURCE 200809L
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define NOINLINE __attribute__((noinline))
#define MAX_DIGESTS 4096

/* ---------- SHA-256 (FIPS 180-4) ---------- */

static const uint32_t SHA256_K[64] = {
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

typedef struct {
    uint32_t state[8];
    uint64_t bitlen;
    uint8_t  data[64];
    size_t   datalen;
} sha256_ctx_t;

/* Intentionally inlinable hot helpers to verify inline-frame symbolization via .debug */
static inline uint32_t rotr32(uint32_t x, uint32_t n) {
    return (x >> n) | (x << (32u - n));
}

static inline uint32_t sha256_ch(uint32_t x, uint32_t y, uint32_t z) {
    return (x & y) ^ (~x & z);
}

static inline uint32_t sha256_maj(uint32_t x, uint32_t y, uint32_t z) {
    return (x & y) ^ (x & z) ^ (y & z);
}

static inline uint32_t sha256_ep0(uint32_t x) {
    return rotr32(x, 2) ^ rotr32(x, 13) ^ rotr32(x, 22);
}

static inline uint32_t sha256_ep1(uint32_t x) {
    return rotr32(x, 6) ^ rotr32(x, 11) ^ rotr32(x, 25);
}

static inline uint32_t sha256_sig0(uint32_t x) {
    return rotr32(x, 7) ^ rotr32(x, 18) ^ (x >> 3);
}

static inline uint32_t sha256_sig1(uint32_t x) {
    return rotr32(x, 17) ^ rotr32(x, 19) ^ (x >> 10);
}

static NOINLINE void sha256_compress(sha256_ctx_t *ctx, const uint8_t block[64]) {
    uint32_t w[64];
    for (int i = 0; i < 16; ++i) {
        w[i] = ((uint32_t)block[i * 4] << 24) |
               ((uint32_t)block[i * 4 + 1] << 16) |
               ((uint32_t)block[i * 4 + 2] << 8) |
               ((uint32_t)block[i * 4 + 3]);
    }
    for (int i = 16; i < 64; ++i) {
        w[i] = sha256_sig1(w[i - 2]) + w[i - 7] + sha256_sig0(w[i - 15]) + w[i - 16];
    }

    uint32_t a = ctx->state[0];
    uint32_t b = ctx->state[1];
    uint32_t c = ctx->state[2];
    uint32_t d = ctx->state[3];
    uint32_t e = ctx->state[4];
    uint32_t f = ctx->state[5];
    uint32_t g = ctx->state[6];
    uint32_t h = ctx->state[7];

    for (int i = 0; i < 64; ++i) {
        uint32_t t1 = h + sha256_ep1(e) + sha256_ch(e, f, g) + SHA256_K[i] + w[i];
        uint32_t t2 = sha256_ep0(a) + sha256_maj(a, b, c);
        h = g;
        g = f;
        f = e;
        e = d + t1;
        d = c;
        c = b;
        b = a;
        a = t1 + t2;
    }

    ctx->state[0] += a;
    ctx->state[1] += b;
    ctx->state[2] += c;
    ctx->state[3] += d;
    ctx->state[4] += e;
    ctx->state[5] += f;
    ctx->state[6] += g;
    ctx->state[7] += h;
}

static void sha256_init(sha256_ctx_t *ctx) {
    ctx->datalen = 0;
    ctx->bitlen  = 0;
    ctx->state[0] = 0x6a09e667u;
    ctx->state[1] = 0xbb67ae85u;
    ctx->state[2] = 0x3c6ef372u;
    ctx->state[3] = 0xa54ff53au;
    ctx->state[4] = 0x510e527fu;
    ctx->state[5] = 0x9b05688cu;
    ctx->state[6] = 0x1f83d9abu;
    ctx->state[7] = 0x5be0cd19u;
}

static void sha256_update(sha256_ctx_t *ctx, const uint8_t *data, size_t len) {
    for (size_t i = 0; i < len; ++i) {
        ctx->data[ctx->datalen++] = data[i];
        if (ctx->datalen == 64) {
            sha256_compress(ctx, ctx->data);
            ctx->bitlen += 512;
            ctx->datalen = 0;
        }
    }
}

static void sha256_final(sha256_ctx_t *ctx, uint8_t out[32]) {
    size_t i = ctx->datalen;
    ctx->data[i++] = 0x80u;
    if (i > 56) {
        while (i < 64) ctx->data[i++] = 0;
        sha256_compress(ctx, ctx->data);
        i = 0;
    }
    while (i < 56) ctx->data[i++] = 0;

    ctx->bitlen += (uint64_t)ctx->datalen * 8u;
    for (int j = 7; j >= 0; --j) {
        ctx->data[56 + (7 - j)] = (uint8_t)((ctx->bitlen >> (j * 8)) & 0xffu);
    }
    sha256_compress(ctx, ctx->data);

    for (int j = 0; j < 8; ++j) {
        out[j * 4]     = (uint8_t)((ctx->state[j] >> 24) & 0xffu);
        out[j * 4 + 1] = (uint8_t)((ctx->state[j] >> 16) & 0xffu);
        out[j * 4 + 2] = (uint8_t)((ctx->state[j] >> 8)  & 0xffu);
        out[j * 4 + 3] = (uint8_t)(ctx->state[j] & 0xffu);
    }
}

/* ---------- Mixing & JSON Recursive Descent Parser ---------- */

static inline uint64_t mix64(uint64_t x) {
    x += 0x9e3779b97f4a7c15ULL;
    x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ULL;
    x = (x ^ (x >> 27)) * 0x94d049bb133111ebULL;
    return x ^ (x >> 31);
}

typedef struct {
    const uint8_t *buf;
    size_t         len;
    size_t         pos;
    uint64_t       digests[MAX_DIGESTS];
    size_t         digest_count;
} parser_t;

static inline void skip_ws(parser_t *p) {
    while (p->pos < p->len) {
        uint8_t c = p->buf[p->pos];
        if (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
            p->pos++;
        } else {
            break;
        }
    }
}

static inline void push_digest(parser_t *p, uint64_t v) {
    if (p->digest_count < MAX_DIGESTS) {
        p->digests[p->digest_count++] = v;
    }
}

static NOINLINE uint64_t digest_string_node(const uint8_t *s, size_t n, uint32_t depth) {
    sha256_ctx_t ctx;
    uint8_t d = (uint8_t)(depth & 0xffu);
    uint8_t out[32];
    sha256_init(&ctx);
    sha256_update(&ctx, s, n);
    sha256_update(&ctx, &d, 1);
    /* Run a second stretch round so SHA-256 dominates CPU at deep stack frames */
    sha256_final(&ctx, out);
    sha256_init(&ctx);
    sha256_update(&ctx, out, 32);
    sha256_update(&ctx, s, n);
    sha256_final(&ctx, out);

    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) {
        v |= ((uint64_t)out[i]) << (i * 8);
    }
    return v;
}

static NOINLINE uint64_t parse_value(parser_t *p, uint32_t depth);

static NOINLINE uint64_t parse_string(parser_t *p, uint32_t depth) {
    if (p->pos >= p->len || p->buf[p->pos] != '"') return 0;
    p->pos++;
    size_t start = p->pos;
    while (p->pos < p->len && p->buf[p->pos] != '"') {
        if (p->buf[p->pos] == '\\' && p->pos + 1 < p->len) {
            p->pos += 2;
        } else {
            p->pos++;
        }
    }
    size_t end = p->pos;
    if (p->pos < p->len && p->buf[p->pos] == '"') p->pos++;
    return digest_string_node(p->buf + start, end - start, depth);
}

static NOINLINE uint64_t parse_number(parser_t *p, uint32_t depth) {
    int64_t sign = 1;
    if (p->pos < p->len && p->buf[p->pos] == '-') {
        sign = -1;
        p->pos++;
    }
    uint64_t val = 0;
    while (p->pos < p->len && p->buf[p->pos] >= '0' && p->buf[p->pos] <= '9') {
        val = val * 10u + (uint64_t)(p->buf[p->pos] - '0');
        p->pos++;
    }
    uint64_t signed_bits = (sign < 0) ? (uint64_t)(-(int64_t)val) : val;
    return mix64(signed_bits ^ ((uint64_t)depth * 0x9e3779b97f4a7c15ULL));
}

static NOINLINE uint64_t parse_array(parser_t *p, uint32_t depth) {
    p->pos++; /* '[' */
    skip_ws(p);
    uint64_t acc = mix64(0x1111111111111111ULL ^ (uint64_t)depth);
    if (p->pos < p->len && p->buf[p->pos] == ']') {
        p->pos++;
        push_digest(p, acc);
        return acc;
    }
    while (p->pos < p->len) {
        skip_ws(p);
        uint64_t elem = parse_value(p, depth + 1);
        acc = mix64(acc ^ elem);
        skip_ws(p);
        if (p->pos < p->len && p->buf[p->pos] == ',') {
            p->pos++;
        } else if (p->pos < p->len && p->buf[p->pos] == ']') {
            p->pos++;
            break;
        } else {
            break;
        }
    }
    push_digest(p, acc);
    return acc;
}

static NOINLINE uint64_t parse_object(parser_t *p, uint32_t depth) {
    p->pos++; /* '{' */
    skip_ws(p);
    uint64_t acc = mix64(0x2222222222222222ULL ^ (uint64_t)depth);
    if (p->pos < p->len && p->buf[p->pos] == '}') {
        p->pos++;
        push_digest(p, acc);
        return acc;
    }
    while (p->pos < p->len) {
        skip_ws(p);
        uint64_t k = parse_string(p, depth + 1);
        skip_ws(p);
        if (p->pos < p->len && p->buf[p->pos] == ':') p->pos++;
        skip_ws(p);
        uint64_t v = parse_value(p, depth + 1);
        acc = mix64(acc ^ mix64(k ^ v));
        skip_ws(p);
        if (p->pos < p->len && p->buf[p->pos] == ',') {
            p->pos++;
        } else if (p->pos < p->len && p->buf[p->pos] == '}') {
            p->pos++;
            break;
        } else {
            break;
        }
    }
    push_digest(p, acc);
    return acc;
}

static NOINLINE uint64_t parse_value(parser_t *p, uint32_t depth) {
    skip_ws(p);
    if (p->pos >= p->len) return 0;
    uint8_t c = p->buf[p->pos];
    if (c == '{') return parse_object(p, depth);
    if (c == '[') return parse_array(p, depth);
    if (c == '"') return parse_string(p, depth);
    if (c == '-' || (c >= '0' && c <= '9')) return parse_number(p, depth);
    if (c == 't' && p->pos + 4 <= p->len) {
        p->pos += 4;
        return mix64(0x74727565ULL ^ (uint64_t)depth);
    }
    if (c == 'f' && p->pos + 5 <= p->len) {
        p->pos += 5;
        return mix64(0x66616c7365ULL ^ (uint64_t)depth);
    }
    if (c == 'n' && p->pos + 4 <= p->len) {
        p->pos += 4;
        return mix64(0x6e756c6cULL ^ (uint64_t)depth);
    }
    p->pos++;
    return 0;
}

/* Callback invoked FROM Wolfi libc.so.6 qsort() -> exercises app -> libc -> app unwinding! */
static NOINLINE int cmp_u64_asc(const void *a, const void *b) {
    uint64_t va = *(const uint64_t *)a;
    uint64_t vb = *(const uint64_t *)b;
    if (va < vb) return -1;
    if (va > vb) return 1;
    return 0;
}

static NOINLINE void stage_sort_digests(uint64_t *digests, size_t count) {
    qsort(digests, count, sizeof(uint64_t), cmp_u64_asc);
}

static NOINLINE void stage_finalize_iter(const uint64_t *digests, size_t count,
                                         uint64_t root_hash, uint64_t iter_idx,
                                         uint8_t running[32]) {
    sha256_ctx_t ctx;
    uint8_t le8[8];
    sha256_init(&ctx);
    sha256_update(&ctx, running, 32);
    for (size_t i = 0; i < count; ++i) {
        uint64_t v = digests[i];
        for (int b = 0; b < 8; ++b) le8[b] = (uint8_t)((v >> (b * 8)) & 0xffu);
        sha256_update(&ctx, le8, 8);
    }
    for (int b = 0; b < 8; ++b) le8[b] = (uint8_t)((root_hash >> (b * 8)) & 0xffu);
    sha256_update(&ctx, le8, 8);
    for (int b = 0; b < 8; ++b) le8[b] = (uint8_t)((iter_idx >> (b * 8)) & 0xffu);
    sha256_update(&ctx, le8, 8);
    sha256_final(&ctx, running);
}

static NOINLINE void stage_parse_and_eval(const uint8_t *corpus, size_t len,
                                          uint64_t iter_idx, uint8_t running[32]) {
    parser_t p;
    p.buf          = corpus;
    p.len          = len;
    p.pos          = 0;
    p.digest_count = 0;

    uint64_t root = parse_value(&p, 0);
    stage_sort_digests(p.digests, p.digest_count);
    stage_finalize_iter(p.digests, p.digest_count, root, iter_idx, running);
}

static NOINLINE void process_batch(const uint8_t *corpus, size_t len,
                                   uint64_t iter_idx, uint8_t running[32]) {
    stage_parse_and_eval(corpus, len, iter_idx, running);
}

static uint64_t monotonic_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static NOINLINE uint64_t run_benchmark_loop(const uint8_t *corpus, size_t len,
                                            uint64_t max_iters, double duration_s,
                                            uint8_t running[32]) {
    uint64_t start_ns = monotonic_ns();
    uint64_t end_ns   = (duration_s > 0.0)
        ? start_ns + (uint64_t)(duration_s * 1e9)
        : UINT64_MAX;
    uint64_t iter = 0;
    while (iter < max_iters) {
        process_batch(corpus, len, iter, running);
        iter++;
        if (duration_s > 0.0 && (iter & 7u) == 0u) {
            if (monotonic_ns() >= end_ns) break;
        }
    }
    return iter;
}

static uint8_t *read_entire_file(const char *path, size_t *out_len) {
    FILE *f = fopen(path, "rb");
    if (!f) {
        perror("fopen corpus");
        exit(1);
    }
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    if (sz <= 0) {
        fprintf(stderr, "empty corpus\n");
        exit(1);
    }
    rewind(f);
    uint8_t *buf = (uint8_t *)malloc((size_t)sz);
    if (!buf) exit(1);
    if (fread(buf, 1, (size_t)sz, f) != (size_t)sz) {
        perror("fread corpus");
        exit(1);
    }
    fclose(f);
    *out_len = (size_t)sz;
    return buf;
}

int main(int argc, char **argv) {
    const char *corpus_path = "/corpus/payload.json";
    uint64_t    iterations  = 0;
    double      duration_s  = 0.0;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--corpus") == 0 && i + 1 < argc) {
            corpus_path = argv[++i];
        } else if (strcmp(argv[i], "--iterations") == 0 && i + 1 < argc) {
            iterations = strtoull(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--duration") == 0 && i + 1 < argc) {
            duration_s = strtod(argv[++i], NULL);
        }
    }
    if (iterations == 0 && duration_s <= 0.0) {
        iterations = 100;
    }
    if (iterations == 0) {
        iterations = UINT64_MAX;
    }

    size_t corpus_len = 0;
    uint8_t *corpus = read_entire_file(corpus_path, &corpus_len);

    printf("READY pid=%d\n", (int)getpid());
    fflush(stdout);

    uint8_t running[32];
    memset(running, 0, sizeof(running));

    uint64_t t0 = monotonic_ns();
    uint64_t done = run_benchmark_loop(corpus, corpus_len, iterations, duration_s, running);
    uint64_t t1 = monotonic_ns();

    double elapsed_ms = (double)(t1 - t0) / 1e6;
    double ops_s      = (elapsed_ms > 0.0) ? ((double)done / (elapsed_ms / 1e3)) : 0.0;

    char hex[65];
    for (int i = 0; i < 32; ++i) {
        snprintf(hex + i * 2, 3, "%02x", running[i]);
    }
    hex[64] = '\0';

    printf("DONE iterations=%llu elapsed_ms=%.2f ops_per_sec=%.2f checksum=%s\n",
           (unsigned long long)done, elapsed_ms, ops_s, hex);
    fflush(stdout);

    free(corpus);
    return 0;
}
