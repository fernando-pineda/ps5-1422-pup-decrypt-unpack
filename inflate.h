/*
 * Minimal streaming RFC 1950 (zlib) / RFC 1951 (deflate) decompressor.
 * Self-contained: no zlib/libSceZlib dependency, works with the ps5-payload-dev SDK.
 *
 * Stops as soon as out_len bytes have been produced (same behaviour as the
 * zstr/zlib stream used by ps5-pup-unpacker: CopyStream reads exactly N bytes).
 *
 * Returns 0 on success, -1 on error.
 */
#ifndef PUP_MINI_INFLATE_H
#define PUP_MINI_INFLATE_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

typedef int (*pup_inflate_read)(void *ctx, uint8_t *buf, size_t len);
typedef int (*pup_inflate_write)(void *ctx, const uint8_t *buf, size_t len);

#define PUP_INF_WIN  32768u
#define PUP_INF_OBUF 65536u

typedef struct {
  pup_inflate_read  rd;
  void             *rd_ctx;
  pup_inflate_write wr;
  void             *wr_ctx;
  size_t            out_left;

  uint64_t  bitbuf;
  int       bitcnt;
  uint8_t   window[PUP_INF_WIN];
  unsigned  wpos;
  uint8_t   obuf[PUP_INF_OBUF];
  size_t    olen;
} pup_inf;

typedef struct {
  uint16_t count[16];
  uint16_t symbol[288];
} pup_huff;

static int inf_bits(pup_inf *s, int n, uint32_t *v) {
  while (s->bitcnt < n) {
    uint8_t c;
    if (s->rd(s->rd_ctx, &c, 1) != 1) return -1;
    s->bitbuf |= (uint64_t)c << s->bitcnt;
    s->bitcnt += 8;
  }
  *v = (uint32_t)(s->bitbuf & ((UINT64_C(1) << n) - 1));
  s->bitbuf >>= n;
  s->bitcnt -= n;
  return 0;
}

static int inf_flush(pup_inf *s) {
  if (s->olen) {
    if (s->wr(s->wr_ctx, s->obuf, s->olen) != 0) return -1;
    s->olen = 0;
  }
  return 0;
}

/* returns 0 = ok, -1 = error, 1 = requested output size reached */
static int inf_emit(pup_inf *s, uint8_t b) {
  if (s->out_left == 0) return 1;
  s->window[s->wpos] = b;
  s->wpos = (s->wpos + 1) & (PUP_INF_WIN - 1);
  s->obuf[s->olen++] = b;
  s->out_left--;
  if (s->olen == PUP_INF_OBUF && inf_flush(s)) return -1;
  return s->out_left == 0 ? 1 : 0;
}

static int inf_copy(pup_inf *s, unsigned dist, unsigned len) {
  unsigned src = (s->wpos - dist) & (PUP_INF_WIN - 1);
  for (unsigned i = 0; i < len; i++) {
    int rc = inf_emit(s, s->window[src]);
    if (rc) return rc;
    src = (src + 1) & (PUP_INF_WIN - 1);
  }
  return 0;
}

static int inf_huft_build(pup_huff *h, const uint8_t *lengths, int n) {
  int offs[16], left = 1;
  memset(h->count, 0, sizeof(h->count));
  for (int i = 0; i < n; i++) h->count[lengths[i]]++;
  if (h->count[0] == n) return 0;
  for (int i = 1; i <= 15; i++) {
    left <<= 1;
    left -= h->count[i];
    if (left < 0) return -1;
  }
  offs[1] = 0;
  for (int i = 1; i < 15; i++) offs[i + 1] = offs[i] + h->count[i];
  for (int i = 0; i < n; i++) {
    if (lengths[i]) h->symbol[offs[lengths[i]]++] = (uint16_t)i;
  }
  return 0;
}

static int inf_huft_decode(pup_inf *s, const pup_huff *h, int *sym) {
  int code = 0, first = 0, index = 0;
  for (int len = 1; len <= 15; len++) {
    uint32_t bit;
    if (inf_bits(s, 1, &bit)) return -1;
    code |= (int)bit;
    int count = h->count[len];
    if (code - count < first) {
      *sym = h->symbol[index + (code - first)];
      return 0;
    }
    index += count;
    first += count;
    first <<= 1;
    code <<= 1;
  }
  return -1;
}

static const uint16_t inf_len_base[29] = {
  3,4,5,6,7,8,9,10,11,13,15,17,19,23,27,31,35,43,51,59,
  67,83,99,115,131,163,195,227,258
};
static const uint8_t inf_len_extra[29] = {
  0,0,0,0,0,0,0,0,1,1,1,1,2,2,2,2,3,3,3,3,4,4,4,4,5,5,5,5,0
};
static const uint16_t inf_dist_base[30] = {
  1,2,3,4,5,7,9,13,17,25,33,49,65,97,129,193,257,385,513,769,
  1025,1537,2049,3073,4097,6145,8193,12289,16385,24577
};
static const uint8_t inf_dist_extra[30] = {
  0,0,0,0,1,1,2,2,3,3,4,4,5,5,6,6,7,7,8,8,9,9,10,10,11,11,12,12,13,13
};
static const uint8_t inf_cl_order[19] = {
  16,17,18,0,8,7,9,6,10,5,11,4,12,3,13,2,14,1,15
};

static int pup_inflate(pup_inflate_read rd, void *rd_ctx,
                       pup_inflate_write wr, void *wr_ctx, size_t out_len) {
  pup_inf s;
  uint8_t hdr[2];
  int rc = 0;

  memset(&s, 0, sizeof(s));
  s.rd = rd;
  s.rd_ctx = rd_ctx;
  s.wr = wr;
  s.wr_ctx = wr_ctx;
  s.out_left = out_len;

  if (rd(rd_ctx, hdr, 2) != 2) return -1;
  if ((hdr[0] & 0x0f) != 8 || (hdr[0] >> 4) > 7) return -1;
  if ((((unsigned)hdr[0] << 8) | hdr[1]) % 31) return -1;
  if (hdr[1] & 0x20) return -1; /* preset dictionary not supported */

  for (;;) {
    uint32_t v, final, type;

    if (s.out_left == 0) break;
    if (inf_bits(&s, 1, &v)) return -1;
    final = v;
    if (inf_bits(&s, 2, &v)) return -1;
    type = v;

    if (type == 0) { /* stored */
      int pad = s.bitcnt & 7;
      uint32_t len, nlen;
      s.bitbuf >>= pad;
      s.bitcnt -= pad;
      if (inf_bits(&s, 16, &len) || inf_bits(&s, 16, &nlen)) return -1;
      if ((len ^ 0xffffu) != nlen) return -1;
      while (len--) {
        uint8_t c;
        if (s.bitcnt >= 8) {
          c = (uint8_t)(s.bitbuf & 0xffu);
          s.bitbuf >>= 8;
          s.bitcnt -= 8;
        } else if (s.rd(s.rd_ctx, &c, 1) != 1) {
          return -1;
        }
        rc = inf_emit(&s, c);
        if (rc < 0) return -1;
        if (rc > 0) break;
      }
    } else if (type == 1 || type == 2) { /* fixed / dynamic huffman */
      pup_huff lit, dist;

      if (type == 1) {
        uint8_t ll[288], dl[32];
        for (int i = 0; i < 144; i++) ll[i] = 8;
        for (int i = 144; i < 256; i++) ll[i] = 9;
        for (int i = 256; i < 280; i++) ll[i] = 7;
        for (int i = 280; i < 288; i++) ll[i] = 8;
        for (int i = 0; i < 32; i++) dl[i] = 5;
        if (inf_huft_build(&lit, ll, 288) || inf_huft_build(&dist, dl, 32))
          return -1;
      } else {
        uint32_t hlit, hdist, hclen;
        uint8_t clen[19], lens[286 + 30];
        pup_huff cl;

        if (inf_bits(&s, 5, &hlit) || inf_bits(&s, 5, &hdist) ||
            inf_bits(&s, 4, &hclen)) return -1;
        hlit += 257;
        hdist += 1;
        hclen += 4;
        if (hlit > 286 || hdist > 30) return -1;

        memset(clen, 0, sizeof(clen));
        for (uint32_t i = 0; i < hclen; i++) {
          if (inf_bits(&s, 3, &v)) return -1;
          clen[inf_cl_order[i]] = (uint8_t)v;
        }
        if (inf_huft_build(&cl, clen, 19)) return -1;

        memset(lens, 0, sizeof(lens));
        uint32_t n = 0, total = hlit + hdist;
        while (n < total) {
          int sym;
          if (inf_huft_decode(&s, &cl, &sym)) return -1;
          if (sym < 16) {
            lens[n++] = (uint8_t)sym;
          } else {
            uint32_t rep, extra;
            uint8_t val = 0;
            if (sym == 16) {
              if (n == 0) return -1;
              val = lens[n - 1];
              if (inf_bits(&s, 2, &extra)) return -1;
              rep = 3 + extra;
            } else if (sym == 17) {
              if (inf_bits(&s, 3, &extra)) return -1;
              rep = 3 + extra;
            } else if (sym == 18) {
              if (inf_bits(&s, 7, &extra)) return -1;
              rep = 11 + extra;
            } else {
              return -1;
            }
            if (n + rep > total) return -1;
            while (rep--) lens[n++] = val;
          }
        }
        if (inf_huft_build(&lit, lens, (int)hlit)) return -1;
        if (inf_huft_build(&dist, lens + hlit, (int)hdist)) return -1;
      }

      for (;;) {
        int sym;
        if (inf_huft_decode(&s, &lit, &sym)) return -1;
        if (sym < 256) {
          rc = inf_emit(&s, (uint8_t)sym);
          if (rc < 0) return -1;
          if (rc > 0) break;
        } else if (sym == 256) {
          break;
        } else {
          int li = sym - 257;
          uint32_t extra;
          int dsym;
          if (li < 0 || li >= 29) return -1;
          if (inf_bits(&s, inf_len_extra[li], &extra)) return -1;
          unsigned length = inf_len_base[li] + extra;
          if (inf_huft_decode(&s, &dist, &dsym)) return -1;
          if (dsym < 0 || dsym >= 30) return -1;
          if (inf_bits(&s, inf_dist_extra[dsym], &extra)) return -1;
          unsigned distance = inf_dist_base[dsym] + extra;
          rc = inf_copy(&s, distance, length);
          if (rc < 0) return -1;
          if (rc > 0) break;
        }
      }
    } else {
      return -1;
    }

    if (rc > 0 || final) break;
  }

  if (inf_flush(&s)) return -1;
  return 0;
}

#endif /* PUP_MINI_INFLATE_H */
