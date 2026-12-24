/*
 * PS5 14.22: PUP decrypt + unpack in one payload.
 *
 * Combineert den /dev/pup_update0-Ioctl-Entschluesselungsoracle aus
 * zecoxao/ps5-pup-decrypt mit der Extraktionslogik aus
 * zecoxao/ps5-pup-unpacker in einem einzigen Prozess.
 *
 * Ablauf:
 *   1. BLS-Header (0x400 Bytes) aus INPUT_PUP lesen und verifizieren.
 *   2. Pro BLS-Eintrag: /dev/pup_update0 oeffnen, BLS-Header verifizieren,
 *      inneren PUP-Header + alle Segmente entschluesseln und nach
 *      /mnt/usb0/<entryname>.dec schreiben.
 *   3. Direkt im Anschluss diese .dec-Datei mit demselben Algorithmus wie
 *      pup_unpacker extrahieren (zlib / Blocktabellen / ID-Namen).
 *
 * Benoetigt erhohte Privilegien auf der Konsole (kstuff-ng / root).
 * Keine Sony-Binaries, Schluessel oder Firmware-Dateien enthalten.
 */
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <ps5/kernel.h>
#include <ps5/klog.h>

#include "inflate.h"

/* ------------------------------------------------------------------ */
/* Konfiguration                                                       */
/* ------------------------------------------------------------------ */
#ifndef INPUT_PUP
#define INPUT_PUP       "/mnt/usb0/safe.PS5UPDATE.PUP"
#endif
#ifndef OUTPUT_ROOT
#define OUTPUT_ROOT     "/mnt/usb0/pup_extracted"
#endif
#ifndef LOG_PATH_USB
#define LOG_PATH_USB    "/mnt/usb0/pup1422.log"
#endif
#ifndef LOG_PATH_DATA
#define LOG_PATH_DATA   "/data/pup1422.log"
#endif
#ifndef PUP_DEVICE
#define PUP_DEVICE      "/dev/pup_update0"
#endif
#ifndef DEC_DIR
#define DEC_DIR         "/mnt/usb0"      /* Ort der <entry>.dec-Zwischendatei */
#endif
#define BLS_HEADER_SIZE 0x400u
#define BUF_ALIGN       0x4000u
#ifndef KEEP_DEC
#define KEEP_DEC        1       /* 0 = .dec-Zwischendatei nach Erfolg loeschen */
#endif

static int log_fd_usb = -1, log_fd_data = -1;

static void plog(const char *fmt, ...) {
  char buf[1024];
  va_list ap;
  va_start(ap, fmt);
  int n = vsnprintf(buf, sizeof(buf), fmt, ap);
  va_end(ap);
  if (n < 0) return;
  if (n >= (int)sizeof(buf)) n = (int)sizeof(buf) - 1;
  if (log_fd_usb >= 0) { write(log_fd_usb, buf, (size_t)n); fsync(log_fd_usb); }
  if (log_fd_data >= 0) { write(log_fd_data, buf, (size_t)n); }
  if (n == 0 || buf[n - 1] != '\n') {
    if (log_fd_usb >= 0) write(log_fd_usb, "\n", 1);
    if (log_fd_data >= 0) write(log_fd_data, "\n", 1);
  }
  klog_printf("%s", buf);
}

#define LOG(...) plog(__VA_ARGS__)

/* ------------------------------------------------------------------ */
/* Privilegien: /dev/pup_update0 benoetigt erhohte ucred-Rechte         */
/* ( siehe sdk/source/main.c von zecoxao/ps5-pup-decrypt )             */
/* ------------------------------------------------------------------ */
static int raise_privileges(void) {
  uint8_t full[16], origcaps[16];
  pid_t pid = getpid();
  uint64_t orig = kernel_get_ucred_authid(pid);
  static const uint64_t cands[] = {
    0x4801000000000013ull, 0x4800000000010003ull, 0x4800000000000010ull,
    0x4800000000000007ull, 0x4800000000000002ull, 0x4001000000000002ull,
    0x4800000000000001ull, 0x4801000000000014ull
  };
  memset(full, 0xff, sizeof(full));
  LOG("orig authid=0x%016llx", (unsigned long long)orig);
  if (kernel_get_ucred_caps(pid, origcaps)) LOG("get caps failed");
  if (kernel_set_ucred_caps(pid, full)) LOG("set caps failed");
  for (unsigned i = 0; i < sizeof(cands) / sizeof(cands[0]); i++) {
    if (kernel_set_ucred_authid(pid, cands[i])) {
      LOG("authid 0x%016llx failed", (unsigned long long)cands[i]);
      continue;
    }
    int fd = open(PUP_DEVICE, O_RDWR, 0);
    LOG("authid 0x%016llx -> open %s fd=%d errno=%d",
        (unsigned long long)cands[i], PUP_DEVICE, fd, errno);
    if (fd >= 0) { close(fd); return 0; }
  }
  kernel_set_ucred_authid(pid, orig);
  kernel_set_ucred_caps(pid, origcaps);
  return -1;
}

/* ------------------------------------------------------------------ */
/* Strukturen                                                          */
/* ------------------------------------------------------------------ */
#define BLS_MAGIC 0x32424C53u   /* "SLB2" */
#define PUP_MAGIC 0xEEF51454u

typedef struct {
  uint32_t block_offset;
  uint32_t size;
  uint8_t  reserved[8];
  char     name[32];
} bls_entry;

typedef struct {
  uint32_t magic;
  uint32_t version;
  uint32_t flags;
  uint32_t file_count;
  uint32_t block_count;
  uint8_t  unknown[12];
  bls_entry entry_list[];
} bls_header;                   /* 0x20 Bytes + entry_list[] */

typedef struct {
  uint32_t magic;
  uint32_t unknown_04;
  uint16_t unknown_08;
  uint8_t  flags;
  uint8_t  unknown_0B;
  uint16_t unknown_0C;
  uint16_t unknown_0E;
} pup_file_header;              /* 0x10 */

typedef struct {
  pup_file_header file_header;
  uint64_t file_size;
  uint16_t segment_count;
  uint16_t unknown_1A;
  uint32_t unknown_1C;
} pup_header;                   /* 0x20 */

typedef struct {
  uint32_t flags;
  uint32_t flags2;
  int64_t  offset;
  uint64_t compressed_size;
  uint64_t uncompressed_size;
} pup_segment;                  /* 0x20 */

typedef struct {
  uint32_t offset;
  uint32_t size;
} pup_block_info;

/* Ioctl-Argumentstrukturen (identisch zu encryptsrv_args.h) */
typedef struct { void *buffer; unsigned long length; unsigned long unknown; } verify_blsheader_args;
typedef struct { void *buffer; size_t length; int type; } decrypt_header_args;
typedef struct { uint16_t index; void *buffer; size_t length; } verify_segment_args;
typedef struct { uint16_t index; void *buffer; size_t length; } decrypt_segment_args;
typedef struct {
  uint16_t entry_index;
  uint16_t block_index;
  void    *block_buffer;
  size_t   block_length;
  void    *table_buffer;
  size_t   table_length;
} decrypt_segment_block_args;

/* ------------------------------------------------------------------ */
/* /dev/pup_update0 Ioctl-Oracle                                       */
/* ------------------------------------------------------------------ */
static int translate_type(int type) {
  switch (type) {
    case 0: case 3: return 0;
    case 1: case 4: return 1;
    case 2: case 5: return 2;
    default: return 0;
  }
}

static int encsrv_verify_blsheader(int fd, void *buf, size_t len) {
  verify_blsheader_args a;
  memset(&a, 0, sizeof(a));
  a.buffer = buf;
  a.length = len;
  a.unknown = 0;
  return ioctl(fd, 0xC0104401, &a);
}

static int encsrv_decrypt_header(int fd, void *buf, size_t len, int type) {
  decrypt_header_args a;
  memset(&a, 0, sizeof(a));
  a.buffer = buf;
  a.length = len;
  a.type = translate_type(type);
  return ioctl(fd, 0xC0184402, &a);
}

static int encsrv_verify_segment(int fd, uint16_t index, void *buf,
                                 size_t len, int additional) {
  verify_segment_args a;
  memset(&a, 0, sizeof(a));
  a.index = index;
  a.buffer = buf;
  a.length = len;
  return ioctl(fd, additional ? 0xC0184403 : 0xC0184404, &a);
}

static int encsrv_decrypt_segment(int fd, uint16_t index, void *buf, size_t len) {
  decrypt_segment_args a;
  memset(&a, 0, sizeof(a));
  a.index = index;
  a.buffer = buf;
  a.length = len;
  return ioctl(fd, 0xC0184405, &a);
}

static int encsrv_decrypt_segment_block(int fd, uint16_t entry_index,
                                        uint16_t block_index, void *block_buf,
                                        size_t block_len, void *table_buf,
                                        size_t table_len) {
  decrypt_segment_block_args a;
  memset(&a, 0, sizeof(a));
  a.entry_index   = entry_index;
  a.block_index   = block_index;
  a.block_buffer  = block_buf;
  a.block_length  = block_len;
  a.table_buffer  = table_buf;
  a.table_length  = table_len;
  return ioctl(fd, 0xC0284406, &a);
}

/* ------------------------------------------------------------------ */
/* Hilfsfunktionen                                                     */
/* ------------------------------------------------------------------ */
static void *aligned_buf(size_t size) {
  size = (size + BUF_ALIGN - 1) & ~(BUF_ALIGN - 1);
  if (size == 0) size = BUF_ALIGN;
  return aligned_alloc(BUF_ALIGN, size);
}

typedef struct { int fd; } fd_ctx;
typedef struct { uint8_t *p; size_t len; size_t pos; } mem_ctx;

static int cb_fd_read(void *c, uint8_t *buf, size_t len) {
  int fd = ((fd_ctx *)c)->fd;
  size_t got = 0;
  while (got < len) {
    ssize_t r = read(fd, buf + got, len - got);
    if (r <= 0) break;
    got += (size_t)r;
  }
  return (int)got;
}

static int cb_fd_write(void *c, const uint8_t *buf, size_t len) {
  int fd = ((fd_ctx *)c)->fd;
  size_t done = 0;
  while (done < len) {
    ssize_t w = write(fd, buf + done, len - done);
    if (w <= 0) return -1;
    done += (size_t)w;
  }
  return 0;
}

static int cb_mem_read(void *c, uint8_t *buf, size_t len) {
  mem_ctx *m = (mem_ctx *)c;
  if (len > m->len - m->pos) return -1;
  memcpy(buf, m->p + m->pos, len);
  m->pos += len;
  return (int)len;
}

static int cb_mem_write(void *c, const uint8_t *buf, size_t len) {
  mem_ctx *m = (mem_ctx *)c;
  if (len > m->len - m->pos) return -1;
  memcpy(m->p + m->pos, buf, len);
  m->pos += len;
  return 0;
}

static int copy_fd(int in, int out, uint64_t len) {
  uint8_t buf[65536];
  fd_ctx oc = { out };
  while (len > 0) {
    size_t chunk = len < sizeof(buf) ? (size_t)len : sizeof(buf);
    ssize_t r = read(in, buf, chunk);
    if (r <= 0) return -1;
    if (cb_fd_write(&oc, buf, (size_t)r)) return -1;
    len -= (uint64_t)r;
  }
  return 0;
}

/* ------------------------------------------------------------------ */
/* Teil 1: Entschluesselung (/dev/pup_update0 -> <entry>.dec)           */
/* ------------------------------------------------------------------ */
enum { IO_NOSEEK = 0, IO_ABS0, IO_BASE, IO_REL };

typedef struct {
  int   in_fd;
  int   out_fd;
  int   dev_fd;
  off_t in_base;      /* entry.block_offset * 512 */
  int   pup_type;
} dec_ctx;

static int seek_fd(int fd, int mode, off_t base, off_t rel) {
  off_t target;
  switch (mode) {
    case IO_NOSEEK: return 0;
    case IO_ABS0:   target = 0; break;
    case IO_BASE:   target = base; break;
    case IO_REL:    target = base + rel; break;
    default:        return -1;
  }
  return lseek(fd, target, SEEK_SET) < 0 ? -1 : 0;
}

static ssize_t read_io(const dec_ctx *c, int mode, off_t rel,
                       void *buf, size_t len) {
  if (seek_fd(c->in_fd, mode, c->in_base, rel)) return -1;
  size_t got = 0;
  while (got < len) {
    ssize_t r = read(c->in_fd, (uint8_t *)buf + got, len - got);
    if (r <= 0) break;
    got += (size_t)r;
  }
  return got == len ? (ssize_t)got : -1;
}

static ssize_t write_io(const dec_ctx *c, int mode, off_t rel,
                        const void *buf, size_t len) {
  off_t out_base = 0; /* output_base_offset ist immer 0 */
  if (seek_fd(c->out_fd, mode, out_base, rel)) return -1;
  size_t done = 0;
  while (done < len) {
    ssize_t w = write(c->out_fd, (const uint8_t *)buf + done, len - done);
    if (w <= 0) break;
    done += (size_t)w;
  }
  return done == len ? (ssize_t)done : -1;
}

static int verify_segment(const dec_ctx *c, uint16_t index,
                          const pup_segment *seg, int additional) {
  int rc = -1;
  uint8_t *buf = (uint8_t *)aligned_buf((size_t)seg->compressed_size);
  if (!buf) return -1;
  if (read_io(c, IO_REL, (off_t)seg->offset, buf, (size_t)seg->compressed_size) !=
      (ssize_t)seg->compressed_size) {
    LOG("  Failed to read segment #%u for verification\n", index);
    goto end;
  }
  rc = encsrv_verify_segment(c->dev_fd, index, buf,
                             (size_t)seg->compressed_size, additional);
  if (rc != 0) LOG("  Failed to verify segment #%u: %d\n", index, rc);
end:
  free(buf);
  return rc;
}

static int verify_segments(const dec_ctx *c, const pup_segment *segs,
                           uint16_t count) {
  int rc = 0;
  for (uint16_t i = 0; i < count; i++) {
    if ((segs[i].flags & 0xF0000000u) == 0xE0000000u) {
      rc = verify_segment(c, i, &segs[i], 1);
      if (rc < 0) return rc;
    }
  }
  for (uint16_t i = 0; i < count; i++) {
    if ((segs[i].flags & 0xF0000000u) == 0xF0000000u) {
      rc = verify_segment(c, i, &segs[i], 0);
      if (rc < 0) return rc;
    }
  }
  return rc;
}

static int decrypt_segment(const dec_ctx *c, uint16_t index,
                           const pup_segment *seg) {
  int rc = -1;
  int is_compressed = (seg->flags & 8u) != 0;
  uint64_t remaining = seg->compressed_size;
  if (is_compressed) remaining &= ~0xFull;
  if (remaining == 0) return 0;

  uint8_t *buf = (uint8_t *)aligned_buf((size_t)seg->compressed_size);
  if (!buf) return -1;

  uint64_t pad = seg->compressed_size & 0xFull;
  uint64_t enc_size = remaining;
  if (seg->compressed_size < remaining) enc_size = seg->compressed_size;

  if (read_io(c, IO_REL, (off_t)seg->offset, buf, (size_t)enc_size) !=
      (ssize_t)enc_size) {
    LOG("  Failed to read segment #%u\n", index);
    goto end;
  }
  rc = encsrv_decrypt_segment(c->dev_fd, index, buf, (size_t)enc_size);
  if (rc != 0) {
    LOG("  Failed to decrypt segment #%u: %d\n", index, rc);
    goto end;
  }

  uint64_t plain_size = remaining - pad;
  if (!is_compressed || enc_size != remaining) plain_size = enc_size;

  if (write_io(c, IO_REL, (off_t)seg->offset, buf, (size_t)plain_size) !=
      (ssize_t)plain_size) {
    LOG("  Failed to write segment #%u\n", index);
    rc = -1;
    goto end;
  }
  rc = 0;
end:
  free(buf);
  return rc;
}

static int find_table_segment(uint16_t index, const pup_segment *segs,
                              uint16_t count, uint16_t *table_index) {
  if (((index | 0x100u) & 0xF00u) == 0xF00u) return -1;
  for (uint16_t i = 0; i < count; i++) {
    if ((segs[i].flags & 1u) && (uint32_t)(segs[i].flags >> 20) == index) {
      *table_index = i;
      return 0;
    }
  }
  return -2;
}

static int decrypt_segment_blocks(const dec_ctx *c, uint16_t index,
                                  const pup_segment *seg, uint16_t table_index,
                                  const pup_segment *table_seg) {
  int rc = -1;
  int is_compressed = (seg->flags & 8u) != 0;
  size_t table_len = (size_t)table_seg->compressed_size;
  uint8_t *table_plain = NULL;   /* bei zlib-Tabellen: entpackte Kopie */
  if (table_len == 0) return 0;

  uint8_t *table_buf = (uint8_t *)aligned_buf(table_len);
  if (!table_buf) return -1;
  if (read_io(c, IO_REL, (off_t)table_seg->offset, table_buf, table_len) !=
      (ssize_t)table_len) {
    LOG("  Failed to read table #%u for segment #%u\n", table_index, index);
    goto end;
  }
  rc = encsrv_decrypt_segment(c->dev_fd, table_index, table_buf, table_len);
  if (rc != 0) {
    LOG("  Failed to decrypt table #%u for segment #%u: %d\n",
        table_index, index, rc);
    goto end;
  }

  uint64_t block_size = 1ULL << (((seg->flags & 0xF000u) >> 12) + 12);
  uint64_t block_count = (block_size + seg->uncompressed_size - 1) / block_size;
  uint64_t tail_size = seg->uncompressed_size % block_size;
  if (tail_size == 0) tail_size = block_size;

  pup_block_info *info = NULL;
  if (is_compressed) {
    /* Ioctl-Argumente bleiben wie in decrypt.c: table_buf/table_len (wie vom
     * Geraet geliefert). Fuer die Blockinfo-Auswertung liegt bei zlib-Tabellen
     * (flags & 8) aber noch der komprimierte Blob vor -> entpackte Kopie. */
    uint8_t *base = table_buf;
    size_t base_len = table_len;
    if (table_seg->flags & 8u) {
      size_t plain_len = (size_t)table_seg->uncompressed_size;
      table_plain = (uint8_t *)aligned_buf(plain_len ? plain_len : 1);
      if (!table_plain) { rc = -1; goto end; }
      mem_ctx im = { table_buf, table_len, 0 }, om = { table_plain, plain_len, 0 };
      if (pup_inflate(cb_mem_read, &im, cb_mem_write, &om, plain_len)) {
        LOG("  Failed to inflate table #%u for segment #%u\n",
            table_index, index);
        rc = -1;
        goto end;
      }
      base = table_plain;
      base_len = plain_len;
    }
    if (base_len != (32 + sizeof(pup_block_info)) * block_count) {
      /* wie decrypt.c: nur Warnung, weiterarbeiten */
      LOG("  Strange segment #%u table: %llu vs %llu\n", index,
          (unsigned long long)base_len,
          (unsigned long long)((32 + sizeof(pup_block_info)) * block_count));
    }
    if (base_len < (32 + sizeof(pup_block_info)) * block_count) {
      LOG("  Table #%u too small for %llu blocks\n",
          table_index, (unsigned long long)block_count);
      rc = -1;
      goto end;
    }
    info = (pup_block_info *)&base[32 * block_count];
  }

  size_t blk_cap = (size_t)block_size + 0x1000;
  uint8_t *blk_buf = (uint8_t *)aligned_buf(blk_cap);
  if (!blk_buf) { rc = -1; goto end; }

  uint64_t remaining = seg->compressed_size;
  uint64_t last = block_count > 0 ? block_count - 1 : 0;
  uint32_t mask = (seg->flags2 & 1u) ? 0x1ffu : 0xfu;
  int seeked = 0;
  rc = -1;

  for (uint64_t i = 0; i < block_count; i++) {
    size_t read_size;
    int64_t block_offset = 0;

    if (is_compressed) {
      pup_block_info *bi = &info[i];
      uint32_t unpadded = (bi->size & ~mask) - (bi->size & mask);
      read_size = (size_t)block_size;
      if (unpadded != block_size) {
        read_size = bi->size;
        if (i != last || tail_size != bi->size) read_size &= (size_t)~mask;
      }
      if (info[0].offset != 0) block_offset = (int64_t)bi->offset;
    } else {
      read_size = remaining < block_size ? (size_t)remaining : (size_t)block_size;
    }
    if (read_size > blk_cap) { rc = -1; goto block_end; }

    int mode = seeked ? IO_NOSEEK : IO_REL;
    off_t rel = seeked ? 0 : (off_t)((int64_t)seg->offset +
                                     (block_offset != 0 ? block_offset : 0));

    if (read_io(c, mode, rel, blk_buf, read_size) != (ssize_t)read_size) {
      LOG("  Failed to read block %llu/%llu for segment #%u\n",
          (unsigned long long)i, (unsigned long long)block_count, index);
      goto block_end;
    }
    rc = encsrv_decrypt_segment_block(c->dev_fd, index, (uint16_t)i, blk_buf,
                                      read_size, table_buf, table_len);
    if (rc < 0) {
      LOG("  Failed to decrypt block %llu of segment #%u: %d (%s)\n",
          (unsigned long long)i, index, rc, strerror(errno));
      rc = 0; /* wie Referenz: weiter versuchen */
    }
    if (write_io(c, mode, rel, blk_buf, read_size) != (ssize_t)read_size) {
      LOG("  Failed to write block %llu of segment #%u\n",
          (unsigned long long)i, index);
      rc = -1;
      goto block_end;
    }
    seeked = 1;
    remaining = remaining > read_size ? remaining - read_size : 0;
  }
  rc = 0;
block_end:
  free(blk_buf);
end:
  free(table_plain);
  free(table_buf);
  return rc;
}

static int decrypt_pup_data(dec_ctx *c) {
  int rc = -1;
  uint8_t *header_data = NULL;
  pup_file_header fh;

  if (read_io(c, IO_BASE, 0, &fh, sizeof(fh)) != (ssize_t)sizeof(fh)) {
    LOG("Failed to read PUP entry header!\n");
    return -1;
  }
  if (fh.magic != PUP_MAGIC) {
    LOG("PUP header magic is invalid: %08x\n", fh.magic);
    return -1;
  }
  size_t header_size = (size_t)fh.unknown_0C + (size_t)fh.unknown_0E;
  if (header_size < sizeof(pup_header)) {
    LOG("Invalid PUP header size: %zu\n", header_size);
    return -1;
  }

  header_data = (uint8_t *)aligned_buf(header_size);
  if (!header_data) return -1;
  memcpy(header_data, &fh, sizeof(fh));
  if (header_size > sizeof(fh)) {
    if (read_io(c, IO_NOSEEK, 0, header_data + sizeof(fh),
                header_size - sizeof(fh)) !=
        (ssize_t)(header_size - sizeof(fh))) {
      LOG("Failed to read rest of PUP entry header!\n");
      goto end;
    }
  }

  if ((fh.flags & 1u) != 0) {
    LOG("Can't decrypt network PUP!\n");
    goto end;
  }
  rc = encsrv_decrypt_header(c->dev_fd, header_data, header_size, c->pup_type);
  if (rc != 0) {
    LOG("Failed to decrypt header: %d\n", rc);
    goto end;
  }

  if (write_io(c, IO_BASE, 0, header_data, header_size) !=
      (ssize_t)header_size) {
    LOG("Failed to write PUP entry header!\n");
    rc = -1;
    goto end;
  }

  pup_header *header = (pup_header *)header_data;
  pup_segment *segments = (pup_segment *)&header_data[0x20];
  uint16_t count = header->segment_count;
  if (0x20 + (size_t)count * sizeof(pup_segment) > header_size) {
    LOG("Invalid segment_count: %u\n", count);
    rc = -1;
    goto end;
  }

  LOG("Verifying %u segments...\n", count);
  rc = verify_segments(c, segments, count);
  if (rc < 0) goto end;

  LOG("Decrypting %u segments...\n", count);
  for (uint16_t i = 0; i < count; i++) {
    const pup_segment *seg = &segments[i];
    uint32_t special = seg->flags & 0xF0000000u;
    if (special == 0xE0000000u || special == 0xF0000000u) continue;

    if (seg->flags & 0x800u) {
      uint16_t table_index;
      rc = find_table_segment(i, segments, count, &table_index);
      if (rc < 0) {
        LOG("  No table for segment #%u (rc=%d), skipping\n", i, rc);
        continue;
      }
      rc = decrypt_segment_blocks(c, i, seg, table_index, &segments[table_index]);
    } else {
      rc = decrypt_segment(c, i, seg);
    }
    if (rc < 0) goto end;
  }
  rc = 0;
end:
  free(header_data);
  return rc;
}

/* ------------------------------------------------------------------ */
/* Teil 2: Extraktion (.dec -> Einzeldateien)                           */
/* ------------------------------------------------------------------ */
static const char *file_name_for_id(uint32_t id) {
  switch (id) {
    case 0x1:   return "eula.xml";
    case 0x2:   return "updatemode.self";
    case 0x3:   return "emc_salina_a.bin";
    case 0x4:   return "mbr.bin";
    case 0x5:   return "kernel.bin";
    case 0x6:   return "unk_06.bin";
    case 0x7:   return "unk_07.bin";
    case 0x8:   return "unk_08.bin";
    case 0x9:   return "unk_09.bin";
    case 0xa:   return "CP.bin";
    case 0xb:   return "titania.bls";
    case 0xc:   return "version_name.xml";
    case 0xd:   return "emc_salina_b.bin";
    case 0xe:   return "eap_kbl.bin";
    case 0xf:   return "bd_firm_info.json";
    case 0x10:  return "emc_salina_c.bls";
    case 0x11:  return "floyd_salina_c.bls";
    case 0x12:  return "usb_pdc_salina_c.bls";
    case 0x14:  return "emc_salina_d.bls";
    case 0x15:  return "eap_kbl_2.bin";
    case 0x16:  return "font.zip";
    case 0x100: return "ariel_sec_ldr_a.bin";
    case 0x101: return "oberon_sec_ldr_a.bin";
    case 0x102: return "oberon_sec_ldr_b.bin";
    case 0x103: return "oberon_sec_ldr_c.bin";
    case 0x104: return "oberon_sec_ldr_d.bin";
    case 0x105: return "oberon_sec_ldr_e.bin";
    case 0x106: return "oberon_sec_ldr_f.bin";
    case 0x2f0: return "qa_test_1.pkg";
    case 0x2f1: return "qa_test_2.pkg";
    case 0x2f2: return "qa_test_3.pkg";
    default:    return NULL;
  }
}

static const char *device_name_for_id(uint32_t id) {
  switch (id) {
    case 0x200: return "/dev/unk_512.bin";
    case 0x201: return "/dev/wlanbt.bin";
    case 0x202: return "/dev/unk_514.bin";
    case 0x203: return "/dev/ssd0.system_b";
    case 0x204: return "/dev/ssd0.system_ex_b";
    case 0x205: return "/dev/unk_517.bin";
    case 0x206: return "/dev/unk_518.bin";
    case 0x207: return "/dev/ssd0.preinst";
    default:    return NULL;
  }
}

static int mkdir_p(const char *path) {
  char tmp[1024];
  size_t len = strlen(path);
  if (len >= sizeof(tmp)) return -1;
  memcpy(tmp, path, len + 1);
  for (char *p = tmp + 1; *p; p++) {
    if (*p == '/') {
      *p = '\0';
      if (mkdir(tmp, 0777) && errno != EEXIST) return -1;
      *p = '/';
    }
  }
  if (mkdir(tmp, 0777) && errno != EEXIST) return -1;
  return 0;
}

static int make_parent_dirs(char *path) {
  char *slash = strrchr(path, '/');
  if (!slash || slash == path) return 0;
  char saved = *slash;
  *slash = '\0';
  int rc = mkdir_p(path);
  *slash = saved;
  return rc;
}

static int prepare_out_name(uint32_t id, const char *name,
                            char *dst, size_t dstsz) {
  const char *slash = strrchr(name, '/');
  const char *file = slash ? slash + 1 : name;
  if (slash) {
    size_t dirlen = (size_t)(slash - name) + 1;
    if (dirlen >= dstsz) return -1;
    memcpy(dst, name, dirlen);
    dst[dirlen] = '\0';
    return snprintf(dst + dirlen, dstsz - dirlen, "%u_%s", id, file) < 0 ? -1 : 0;
  }
  return snprintf(dst, dstsz, "%u_%s", id, file) < 0 ? -1 : 0;
}

static int extract_segment(int fd, const pup_segment *segs, uint16_t count,
                           uint16_t index, const char *out_path) {
  const pup_segment *seg = &segs[index];
  int out = -1;
  uint8_t *table_buf = NULL;
  uint8_t *blk_buf = NULL;
  int rc = -1;
  fd_ctx in_fc = { fd }, out_fc = { -1 };

  out = open(out_path, O_WRONLY | O_CREAT | O_TRUNC, 0666);
  if (out < 0) {
    LOG("    Failed to create %s: %s\n", out_path, strerror(errno));
    return -1;
  }
  out_fc.fd = out;

  if (!(seg->flags & 0x800u)) { /* nicht blockbasiert */
    if (lseek(fd, (off_t)seg->offset, SEEK_SET) < 0) goto end;
    if (!(seg->flags & 8u)) {
      rc = copy_fd(fd, out, seg->compressed_size) == 0 ? 0 : -1;
    } else {
      rc = pup_inflate(cb_fd_read, &in_fc, cb_fd_write, &out_fc,
                       (size_t)seg->uncompressed_size);
    }
    goto end;
  }

  /* blockbasiert: Tabellensegment suchen */
  uint16_t table_index = 0;
  int found = 0;
  for (uint16_t j = 0; j < count; j++) {
    if ((segs[j].flags & 1u) && (uint32_t)(segs[j].flags >> 20) == index) {
      table_index = j;
      found = 1;
      break;
    }
  }
  if (!found) {
    LOG("    No table segment for #%u\n", index);
    goto end;
  }
  const pup_segment *table = &segs[table_index];

  uint64_t block_size = 1ULL << (((seg->flags & 0xF000u) >> 12) + 12);
  uint64_t block_count = (block_size + seg->uncompressed_size - 1) / block_size;
  uint64_t tail_size = seg->uncompressed_size % block_size;
  if (tail_size == 0) tail_size = block_size;

  pup_block_info *infos = NULL;
  size_t table_len = 0;

  if (seg->flags & 8u) {
    if (table->flags & 8u) {
      table_len = (size_t)table->uncompressed_size;
      table_buf = (uint8_t *)aligned_buf(table_len);
      if (!table_buf) goto end;
      if (lseek(fd, (off_t)table->offset, SEEK_SET) < 0) goto end;
      mem_ctx om = { table_buf, table_len, 0 };
      if (pup_inflate(cb_fd_read, &in_fc, cb_mem_write, &om, table_len)) goto end;
    } else {
      table_len = (size_t)table->compressed_size;
      table_buf = (uint8_t *)aligned_buf(table_len);
      if (!table_buf) goto end;
      if (lseek(fd, (off_t)table->offset, SEEK_SET) < 0 ||
          read(fd, table_buf, table_len) != (ssize_t)table_len) goto end;
    }
    if (table_len < (32 + sizeof(pup_block_info)) * block_count) {
      LOG("    Table #%u too small\n", table_index);
      goto end;
    }
    infos = (pup_block_info *)&table_buf[32 * block_count];
  }

  size_t blk_cap = (size_t)block_size + 0x1000;
  blk_buf = (uint8_t *)aligned_buf(blk_cap);
  if (!blk_buf) goto end;

  /* wie PUP.cpp: vor dem Block-Lesezyklus an den Segmentanfang seeken */
  if (lseek(fd, (off_t)seg->offset, SEEK_SET) < 0) goto end;

  uint64_t compressed_remaining = seg->compressed_size;
  uint64_t uncompressed_remaining = seg->uncompressed_size;
  uint64_t last = block_count > 0 ? block_count - 1 : 0;
  uint64_t mask = (seg->flags2 & 1u) ? 0x1ffULL : 0xfULL;

  for (uint64_t i = 0; i < block_count; i++) {
    uint64_t compressed_read_size = 0;
    uint64_t uncompressed_read_size = 0;
    int block_is_compressed = 0;

    if (seg->flags & 8u) {
      pup_block_info *bi = &infos[i];
      uint64_t unpadded = (bi->size & ~mask) - (bi->size & mask);
      compressed_read_size = block_size;
      if (unpadded != block_size) {
        compressed_read_size = bi->size;
        if (i != last || tail_size != bi->size) {
          compressed_read_size &= ~mask;
          block_is_compressed = 1;
        }
      }
      if (bi->offset != 0) {
        if (lseek(fd, (off_t)((int64_t)seg->offset + (int64_t)bi->offset),
                  SEEK_SET) < 0) goto end;
        if (lseek(out, (off_t)(i * block_size), SEEK_SET) < 0) goto end;
      }
    } else {
      compressed_read_size = compressed_remaining < block_size
                             ? compressed_remaining : block_size;
    }

    if (block_is_compressed) {
      uint64_t pad = infos[i].size & mask;
      uint64_t to_read = compressed_read_size > pad ? compressed_read_size - pad : 0;
      if (to_read > blk_cap) goto end;
      if (read(fd, blk_buf, (size_t)to_read) != (ssize_t)to_read) goto end;
      uncompressed_read_size = uncompressed_remaining < block_size
                               ? uncompressed_remaining : block_size;
      mem_ctx im = { blk_buf, (size_t)to_read, 0 };
      if (pup_inflate(cb_mem_read, &im, cb_fd_write, &out_fc,
                      (size_t)uncompressed_read_size)) {
        LOG("    Inflate failed for block %llu of entry #%u\n",
            (unsigned long long)i, index);
        goto end;
      }
    } else {
      if (copy_fd(fd, out, compressed_read_size)) goto end;
    }

    compressed_remaining = compressed_remaining > compressed_read_size
                           ? compressed_remaining - compressed_read_size : 0;
    uncompressed_remaining = uncompressed_remaining > uncompressed_read_size
                             ? uncompressed_remaining - uncompressed_read_size : 0;
  }
  rc = 0;
end:
  free(blk_buf);
  free(table_buf);
  if (out >= 0) close(out);
  return rc;
}

static int extract_pup(const char *dec_path, const char *out_dir) {
  int fd = open(dec_path, O_RDONLY);
  int rc = -1;
  pup_header header;
  pup_segment *segs = NULL;
  int *table_owner = NULL;

  if (fd < 0) {
    LOG("  Cannot open %s: %s\n", dec_path, strerror(errno));
    return -1;
  }
  if (read(fd, &header, sizeof(header)) != (ssize_t)sizeof(header) ||
      header.file_header.magic != PUP_MAGIC) {
    LOG("  Invalid decrypted PUP header in %s\n", dec_path);
    goto end;
  }
  uint16_t count = header.segment_count;
  if (count == 0 || count > 4096) {
    LOG("  Invalid segment_count: %u\n", count);
    goto end;
  }
  segs = (pup_segment *)calloc(count, sizeof(*segs));
  table_owner = (int *)malloc(count * sizeof(int));
  if (!segs || !table_owner) goto end;
  if (pread(fd, segs, (size_t)count * sizeof(*segs), 0x20) !=
      (ssize_t)((size_t)count * sizeof(*segs))) {
    LOG("  Failed to read segment table\n");
    goto end;
  }
  for (uint16_t i = 0; i < count; i++) table_owner[i] = -2;

  for (uint16_t i = 0; i < count; i++) {
    if (!(segs[i].flags & 0x800u)) continue;
    if (((i | 0x100u) & 0xF00u) == 0xF00u) goto end;
    int found = 0;
    for (uint16_t j = 0; j < count; j++) {
      if ((segs[j].flags & 1u) && (uint32_t)(segs[j].flags >> 20) == i) {
        if (table_owner[j] != -2) goto end;
        table_owner[j] = i;
        found = 1;
        break;
      }
    }
    if (!found) goto end;
  }

  if (mkdir_p(out_dir)) {
    LOG("  Failed to create %s: %s\n", out_dir, strerror(errno));
    goto end;
  }

  for (uint16_t i = 0; i < count; i++) {
    uint32_t special = segs[i].flags & 0xF0000000u;
    if (special == 0xE0000000u || special == 0xF0000000u) continue;

    uint32_t id = segs[i].flags >> 20;
    char rel[512];
    if (table_owner[i] < 0) {
      const char *nm = file_name_for_id(id);
      if (!nm) nm = device_name_for_id(id);
      if (nm) {
        char prepared[512];
        if (prepare_out_name(id, nm, prepared, sizeof(prepared))) goto end;
        const char *p = prepared;
        while (*p == '/') p++;
        snprintf(rel, sizeof(rel), "%s", p);
      } else {
        snprintf(rel, sizeof(rel), "unknown/%u.img", id);
      }
    } else {
      uint32_t owner_id = segs[table_owner[i]].flags >> 20;
      snprintf(rel, sizeof(rel), "tables/%u_for_%u.img", id, owner_id);
    }

    char full[1024];
    snprintf(full, sizeof(full), "%s/%s", out_dir, rel);
    if (make_parent_dirs(full)) {
      LOG("  Failed to create directory for %s\n", full);
      goto end;
    }
    LOG("  Extracting %s (%llu bytes)\n", rel,
        (unsigned long long)segs[i].uncompressed_size);
    if (extract_segment(fd, segs, count, i, full)) {
      /* wie decrypt.c: Einzelfehler loggen, Rest weiter entpacken */
      LOG("  Failed to extract %s (continuing)\n", rel);
      rc = -1;
    }
  }
  LOG("  Extraction complete: %s\n", out_dir);
  rc = 0;
end:
  free(table_owner);
  free(segs);
  close(fd);
  return rc;
}

/* ------------------------------------------------------------------ */
/* Hauptprogramm                                                       */
/* ------------------------------------------------------------------ */
static int process_entry(const bls_entry *entry) {
  char name[33], dec_path[512], out_dir[768];
  memcpy(name, entry->name, 32);
  name[32] = '\0';

  /* Pfad-Traversal verhindern */
  if (name[0] == '\0' || strchr(name, '/') || strstr(name, "..")) {
    LOG("Refusing unsafe BLS entry name\n");
    return -1;
  }
  if (strcmp(name, "PS5UPDATE1.PUP") == 0 ||
      strcmp(name, "PROSPEROUPDATE1.PUP") == 0) {
    /* pup_type = 1 */
  } else if (strcmp(name, "PS5UPDATE2.PUP") == 0 ||
             strcmp(name, "PROSPEROUPDATE2.PUP") == 0) {
    /* pup_type = 0 */
  } else {
    LOG("Unknown BLS entry name '%s', skipping\n", name);
    return 0;
  }

  snprintf(dec_path, sizeof(dec_path), "%s/%s.dec", DEC_DIR, name);
  snprintf(out_dir, sizeof(out_dir), "%s/%s", OUTPUT_ROOT, name);

  dec_ctx c;
  memset(&c, 0, sizeof(c));
  c.pup_type = (strcmp(name, "PS5UPDATE1.PUP") == 0 ||
                strcmp(name, "PROSPEROUPDATE1.PUP") == 0) ? 1 : 0;
  c.in_base = (off_t)entry->block_offset * 512;

  c.in_fd = open(INPUT_PUP, O_RDONLY);
  if (c.in_fd < 0) {
    LOG("Failed to open %s: %s\n", INPUT_PUP, strerror(errno));
    return -1;
  }
  c.dev_fd = open(PUP_DEVICE, O_RDWR);
  if (c.dev_fd < 0) {
    LOG("Failed to open %s: %s (root privileges required)\n",
        PUP_DEVICE, strerror(errno));
    close(c.in_fd);
    return -1;
  }
  c.out_fd = open(dec_path, O_WRONLY | O_CREAT | O_TRUNC, 0666);
  if (c.out_fd < 0) {
    LOG("Failed to create %s: %s\n", dec_path, strerror(errno));
    close(c.dev_fd);
    close(c.in_fd);
    return -1;
  }

  LOG("Decrypting '%s' (offset %lld) -> %s\n",
      name, (long long)c.in_base, dec_path);
  int rc = decrypt_pup_data(&c);

  close(c.out_fd);
  close(c.dev_fd);
  close(c.in_fd);

  if (rc != 0) {
    LOG("Decryption of '%s' failed\n", name);
    return -1;
  }

  LOG("Unpacking %s -> %s\n", dec_path, out_dir);
  rc = extract_pup(dec_path, out_dir);
#if KEEP_DEC == 0
  if (rc == 0) unlink(dec_path);
#endif
  return rc;
}

int main(void) {
  int rc = 1;
  uint8_t *bls = NULL;

  log_fd_usb  = open(LOG_PATH_USB,  O_WRONLY | O_CREAT | O_TRUNC, 0666);
  log_fd_data = open(LOG_PATH_DATA, O_WRONLY | O_CREAT | O_TRUNC, 0666);
  LOG("PS5 14.22 PUP decrypt+unpack (single payload)\n");

  if (raise_privileges()) {
    LOG("No authid could open %s - kstuff-ng / root privileges required\n",
        PUP_DEVICE);
    goto end;
  }

  bls = (uint8_t *)aligned_buf(BLS_HEADER_SIZE);
  if (!bls) {
    LOG("Out of memory\n");
    goto end;
  }
  int in_fd = open(INPUT_PUP, O_RDONLY);
  if (in_fd < 0) {
    LOG("Failed to open %s: %s\n", INPUT_PUP, strerror(errno));
    goto end;
  }
  if (read(in_fd, bls, BLS_HEADER_SIZE) != BLS_HEADER_SIZE) {
    LOG("Failed to read BLS header\n");
    close(in_fd);
    goto end;
  }
  close(in_fd);

  const bls_header *hdr = (const bls_header *)bls;
  if (hdr->magic != BLS_MAGIC) {
    LOG("Invalid BLS header magic: %08x\n", hdr->magic);
    goto end;
  }
  if (hdr->file_count < 1 || hdr->file_count > 10) {
    LOG("Invalid BLS entry count: %u\n", hdr->file_count);
    goto end;
  }
  LOG("BLS header ok, %u entries\n", hdr->file_count);

  rc = 0;
  for (uint32_t i = 0; i < hdr->file_count; i++) {
    const bls_entry *entry = &hdr->entry_list[i];
    int dev_fd = open(PUP_DEVICE, O_RDWR);
    if (dev_fd < 0) {
      LOG("Failed to open %s: %s\n", PUP_DEVICE, strerror(errno));
      rc = 1;
      break;
    }
    int v = encsrv_verify_blsheader(dev_fd, bls, BLS_HEADER_SIZE);
    close(dev_fd);
    if (v != 0) {
      LOG("BLS header verification failed for entry %u: %d\n", i, v);
      rc = 1;
      break;
    }
    if (process_entry(entry) != 0) rc = 1;
  }

  LOG("Finished (rc=%d)\n", rc);
end:
  free(bls);
  if (log_fd_usb >= 0) close(log_fd_usb);
  if (log_fd_data >= 0) close(log_fd_data);
  return rc;
}
