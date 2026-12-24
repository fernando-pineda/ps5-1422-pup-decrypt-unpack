![PS5 14.22 PUP decrypt + unpack](assets/banner.svg)

![firmware 14.22](https://img.shields.io/badge/firmware-14.22-21d9f3?style=for-the-badge&labelColor=070b16)
![single payload](https://img.shields.io/badge/payload-single-ff2d91?style=for-the-badge&labelColor=070b16)
![decrypt + unpack](https://img.shields.io/badge/decrypt-%2B%20unpack-21d9f3?style=for-the-badge&labelColor=070b16)
![USB output](https://img.shields.io/badge/output-USB-ff2d91?style=for-the-badge&labelColor=070b16)

# PS5 14.22 – PUP Decrypt + Unpack (Single Payload)

**By KernelKatio88 & team**
([KernelKatio88](https://github.com/Kernelkatio88) · skydoy · OVERDRIVE)

A single payload for PlayStation 5 firmware **14.22** that **decrypts a PUP and
unpacks it directly in the same process** – no separate PC tool, no keys in the
payload.

1. **Decrypt** – like
   [zecoxao/ps5-pup-decrypt](https://github.com/zecoxao/ps5-pup-decrypt):
   the console itself decrypts via `/dev/pup_update0` (ioctl oracle; the AES
   keys stay in the security processor / in the PS5's hardware key slots).
2. **Unpack** – like
   [zecoxao/ps5-pup-unpacker](https://github.com/zecoxao/ps5-pup-unpacker):
   zlib segments, block tables and ID-based filenames. Own streaming inflate
   (`inflate.h`, RFC 1950/1951), because the SDK does not export zlib.

## Contents

- [On-console flow](#on-console-flow)
- [Preparation](#preparation)
- [Build & send](#build--send)
- [Output on the USB stick](#output-on-the-usb-stick)
- [Configuration](#configuration)
- [Limitations](#limitations)
- [Credits](#credits)

## On-console flow

- Read the BLS header (`0x400` bytes, magic `0x32424C53`) from `INPUT_PUP` and
  verify it with `encsrv_verify_blsheader` (`0xC0104401`)
- For each BLS entry (`PS5UPDATE1.PUP` / `PS5UPDATE2.PUP`; `PROSPEROUPDATE1.PUP`
  / `PROSPEROUPDATE2.PUP` are accepted as aliases; start = `block_offset * 512`):
  - decrypt the inner PUP header (`0xC0184402`, `translate_type`)
  - `verify_segments` for `0xE0000000` and `0xF0000000` segments
    (`0xC0184403` / `0xC0184404`)
  - decrypt segments (`0xC0184405`) or block-wise via tables (`0xC0284406`),
    buffer `aligned_alloc(0x4000, ...)`
  - output: `/mnt/usb0/<entryname>.dec`
- Immediately afterwards `extract_pup()` runs on the `.dec` file:
  - magic `0xEEF51454`, `segment_count` from `0x20`, `pup_segment` (0x20 bytes)
  - inflate zlib segments (`flags & 8`), block tables (`flags & 0x800`:
    `32 * blockCount` + `pup_block_info{offset,size}` per block),
    `blockSize = 1 << (((flags & 0xF000) >> 12) + 12)`,
    `mask = (flags2 & 1) ? 0x1ff : 0xf`
  - skip `0xE0000000` / `0xF0000000`
  - ID → filename as in `PUP.cpp` (`eula.xml`, `kernel.bin`, `titania.bls`,
    `/dev/ssd0.system_b`, …), `unknown/<ID>.img`,
    `tables/<ID>_for_<ownerID>.img`
- Privileges: the payload raises its own `ucred` authid/caps
  (`kernel_set_ucred_authid` / `kernel_set_ucred_caps`) until `/dev/pup_update0`
  opens (candidates see the code; on an etaHEN test console
  `0x4801000000000013` worked). An additionally running kstuff-ng does not
  hurt.

## Preparation

USB stick, root directory:

```
/mnt/usb0/safe.PS5UPDATE.PUP     # 14.22 PUP, e.g. from Sony's UpdateList.xml – verify SHA-256!
```

Recommended: format the USB stick as **exFAT or FAT32**.

## Build & send

```bash
wget https://github.com/ps5-payload-dev/sdk/releases/latest/download/ps5-payload-sdk.zip
sudo unzip -d /opt ps5-payload-sdk.zip
export PS5_PAYLOAD_SDK=/opt/ps5-payload-sdk
export PS5_HOST=<PS5-IP>    # e.g. 192.168.0.21
export PS5_PORT=9021        # elfldr / etaHEN

make        # pup1422_decrypt_unpack.elf
make test   # or: socat -t 0 -TCP:$PS5_IP:9021 < pup1422_decrypt_unpack.elf
```

The prebuilt ELF is included in the repo as `pup1422_decrypt_unpack.elf`
(built with LLVM 21 + ps5-payload-sdk v0.50, `-Wall -Werror`, no warnings).

The Makefile defaults are `PS5_HOST=ps5` and `PS5_PORT=9021`; override them as
shown above or pass them on the command line (`make test PS5_HOST=192.168.0.21`).

## Output on the USB stick

```
/mnt/usb0/PS5UPDATE1.PUP.dec            # decrypted PUP (intermediate file)
/mnt/usb0/PS5UPDATE2.PUP.dec            # only for a recovery PUP
/mnt/usb0/pup_extracted/PS5UPDATE1.PUP/ # extracted individual files
  ├── 1_eula.xml
  ├── 5_kernel.bin
  ├── 11_titania.bls
  ├── tables/…_for_….img
  ├── dev/515_ssd0.system_b
  ├── unknown/<ID>.img
  └── …
/mnt/usb0/pup1422.log                   # full log (also /data/pup1422.log)
```

`KEEP_DEC 0` in `pup_tool.c` deletes the `.dec` file after a successful
extraction (default is `KEEP_DEC 1`, i.e. the `.dec` is kept).

## Configuration

All paths and flags are `#ifndef`-guarded and can be overridden at build time:

| Define | Default | Meaning |
|---|---|---|
| `INPUT_PUP` | `/mnt/usb0/safe.PS5UPDATE.PUP` | input PUP on the USB stick |
| `OUTPUT_ROOT` | `/mnt/usb0/pup_extracted` | extraction directory |
| `LOG_PATH_USB` | `/mnt/usb0/pup1422.log` | log on the USB stick |
| `LOG_PATH_DATA` | `/data/pup1422.log` | copy of the log on internal storage |
| `PUP_DEVICE` | `/dev/pup_update0` | decryption oracle device |
| `DEC_DIR` | `/mnt/usb0` | location of the `.dec` intermediate file |
| `KEEP_DEC` | `1` | `0` = delete the `.dec` after successful extraction |

Example:

```bash
make CFLAGS="-Wall -Werror -g -DKEEP_DEC=0"
```

## Limitations

(Unchanged compared to the individual tools)

- `ssd0.system_b`, `ssd0.system_ex_b`, `wlanbt.bin` are only decrypted if the
  **installed** firmware is ≤ the target PUP and in the same major version
  (e.g. 14.20 → 14.22 is fine, 13.60 → 14.22 is not).
- After the PUP layer, individual SELF segments remain hardware-bound
  AES-encrypted (entropy ≈ 7.99 bit/byte) – this is not a bug.
- Network PUPs (`file_header.flags & 1`) are rejected.
- For 14.22 you need an initial entry point (WebKit exploit → ELF loader on TCP
  9021 or etaHEN); the payload then requests the privileges itself.

## Credits

- **KernelKatio88** – Team / Research
  ([Kernelkatio88](https://github.com/Kernelkatio88))
- **skydoy** – Build & hardware tests
- **OVERDRIVE** – Team
- **zecoxao** – [ps5-pup-decrypt](https://github.com/zecoxao/ps5-pup-decrypt)
  (decryption logic, ioctl numbers, SDK port incl. `raise_privileges`)
  and [ps5-pup-unpacker](https://github.com/zecoxao/ps5-pup-unpacker)
  (extraction logic, filenames)
- **ps5-payload-dev** – SDK, ELF loader, deploy
  ([sdk](https://github.com/ps5-payload-dev/sdk))
- SpecterDev, LeGend, Scene-Collective/l0lhax/idc, LemonHaze – see the
  upstream READMEs

Only for your own console and research. No Sony binaries, no keys and no
firmware files in this repository.
