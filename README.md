# PS5 14.22 – PUP Decrypt + Unpack (Single Payload)

**By KernelKatio88 & team**
([KernelKatio88](https://github.com/Kernelkatio88) · skydoy · OVERDRIVE)

Ein einziges Payload für PlayStation 5 Firmware **14.22**, das ein PUP
**entschlüsselt und direkt im selben Prozess entpackt** – ohne separates
PC-Tool, ohne Schlüssel im Payload.

1. **Entschlüsseln** – wie
   [zecoxao/ps5-pup-decrypt](https://github.com/zecoxao/ps5-pup-decrypt):
   die Konsole selbst entschlüsselt über `/dev/pup_update0` (ioctl-Oracle,
   die AES-Schlüssel bleiben im Sicherheitsprozessor / in den Hardware-Key-Slots
   der PS5).
2. **Entpacken** – wie
   [zecoxao/ps5-pup-unpacker](https://github.com/zecoxao/ps5-pup-unpacker):
   zlib-Segmente, Blocktabellen und ID-basierte Dateinamen. Eigener
   Streaming-Inflate (`inflate.h`, RFC 1950/1951), weil das SDK kein zlib
   exportiert.

## Ablauf auf der Konsole

- BLS-Header (`0x400` Bytes, Magic `0x32424C53`) aus `INPUT_PUP` lesen und per
  `encsrv_verify_blsheader` (`0xC0104401`) verifizieren
- pro BLS-Eintrag (`PS5UPDATE1.PUP` / `PS5UPDATE2.PUP`, Start =
  `block_offset * 512`):
  - inneren PUP-Header entschlüsseln (`0xC0184402`, `translate_type`)
  - `verify_segments` für `0xE0000000`- und `0xF0000000`-Segmente
    (`0xC0184403` / `0xC0184404`)
  - Segmente entschlüsseln (`0xC0184405`) bzw. blockbasiert über Tabellen
    (`0xC0284406`), Puffer `aligned_alloc(0x4000, ...)`
  - Ausgabe: `/mnt/usb0/<entryname>.dec`
- danach sofort `extract_pup()` auf der `.dec`-Datei:
  - Magic `0xEEF51454`, `segment_count` ab `0x20`, `pup_segment` (0x20 Bytes)
  - zlib-Segmente (`flags & 8`) inflaten, Blocktabellen (`flags & 0x800`:
    `32 * blockCount` + `pup_block_info{offset,size}` pro Block),
    `blockSize = 1 << (((flags & 0xF000) >> 12) + 12)`,
    `mask = (flags2 & 1) ? 0x1ff : 0xf`
  - `0xE0000000` / `0xF0000000` überspringen
  - ID→Dateinamen wie `PUP.cpp` (`eula.xml`, `kernel.bin`, `titania.bls`,
    `/dev/ssd0.system_b`, …), `unknown/<ID>.img`,
    `tables/<ID>_for_<ownerID>.img`
- Privilegien: das Payload hebt selbst `ucred`-authid/caps an
  (`kernel_set_ucred_authid` / `kernel_set_ucred_caps`), bis `/dev/pup_update0`
  auf geht (Kandidaten siehe Code; auf einer etaHEN-Testkonsole funktionierte
  `0x4801000000000013`). Ein zusätzlich laufendes kstuff-ng schadet nicht.

## Vorbereitung (USB-Stick, Wurzelverzeichnis)

```
/mnt/usb0/safe.PS5UPDATE.PUP     # 14.22-PUP, z. B. aus Sonys UpdateList.xml – SHA-256 prüfen!
```

Empfohlen: USB-Stick mit **exFAT oder FAT32** formatieren.

## Bauen & Senden

```bash
wget https://github.com/ps5-payload-dev/sdk/releases/latest/download/ps5-payload-sdk.zip
sudo unzip -d /opt ps5-payload-sdk.zip
export PS5_PAYLOAD_SDK=/opt/ps5-payload-sdk
export PS5_HOST=<PS5-IP>    # z. B. 192.168.0.21
export PS5_PORT=9021        # elfldr / etaHEN

make        # pup1422_decrypt_unpack.elf
make test   # oder: socat -t 0 -TCP:$PS5_IP:9021 < pup1422_decrypt_unpack.elf
```

Die vorgebaute ELF liegt als `pup1422_decrypt_unpack.elf` im Repo (gebaut mit
LLVM 21 + ps5-payload-sdk v0.50, `-Wall -Werror`, ohne Warnungen).

## Ausgabe auf dem USB-Stick

```
/mnt/usb0/PS5UPDATE1.PUP.dec            # entschlüsseltes PUP (Zwischenschritt)
/mnt/usb0/PS5UPDATE2.PUP.dec            # nur bei Recovery-PUP
/mnt/usb0/pup_extracted/PS5UPDATE1.PUP/ # entpackte Einzeldateien
  ├── 1_eula.xml
  ├── 5_kernel.bin
  ├── 11_titania.bls
  ├── tables/…_for_….img
  ├── dev/515_ssd0.system_b
  ├── unknown/<ID>.img
  └── …
/mnt/usb0/pup1422.log                   # komplettes Log (auch /data/pup1422.log)
```

`KEEP_DEC 0` in `pup_tool.c` löscht die `.dec` nach erfolgreicher Extraktion.

## Grenzen (unverändert gegenüber den Einzeltools)

- `ssd0.system_b`, `ssd0.system_ex_b`, `wlanbt.bin` werden nur entschlüsselt,
  wenn die **installierte** FW ≤ Ziel-PUP und gleiche Major-Version ist
  (z. B. 14.20 → 14.22 ok, 13.60 → 14.22 nicht).
- Nach dem PUP-Layer bleiben einzelne SELF-Segmente hardwaregebunden
  AES-verschlüsselt (Entropie ≈ 7,99 bit/Byte) – das ist kein Bug.
- Network-PUPs (`file_header.flags & 1`) werden abgelehnt.
- Für 14.22 braucht man einen Einstieg: **ElNino** (WebKit 14.00–14.23, z. B.
  `https://breadjs.github.io/elnino/`) → `ps5-payload-elfldr` (TCP 9021) bzw.
  etaHEN; das Payload selbst fordert dann die Rechte an.

## Credits

- **KernelKatio88** – Team / Research
  ([Kernelkatio88](https://github.com/Kernelkatio88))
- **skydoy** – Build & Hardware-Tests
- **OVERDRIVE** – Team
- **zecoxao** – [ps5-pup-decrypt](https://github.com/zecoxao/ps5-pup-decrypt)
  (Entschlüsselungslogik, ioctl-Nummern, SDK-Port inkl. `raise_privileges`)
  und [ps5-pup-unpacker](https://github.com/zecoxao/ps5-pup-unpacker)
  (Extraktionslogik, Dateinamen)
- **ps5-payload-dev** – SDK, ELF-Loader, Deploy
  ([sdk](https://github.com/ps5-payload-dev/sdk))
- **BreadJS / Ascend / GK1899** – ElNino
  ([BreadJS/elnino](https://github.com/BreadJS/elnino))
- SpecterDev, LeGend, Scene-Collective/l0lhax/idc, LemonHaze – siehe
  Upstream-READMEs

Nur für die eigene Konsole und Forschung. Keine Sony-Binaries, keine Schlüssel
und keine Firmware-Dateien in diesem Repo.
