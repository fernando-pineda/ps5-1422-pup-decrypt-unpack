#!/usr/bin/env python3
"""Repository consistency checks (run locally and in CI).

Checks:
  * required files and brand assets exist
  * every SVG asset is well-formed XML with a viewBox
  * local links / image references in README.md and index.html resolve
  * SHA256SUMS.txt matches the files on disk and the ELF hash in README.md
"""
from __future__ import annotations

import hashlib
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
errors: list[str] = []


def check(cond: bool, msg: str) -> None:
    if not cond:
        errors.append(msg)


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


REQUIRED = [
    "README.md",
    "LICENSE",
    "Makefile",
    "pup_tool.c",
    "inflate.h",
    "pup1422_decrypt_unpack.elf",
    "pup1422_tool_komplett.zip",
    "SHA256SUMS.txt",
    "index.html",
    ".nojekyll",
    "assets/logo.svg",
    "assets/logo.png",
    "assets/banner.svg",
    "assets/banner.png",
    "assets/social.svg",
    "assets/social.png",
    "assets/favicon.png",
    "assets/apple-touch-icon.png",
]

for rel in REQUIRED:
    check((ROOT / rel).is_file(), f"missing required file: {rel}")

for svg in sorted((ROOT / "assets").glob("*.svg")):
    try:
        root = ET.parse(svg).getroot()
    except ET.ParseError as exc:
        errors.append(f"{svg.relative_to(ROOT)}: invalid XML: {exc}")
        continue
    check(root.tag.endswith("svg"), f"{svg.relative_to(ROOT)}: root is not <svg>")
    check(bool(root.get("viewBox")), f"{svg.relative_to(ROOT)}: missing viewBox")

# README local links (ignore anchors and external URLs)
readme = (ROOT / "README.md").read_text(encoding="utf-8")
for target in re.findall(r"\]\(([^)]+)\)", readme):
    target = target.strip()
    if target.startswith(("http://", "https://", "#", "mailto:")):
        continue
    path = target.split("#", 1)[0]
    if not path:
        continue
    check((ROOT / path).exists(), f"README link target missing: {target}")

# index.html local references and fragment targets
html = (ROOT / "index.html").read_text(encoding="utf-8")
for attr in ("src", "href"):
    for target in re.findall(attr + r'="([^"]+)"', html):
        if target.startswith(("http://", "https://", "#", "mailto:")):
            continue
        path = target.split("#", 1)[0].split("?", 1)[0]
        if path:
            check((ROOT / path).exists(), f"index.html {attr} target missing: {target}")

ids = set(re.findall(r'id="([^"]+)"', html))
for frag in re.findall(r'href="#([^"]+)"', html):
    check(frag in ids, f"index.html: anchor #{frag} has no matching id")

# Checksums
sums_file = ROOT / "SHA256SUMS.txt"
if sums_file.is_file():
    for line in sums_file.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 1)
        check(len(parts) == 2, f"SHA256SUMS.txt: malformed line: {line!r}")
        if len(parts) != 2:
            continue
        digest, rel = parts[0], parts[1].lstrip("*")
        path = ROOT / rel
        check(path.is_file(), f"SHA256SUMS.txt: file missing: {rel}")
        if path.is_file():
            check(sha256(path) == digest, f"SHA256SUMS.txt: hash mismatch for {rel}")

elf = ROOT / "pup1422_decrypt_unpack.elf"
if elf.is_file():
    digest = sha256(elf).upper()
    check(digest in readme.upper(), f"README.md does not contain the current ELF SHA-256 ({digest})")

if errors:
    print("FAIL")
    for err in errors:
        print(" -", err)
    sys.exit(1)
print(f"OK: {len(REQUIRED)} required files, README/index links, SVG assets and SHA256SUMS verified")
