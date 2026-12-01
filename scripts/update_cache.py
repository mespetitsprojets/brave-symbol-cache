#!/usr/bin/env python3
"""Generates Windhawk symbol-cache files for the mod
"brave-remove-context-menu-items".

For each recent stable Brave release (Windows x64):
  1. download the official archive brave-<tag>-win32-x64.zip from GitHub,
  2. extract chrome.dll from it and read its PDB identifier (GUID + age),
  3. download chrome.dll.pdb from Brave's symbol server (several GB, on the
     runner only),
  4. read the public symbols (S_PUB32) listed in symbols.txt,
  5. write cache/pdb_<GUID><age>.txt in Windhawk's online-cache format:
         1#chrome.dll#x86-64_<timestamp>_<imagesize>#<symbol>#<rva>#...
     (a symbol that is not found is written with an empty address).

Standard library only. Local usage (test):
    python3 update_cache.py --dll chrome.dll --pdb chrome.dll.pdb --out cache
"""

import argparse
import json
import os
import struct
import sys
import time
import urllib.request
import zipfile
import zlib

RELEASES_API = "https://api.github.com/repos/brave/brave-browser/releases?per_page=100"
LATEST_API = "https://api.github.com/repos/brave/brave-browser/releases/latest"
ARCHIVE_URL = "https://github.com/brave/brave-browser/releases/download/{tag}/brave-{tag}-win32-x64.zip"
SYMBOLS_URL = "https://brave-symbols.s3.brave.com/chrome.dll.pdb/{key}/chrome.dll.pdb"

MSF_MAGIC = b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\x00\x00\x00"
S_PUB32 = 0x110E
IMAGE_SCN_MEM_EXECUTE = 0x20000000
CHUNK = 4 * 1024 * 1024


def log(message):
    print(message, flush=True)


# -----------------------------------------------------------------------------
# PE
# -----------------------------------------------------------------------------

class PeInfo:
    def __init__(self, path):
        with open(path, "rb") as f:
            data = f.read()
        if data[:2] != b"MZ":
            raise ValueError("chrome.dll: invalid MZ header")
        pe = struct.unpack_from("<I", data, 0x3C)[0]
        if data[pe:pe + 4] != b"PE\0\0":
            raise ValueError("chrome.dll: invalid PE header")
        machine, nsections, self.timestamp = struct.unpack_from("<HHI", data, pe + 4)
        if machine != 0x8664:
            raise ValueError("chrome.dll: not x64")
        opt_size = struct.unpack_from("<H", data, pe + 20)[0]
        opt = pe + 24
        if struct.unpack_from("<H", data, opt)[0] != 0x20B:
            raise ValueError("chrome.dll: not PE32+")
        self.image_size = struct.unpack_from("<I", data, opt + 56)[0]
        debug_rva, debug_size = struct.unpack_from("<II", data, opt + 112 + 6 * 8)

        self.sections = []  # (rva, virtual size, raw pointer, raw size, flags)
        sec = opt + opt_size
        for i in range(nsections):
            vsize, rva, rawsize, rawptr = struct.unpack_from("<IIII", data, sec + i * 40 + 8)
            flags = struct.unpack_from("<I", data, sec + i * 40 + 36)[0]
            self.sections.append((rva, vsize, rawptr, rawsize, flags))

        self.key = None
        for i in range(debug_size // 28):
            entry = self._rva_to_offset(debug_rva) + i * 28
            dtype, dsize, _, dptr = struct.unpack_from("<IIII", data, entry + 12)
            if dtype == 2 and data[dptr:dptr + 4] == b"RSDS":  # CodeView
                d1, d2, d3 = struct.unpack_from("<IHH", data, dptr + 4)
                d4 = data[dptr + 12:dptr + 20]
                age = struct.unpack_from("<I", data, dptr + 20)[0]
                # Same format as Windhawk and the symbol server.
                self.key = "%08X%04X%04X%s%x" % (d1, d2, d3, d4.hex().upper(), age)
                break
        if not self.key:
            raise ValueError("chrome.dll: no CodeView (RSDS) entry")

    def _rva_to_offset(self, rva):
        for srva, vsize, rawptr, rawsize, _ in self.sections:
            if srva <= rva < srva + max(vsize, rawsize):
                return rawptr + (rva - srva)
        raise ValueError("RVA outside sections: %#x" % rva)

    def is_executable(self, rva):
        for srva, vsize, _, _, flags in self.sections:
            if srva <= rva < srva + vsize:
                return bool(flags & IMAGE_SCN_MEM_EXECUTE)
        return False


# -----------------------------------------------------------------------------
# PDB (MSF 7.0)
# -----------------------------------------------------------------------------

class Pdb:
    def __init__(self, path):
        self.f = open(path, "rb")
        header = self.f.read(56)
        if header[:32] != MSF_MAGIC:
            raise ValueError("chrome.dll.pdb: invalid MSF signature")
        (self.block_size, _, num_blocks, dir_bytes, _,
         block_map_addr) = struct.unpack_from("<IIIIII", header, 32)
        if self.block_size not in (512, 1024, 2048, 4096, 8192, 16384, 32768):
            raise ValueError("unsupported block size %d" % self.block_size)

        dir_block_count = -(-dir_bytes // self.block_size)
        if dir_block_count * 4 > self.block_size:
            raise ValueError("unsupported directory block map")
        dir_blocks = struct.unpack_from("<%dI" % dir_block_count,
                                        self._read_block(block_map_addr))
        directory = b"".join(self._read_block(b) for b in dir_blocks)[:dir_bytes]

        nstreams = struct.unpack_from("<I", directory, 0)[0]
        sizes = struct.unpack_from("<%dI" % nstreams, directory, 4)
        pos = 4 + 4 * nstreams
        self.streams = []
        for size in sizes:
            if size == 0xFFFFFFFF:
                self.streams.append((0, ()))
                continue
            count = -(-size // self.block_size)
            blocks = struct.unpack_from("<%dI" % count, directory, pos)
            pos += 4 * count
            self.streams.append((size, blocks))

    def _read_block(self, index):
        self.f.seek(index * self.block_size)
        return self.f.read(self.block_size)

    def read_stream(self, index):
        size, blocks = self.streams[index]
        out = bytearray()
        i = 0
        while i < len(blocks):
            # Group consecutive blocks into a single read.
            j = i + 1
            while j < len(blocks) and blocks[j] == blocks[j - 1] + 1 and j - i < 512:
                j += 1
            self.f.seek(blocks[i] * self.block_size)
            out += self.f.read((j - i) * self.block_size)
            i = j
        del out[size:]
        return out

    def find_publics(self, names):
        """{name: [(segment, offset), ...]} for the requested S_PUB32 records."""
        dbi = self.read_stream(3)
        if len(dbi) < 64:
            raise ValueError("DBI stream missing")
        sym_stream = struct.unpack_from("<H", dbi, 20)[0]
        log("  symbol records: stream %d (%.0f MB)" %
            (sym_stream, self.streams[sym_stream][0] / 1048576))
        records = self.read_stream(sym_stream)

        found = {}
        for name in names:
            needle = name.encode("ascii") + b"\0"
            hits = []
            pos = records.find(needle)
            while pos != -1:
                start = pos - 14
                if start >= 0:
                    reclen, kind, _, offset, segment = struct.unpack_from("<HHIIH", records, start)
                    if kind == S_PUB32 and len(needle) + 12 <= reclen <= len(needle) + 15:
                        hits.append((segment, offset))
                pos = records.find(needle, pos + 1)
            found[name] = hits
        return found


# -----------------------------------------------------------------------------
# Cache generation
# -----------------------------------------------------------------------------

def load_symbols(path):
    with open(path, encoding="ascii") as f:
        symbols = [line.strip() for line in f if line.strip() and not line.startswith("//")]
    for s in symbols:
        if "#" in s:
            raise ValueError("'#' character not allowed in a symbol: " + s)
    return symbols


def generate(dll_path, pdb_path, symbols, out_dir):
    pe = PeInfo(dll_path)
    pdb = Pdb(pdb_path)
    publics = pdb.find_publics(symbols)

    fields = ["1", "chrome.dll", "x86-64_%d_%d" % (pe.timestamp, pe.image_size)]
    resolved = 0
    for name in symbols:
        rvas = set()
        for segment, offset in publics[name]:
            if 1 <= segment <= len(pe.sections):
                rvas.add(pe.sections[segment - 1][0] + offset)
        address = ""
        if len(rvas) == 1:
            rva = rvas.pop()
            if 0 < rva < pe.image_size and pe.is_executable(rva):
                address = str(rva)
            else:
                log("  ! %s: address outside code (%#x), ignored" % (name, rva))
        elif len(rvas) > 1:
            log("  ! %s: several addresses, ignored" % name)
        resolved += bool(address)
        log("  %-10s %s" % (address or "(absent)", name[:110]))
        fields += [name, address]

    os.makedirs(out_dir, exist_ok=True)
    target = os.path.join(out_dir, "pdb_%s.txt" % pe.key)
    with open(target, "w", encoding="ascii", newline="") as f:
        f.write("#".join(fields))
    log("  -> %s (%d/%d symbols)" % (target, resolved, len(symbols)))
    return pe.key, resolved


def http_get(url, token=None):
    headers = {"User-Agent": "brave-context-menu-symbol-cache"}
    if token and url.startswith("https://api.github.com/"):
        headers["Authorization"] = "Bearer " + token
        headers["Accept"] = "application/vnd.github+json"
    return urllib.request.urlopen(urllib.request.Request(headers=headers, url=url), timeout=600)


def download(url, target, limit):
    log("  download %s" % url)
    started = time.time()
    with http_get(url) as r, open(target, "wb") as f:
        # The symbol server serves the PDB with Content-Encoding: gzip.
        gzip = (r.headers.get("Content-Encoding") or "").lower() == "gzip"
        inflater = zlib.decompressobj(16 + zlib.MAX_WBITS) if gzip else None
        total = 0
        while True:
            chunk = r.read(CHUNK)
            if not chunk:
                break
            if inflater:
                chunk = inflater.decompress(chunk)
            total += len(chunk)
            if total > limit:
                raise ValueError("download larger than expected")
            f.write(chunk)
        if inflater:
            tail = inflater.flush()
            total += len(tail)
            f.write(tail)
    log("  %.2f GB in %ds" % (total / 1024 ** 3, time.time() - started))


def extract_chrome_dll(zip_path, target):
    with zipfile.ZipFile(zip_path) as z:
        entries = [i for i in z.infolist()
                   if i.filename.replace("\\", "/").split("/")[-1].lower() == "chrome.dll"]
        if len(entries) != 1:
            raise ValueError("chrome.dll not found (or found several times) in the archive")
        with z.open(entries[0]) as src, open(target, "wb") as dst:
            while True:
                block = src.read(CHUNK)
                if not block:
                    break
                dst.write(block)


def _has_windows_archive(rel):
    wanted = "brave-%s-win32-x64.zip" % rel["tag_name"]
    return any(a.get("name") == wanted for a in rel.get("assets", []))


def _is_stable(rel):
    # Brave does not mark Nightly/Beta builds as "prerelease" on GitHub:
    # only releases named "Release vX.Y.Z ..." are stable.
    name = (rel.get("name") or "").strip()
    return (not rel.get("draft") and not rel.get("prerelease")
            and name.lower().startswith("release v"))


def stable_releases(count, token):
    tags = []
    # 1) The release GitHub marks as "latest" = Brave's current stable.
    with http_get(LATEST_API, token) as r:
        latest = json.load(r)
    if _has_windows_archive(latest):
        tags.append(latest["tag_name"])
    log("Latest stable release: %s (%s)" % (latest["tag_name"], latest.get("name")))

    # 2) Previous stables (many Nightly/Beta builds in between: several pages).
    for page in range(1, 6):
        if len(tags) >= count:
            break
        with http_get(RELEASES_API + "&page=%d" % page, token) as r:
            releases = json.load(r)
        if not releases:
            break
        for rel in releases:
            if rel["tag_name"] in tags or not _is_stable(rel) or not _has_windows_archive(rel):
                continue
            tags.append(rel["tag_name"])
            if len(tags) >= count:
                break
    log("Stable versions covered: %s" % ", ".join(tags))
    return tags


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="cache")
    ap.add_argument("--symbols", default=os.path.join(os.path.dirname(__file__), "..", "symbols.txt"))
    ap.add_argument("--work", default="work")
    ap.add_argument("--releases", type=int, default=3, help="number of stable versions to cover")
    ap.add_argument("--dll", help="local mode: path to chrome.dll")
    ap.add_argument("--pdb", help="local mode: path to chrome.dll.pdb")
    args = ap.parse_args()

    symbols = load_symbols(args.symbols)

    if args.dll or args.pdb:
        generate(args.dll, args.pdb, symbols, args.out)
        return 0

    token = os.environ.get("GH_TOKEN")
    os.makedirs(args.work, exist_ok=True)
    index_path = os.path.join(args.out, "index.json")
    try:
        with open(index_path, encoding="utf-8") as f:
            index = json.load(f)  # tag -> pdb key
    except FileNotFoundError:
        index = {}

    failures = 0
    for tag in stable_releases(args.releases, token):
        key = index.get(tag)
        if key and os.path.exists(os.path.join(args.out, "pdb_%s.txt" % key)):
            log("%s: already in the cache (%s)" % (tag, key))
            continue
        log("%s: generating" % tag)
        zip_path = os.path.join(args.work, "brave.zip")
        dll_path = os.path.join(args.work, "chrome.dll")
        pdb_path = os.path.join(args.work, "chrome.dll.pdb")
        try:
            download(ARCHIVE_URL.format(tag=tag), zip_path, 2 * 1024 ** 3)
            extract_chrome_dll(zip_path, dll_path)
            os.remove(zip_path)
            pe = PeInfo(dll_path)
            download(SYMBOLS_URL.format(key=pe.key), pdb_path, 40 * 1024 ** 3)
            key, resolved = generate(dll_path, pdb_path, symbols, args.out)
            if resolved == 0:
                raise ValueError("no symbol found")
            index[tag] = key
        except Exception as e:  # move on to the next version
            failures += 1
            log("%s: FAILED: %s" % (tag, e))
        finally:
            for p in (zip_path, dll_path, pdb_path):
                if os.path.exists(p):
                    os.remove(p)

    os.makedirs(args.out, exist_ok=True)
    with open(index_path, "w", encoding="utf-8") as f:
        json.dump(index, f, indent=2, sort_keys=True)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
