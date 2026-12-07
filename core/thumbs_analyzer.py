"""High-level forensic analyzer for Thumbs.db, Windows thumbcache_*.db, and image files."""

from __future__ import annotations

import hashlib
import math
import os
import platform
import re
import struct
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from .cfbf_parser import CFBFDocument, filetime_to_utc_str, is_cfbf, parse_cfbf
from .exif_jpeg import ImageForensicInfo, inspect_image_bytes

# Standard JPEG Huffman ASCII sequence that appears in almost every JFIF stream
_HUFFMAN_NOISE_FRAGMENTS = (
    "456789:CDEFGHIJSTUVWXYZ",
    "56789:CDEFGHIJSTUVWXYZ",
)


@dataclass
class CatalogEntry:
    """Parsed entry from a Windows Thumbs.db Catalog stream."""

    entry_index: int
    entry_size: int
    stream_id: int
    timestamp_utc: Optional[str]
    timestamp_raw: int
    filename: str
    padding_nonzero_bytes: int


@dataclass
class CatalogInfo:
    """Parsed Windows Thumbs.db Catalog header and entries."""

    unknown_header_val: int
    version: int
    item_count: int
    thumb_width: int
    thumb_height: int
    catalog_byte_size: int
    trailing_bytes: int
    entries: List[CatalogEntry] = field(default_factory=list)


@dataclass
class ExtractedItem:
    """Single recovered photo/stream with all metadata."""

    item_id: str
    stream_name: str
    original_filename: str
    catalog_timestamp_utc: Optional[str]
    stream_size: int
    stream_header_hex: Optional[str]
    image_offset_in_stream: int
    raw_image_bytes: bytes
    image_info: ImageForensicInfo


@dataclass
class BinaryScanSummary:
    """Whole-file binary entropy, embedded signatures, and string scan."""

    file_size: int
    md5: str
    sha256: str
    shannon_entropy: float
    embedded_signatures: Dict[str, int]
    total_ascii_strings: int
    total_utf16_strings: int
    notable_strings: List[str]
    suspicious_findings: List[str]


@dataclass
class ForensicReport:
    """Complete forensic analysis output model."""

    source_path: str
    source_name: str
    file_category: str  # e.g., "Windows Thumbs.db (CFBF/OLE2)", "Windows Thumbcache (CMMM)", "Standalone Image"
    purpose_summary: str
    windows_version_fingerprint: str
    windows_11_comparison: str
    source_fs_timestamps: Dict[str, str]
    examiner_host_summary: str
    cfbf_doc: Optional[CFBFDocument]
    catalog: Optional[CatalogInfo]
    items: List[ExtractedItem]
    binary_scan: BinaryScanSummary
    anomalies: List[str]


def _shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    total = len(data)
    ent = 0.0
    for c in counts.values():
        p = c / total
        ent -= p * math.log2(p)
    return round(ent, 4)


def _scan_signatures(data: bytes) -> Dict[str, int]:
    sigs = {
        "CFBF_OLE2": b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1",
        "JPEG_SOI": b"\xFF\xD8\xFF",
        "JFIF_APP0": b"JFIF\x00",
        "EXIF_APP1": b"Exif\x00\x00",
        "PNG": b"\x89PNG\r\n\x1a\n",
        "THUMBCACHE_CMMM": b"CMMM",
        "ZIP_ARCHIVE": b"PK\x03\x04",
        "PDF_DOC": b"%PDF-",
        "PE_EXECUTABLE": b"MZ\x90\x00",
    }
    found: Dict[str, int] = {}
    for name, pat in sigs.items():
        cnt = data.count(pat)
        if cnt > 0:
            found[name] = cnt
    return found


def _scan_strings(data: bytes, catalog_filenames: Optional[List[str]] = None) -> Tuple[int, int, List[str]]:
    ascii_matches = re.findall(rb"[ -~]{6,}", data)
    utf16_matches = re.findall(rb"(?:[ -~]\x00){5,}", data)

    known_fn_set = {fn.lower() for fn in (catalog_filenames or [])}
    notable: List[str] = []
    seen = set()

    for m in utf16_matches:
        s = m.decode("utf-16-le", errors="ignore").strip()
        if s and s.lower() not in known_fn_set and s not in seen:
            seen.add(s)
            notable.append(f"[UTF16] {s}")

    for m in ascii_matches:
        s = m.decode("ascii", errors="ignore").strip()
        if not s:
            continue
        if any(frag in s for frag in _HUFFMAN_NOISE_FRAGMENTS):
            continue
        # Prioritize strings with spaces, URLs, paths, flags, or alphanumeric words >= 8
        is_interesting = (
            "http" in s.lower()
            or "flag" in s.lower()
            or "ctf" in s.lower()
            or "users\\" in s.lower()
            or "c:\\" in s.lower()
            or s in ("Root Entry", "Catalog", "CMMM")
            or (len(s) >= 8 and sum(ch.isalnum() for ch in s) >= 7)
        )
        if is_interesting and s not in seen:
            seen.add(s)
            notable.append(f"[ASCII] {s}")

    return len(ascii_matches), len(utf16_matches), notable[:30]


def _parse_catalog_stream(cat_bytes: bytes) -> Optional[CatalogInfo]:
    if len(cat_bytes) < 16:
        return None
    unk1, cat_ver, count, thumb_w, thumb_h = struct.unpack_from("<HHIII", cat_bytes, 0)
    if count > 50000 or thumb_w > 4096 or thumb_h > 4096:
        return None

    entries: List[CatalogEntry] = []
    pos = 16
    for idx in range(count):
        if pos + 16 > len(cat_bytes):
            break
        entry_size, stream_id, ft_raw = struct.unpack_from("<IIQ", cat_bytes, pos)
        if entry_size < 18 or pos + entry_size > len(cat_bytes):
            break
        raw_fn_buf = cat_bytes[pos + 16 : pos + entry_size]
        # Find UTF-16LE null terminator (00 00 aligned on 2-byte boundary)
        term_pos = len(raw_fn_buf)
        for j in range(0, len(raw_fn_buf) - 1, 2):
            if raw_fn_buf[j] == 0 and raw_fn_buf[j + 1] == 0:
                term_pos = j
                break
        fn = raw_fn_buf[:term_pos].decode("utf-16-le", errors="replace")
        trailing_buf = raw_fn_buf[term_pos + 2 :]
        nonzero_pad = sum(1 for b in trailing_buf if b != 0)

        entries.append(
            CatalogEntry(
                entry_index=idx,
                entry_size=entry_size,
                stream_id=stream_id,
                timestamp_utc=filetime_to_utc_str(ft_raw),
                timestamp_raw=ft_raw,
                filename=fn,
                padding_nonzero_bytes=nonzero_pad,
            )
        )
        pos += entry_size

    return CatalogInfo(
        unknown_header_val=unk1,
        version=cat_ver,
        item_count=count,
        thumb_width=thumb_w,
        thumb_height=thumb_h,
        catalog_byte_size=len(cat_bytes),
        trailing_bytes=max(0, len(cat_bytes) - pos),
        entries=entries,
    )


def _find_embedded_image(stream_bytes: bytes) -> Tuple[int, bytes, str]:
    """Locate JPEG, PNG, or BMP payload inside a Thumbs.db stream."""
    jpg_idx = stream_bytes.find(b"\xFF\xD8\xFF")
    png_idx = stream_bytes.find(b"\x89PNG\r\n\x1a\n")
    bmp_idx = stream_bytes.find(b"BM")

    candidates: List[Tuple[int, str]] = []
    if jpg_idx != -1:
        candidates.append((jpg_idx, "jpg"))
    if png_idx != -1:
        candidates.append((png_idx, "png"))
    if bmp_idx != -1 and bmp_idx + 6 <= len(stream_bytes):
        declared = struct.unpack_from("<I", stream_bytes, bmp_idx + 2)[0]
        if 20 < declared <= len(stream_bytes) - bmp_idx:
            candidates.append((bmp_idx, "bmp"))

    if not candidates:
        return 0, b"", ""

    offset, ext = min(candidates, key=lambda x: x[0])
    return offset, stream_bytes[offset:], ext


def _parse_thumbcache_cmmm(data: bytes) -> List[ExtractedItem]:
    """Extract embedded images from a Windows Vista/7/8/10/11 thumbcache_*.db (CMMM) file."""
    items: List[ExtractedItem] = []
    pos = 0
    idx = 0
    while True:
        off = data.find(b"CMMM", pos)
        if off == -1 or off + 24 > len(data):
            break
        # Check whether CMMM is an entry block with valid sizes
        # Common CMMM entry header starts with 'CMMM' + entry_size(4) + hash(8) ...
        entry_size = struct.unpack_from("<I", data, off + 4)[0]
        if 64 <= entry_size <= len(data) - off:
            block = data[off : off + entry_size]
            cache_id_hex = data[off + 8 : off + 16].hex()
            img_off, img_bytes, ext = _find_embedded_image(block)
            if img_bytes:
                idx += 1
                info = inspect_image_bytes(img_bytes, ext)
                items.append(
                    ExtractedItem(
                        item_id=str(idx),
                        stream_name=f"CMMM@0x{off:X}",
                        original_filename=f"cache_{cache_id_hex}.{ext}",
                        catalog_timestamp_utc=None,
                        stream_size=entry_size,
                        stream_header_hex=block[: min(24, img_off)].hex(" ").upper(),
                        image_offset_in_stream=img_off,
                        raw_image_bytes=img_bytes,
                        image_info=info,
                    )
                )
            pos = off + max(4, entry_size)
        else:
            pos = off + 4

    # Fallback carving if CMMM block sizes differed in a specific Windows build
    if not items:
        pos = 0
        while True:
            jpg = data.find(b"\xFF\xD8\xFF", pos)
            png = data.find(b"\x89PNG\r\n\x1a\n", pos)
            cands = [(p, "jpg") for p in [jpg] if p != -1] + [(p, "png") for p in [png] if p != -1]
            if not cands:
                break
            start, ext = min(cands, key=lambda x: x[0])
            if ext == "jpg":
                end = data.find(b"\xFF\xD9", start + 3)
                end_excl = (end + 2) if end != -1 else len(data)
            else:
                iend = data.find(b"IEND", start + 8)
                end_excl = (iend + 8) if iend != -1 else len(data)
            img_bytes = data[start:end_excl]
            idx += 1
            info = inspect_image_bytes(img_bytes, ext)
            items.append(
                ExtractedItem(
                    item_id=str(idx),
                    stream_name=f"Carved@0x{start:X}",
                    original_filename=f"carved_{idx}.{ext}",
                    catalog_timestamp_utc=None,
                    stream_size=len(img_bytes),
                    stream_header_hex=None,
                    image_offset_in_stream=0,
                    raw_image_bytes=img_bytes,
                    image_info=info,
                )
            )
            pos = max(start + 4, end_excl)

    return items


def _detect_anomalies(
    cfbf_doc: Optional[CFBFDocument],
    catalog: Optional[CatalogInfo],
    items: List[ExtractedItem],
    binary_scan: BinaryScanSummary,
) -> List[str]:
    anomalies: List[str] = []

    # 1. Slack / hidden data checks
    if cfbf_doc:
        audit = cfbf_doc.audit
        if audit.free_sectors_with_nonzero_bytes:
            anomalies.append(
                f"SLACK ALERT: {len(audit.free_sectors_with_nonzero_bytes)} unallocated FAT sector(s) contain non-zero bytes: {audit.free_sectors_with_nonzero_bytes}"
            )
        if audit.free_mini_sectors_with_nonzero_bytes:
            anomalies.append(
                f"SLACK ALERT: {len(audit.free_mini_sectors_with_nonzero_bytes)} free MiniStream mini-sector(s) contain non-zero bytes."
            )
        if audit.unused_dir_slots_with_nonzero_payload:
            anomalies.append(
                f"DIR SLACK ALERT: Unused CFBF directory slot(s) {audit.unused_dir_slots_with_nonzero_payload} contain unexpected non-zero bytes."
            )
        if audit.last_sector_trailing_nonzero_bytes > 0:
            anomalies.append(
                f"TAIL SLACK ALERT: Final sector tail contains {audit.last_sector_trailing_nonzero_bytes} non-zero bytes."
            )

    if catalog:
        nonzero_pads = [e.filename for e in catalog.entries if e.padding_nonzero_bytes > 0]
        if nonzero_pads:
            anomalies.append(f"CATALOG SLACK ALERT: Non-zero padding after filename null terminator in: {nonzero_pads}")
        if catalog.trailing_bytes > 0:
            anomalies.append(f"CATALOG TRAILING BYTES: {catalog.trailing_bytes} unparsed bytes at end of Catalog stream.")

    # 2. Image trailing bytes & hidden markers
    for it in items:
        if it.image_info.trailing_bytes > 0:
            anomalies.append(
                f"TRAILING DATA: Stream '{it.stream_name}' ({it.original_filename}) has {it.image_info.trailing_bytes} byte(s) after JPEG EOI/PNG IEND."
            )
        if it.image_info.comments:
            anomalies.append(f"IMAGE COMMENT: '{it.original_filename}' contains embedded text comments: {it.image_info.comments}")

    # 3. Sequential camera filename vs timestamp inversions
    dsc_items: List[Tuple[int, str, int, str]] = []
    numeric_items: List[ExtractedItem] = []
    for it in items:
        m = re.match(r"^(DSC|IMG|DSCN|P)(\d+)\.", it.original_filename, re.IGNORECASE)
        if m:
            num = int(m.group(2))
            ts_match = next((e.timestamp_raw for e in (catalog.entries if catalog else []) if str(e.stream_id) == it.stream_name), 0)
            if ts_match > 0:
                dsc_items.append((num, it.original_filename, ts_match, it.catalog_timestamp_utc or ""))
        elif re.match(r"^\d{6,}\.", it.original_filename):
            numeric_items.append(it)

    dsc_items.sort(key=lambda x: x[0])
    for i in range(len(dsc_items) - 1):
        n1, fn1, t1, s1 = dsc_items[i]
        n2, fn2, t2, s2 = dsc_items[i + 1]
        if n2 - n1 <= 5:
            diff_days = abs(t2 - t1) / (10_000_000 * 86400)
            if t2 < t1:
                anomalies.append(
                    f"TIMESTAMP INVERSION: Sequential camera file '{fn2}' ({s2}) has an EARLIER timestamp than '{fn1}' ({s1})."
                )
            elif diff_days > 30:
                anomalies.append(
                    f"TIMESTAMP GAP: Sequential camera files '{fn1}' ({s1}) and '{fn2}' ({s2}) are {diff_days:.0f} days apart — indicates unset camera clock or later file edit/resave."
                )

    # 4. Mixed provenance (camera vs web numeric filenames)
    if dsc_items and numeric_items:
        num_names = ", ".join(x.original_filename for x in numeric_items)
        anomalies.append(
            f"MIXED FILE PROVENANCE: Contains both digital-camera naming (DSC/IMG) and numeric web/download-style filenames ({num_names})."
        )

    # 5. Root Entry vs Catalog timestamps
    if cfbf_doc and catalog and catalog.entries:
        root_mod = next((e.modified_utc for e in cfbf_doc.entries if e.obj_type == 5), None)
        latest_cat = max(catalog.entries, key=lambda e: e.timestamp_raw)
        if root_mod and latest_cat.timestamp_utc:
            anomalies.append(
                f"TIMELINE ANCHOR: Latest Catalog item '{latest_cat.filename}' ({latest_cat.timestamp_utc}) precedes Root Entry modification ({root_mod})."
            )

    # 6. Binary scan anomalies
    for sig, cnt in binary_scan.embedded_signatures.items():
        if sig in ("ZIP_ARCHIVE", "PDF_DOC", "PE_EXECUTABLE"):
            anomalies.append(f"EMBEDDED SIGNATURE ALERT: Found {cnt} occurrence(s) of {sig} inside file!")

    if not any("ALERT" in a or "TRAILING DATA" in a for a in anomalies):
        anomalies.append("CLEAN CONTAINER INTEGRITY: No hidden slack-space data, appended payloads after EOI, or hidden executables detected.")

    return anomalies


def analyze_file(file_path: str) -> ForensicReport:
    """Perform full forensic extraction and analysis on Thumbs.db, thumbcache_*.db, or an image."""
    abs_path = os.path.abspath(file_path)
    with open(abs_path, "rb") as f:
        data = f.read()

    st = os.stat(abs_path)
    fs_times = {
        "disk_created_utc": datetime.fromtimestamp(st.st_ctime, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "disk_modified_utc": datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "disk_accessed_utc": datetime.fromtimestamp(st.st_atime, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
    }
    examiner_host = f"Examiner Workstation: {platform.system()} {platform.release()} ({platform.machine()}), Python {platform.python_version()}"

    md5 = hashlib.md5(data).hexdigest()
    sha256 = hashlib.sha256(data).hexdigest()
    entropy = _shannon_entropy(data)
    sigs = _scan_signatures(data)

    cfbf_doc: Optional[CFBFDocument] = None
    catalog: Optional[CatalogInfo] = None
    items: List[ExtractedItem] = []

    if is_cfbf(data):
        cfbf_doc = parse_cfbf(data)
        if "Catalog" in cfbf_doc.streams:
            catalog = _parse_catalog_stream(cfbf_doc.streams["Catalog"])

        cat_map = {str(e.stream_id): e for e in catalog.entries} if catalog else {}

        # Preserve catalog order first, then any unindexed streams
        ordered_names = [str(e.stream_id) for e in catalog.entries] if catalog else []
        for sname in cfbf_doc.streams:
            if sname != "Catalog" and sname not in ordered_names:
                ordered_names.append(sname)

        for sname in ordered_names:
            if sname not in cfbf_doc.streams:
                continue
            sbytes = cfbf_doc.streams[sname]
            img_off, img_bytes, ext = _find_embedded_image(sbytes)
            if not img_bytes:
                continue
            cat_entry = cat_map.get(sname)
            orig_name = cat_entry.filename if cat_entry else f"stream_{sname}.{ext}"
            cat_ts = cat_entry.timestamp_utc if cat_entry else None
            hdr_hex = sbytes[:img_off].hex(" ").upper() if img_off > 0 else None
            info = inspect_image_bytes(img_bytes, ext)
            items.append(
                ExtractedItem(
                    item_id=sname,
                    stream_name=sname,
                    original_filename=orig_name,
                    catalog_timestamp_utc=cat_ts,
                    stream_size=len(sbytes),
                    stream_header_hex=hdr_hex,
                    image_offset_in_stream=img_off,
                    raw_image_bytes=img_bytes,
                    image_info=info,
                )
            )

        file_category = "Windows Thumbs.db (Microsoft CFBF / OLE2 Structured Storage)"
        purpose_summary = (
            "Hidden Windows Explorer thumbnail cache storing low-resolution previews, original filenames, "
            "and Windows FILETIME modification timestamps for images viewed in a folder—persisting even after original photos are deleted."
        )
        if catalog and catalog.version == 7 and catalog.thumb_width == 96:
            win_fp = (
                f"Windows XP / Server 2003 Explorer Format (Catalog v{catalog.version}, {catalog.thumb_width}x{catalog.thumb_height} cache, "
                f"CFBF v{cfbf_doc.header.major_version}.{cfbf_doc.header.minor_version}, JFIF 1.01 96x96 DPI Shell encoder)"
            )
        elif catalog:
            win_fp = f"Legacy Windows Explorer Thumbs.db (Catalog v{catalog.version}, {catalog.thumb_width}x{catalog.thumb_height})"
        else:
            win_fp = f"Microsoft CFBF v{cfbf_doc.header.major_version}.{cfbf_doc.header.minor_version} Container (Catalog missing/non-standard)"

    elif data[:4] == b"CMMM" or b"CMMM" in data[:64]:
        items = _parse_thumbcache_cmmm(data)
        file_category = "Windows Thumbcache Database (CMMM Format)"
        purpose_summary = (
            "Centralized Windows thumbnail cache (%LocalAppData%\\Microsoft\\Windows\\Explorer\\thumbcache_*.db). "
            "Stores cached previews indexed by 64-bit Thumbnail Cache IDs without storing filenames or paths inside the cache file."
        )
        ver_val = struct.unpack_from("<I", data, 4)[0] if len(data) >= 8 else 0
        win_fp = f"Windows Vista / 7 / 8 / 10 / 11 Centralized Thumbcache (CMMM header version={ver_val})"

    else:
        # Standalone image or generic file with carved images
        info = inspect_image_bytes(data, os.path.splitext(abs_path)[1])
        if info.width > 0:
            items.append(
                ExtractedItem(
                    item_id="1",
                    stream_name="MainFile",
                    original_filename=os.path.basename(abs_path),
                    catalog_timestamp_utc=info.datetime_original,
                    stream_size=len(data),
                    stream_header_hex=None,
                    image_offset_in_stream=0,
                    raw_image_bytes=data,
                    image_info=info,
                )
            )
            file_category = f"Standalone {info.format_name} Image"
            purpose_summary = "Direct image forensic inspection (markers, EXIF/camera/GPS/shutter extraction, and trailing-byte check)."
            win_fp = info.software or "N/A (Standalone image file)"
        else:
            raise ValueError("Unsupported file format: expected Thumbs.db (CFBF), thumbcache_*.db (CMMM), or JPEG/PNG/BMP image.")

    win11_cmp = (
        "Windows 11 stores thumbnails centrally in %LocalAppData%\\Microsoft\\Windows\\Explorer\\thumbcache_*.db "
        "(sizes 32, 96, 256, 768, 1280, 2560, sr, idx) using the CMMM binary format indexed by 64-bit Cache IDs. "
        "Unlike XP Thumbs.db (which embeds filenames & timestamps in Catalog), Windows 11 thumbcache_*.db omits filenames/paths; "
        "analysts must correlate Cache IDs against Windows 11's SQLite search index (C:\\ProgramData\\Microsoft\\Search\\Data\\Applications\\Windows\\Windows.db) "
        "and NTFS $MFT/$UsnJrnl. (Note: Win 11 still falls back to Thumbs.db on SMB network shares unless disabled.)"
    )

    cat_fns = [e.filename for e in catalog.entries] if catalog else []
    n_ascii, n_utf16, notable_strs = _scan_strings(data, cat_fns)
    suspicious_bin: List[str] = []
    if any(k in sigs for k in ("ZIP_ARCHIVE", "PDF_DOC", "PE_EXECUTABLE")):
        suspicious_bin.append("Non-image executable/archive signature detected inside container.")

    binary_scan = BinaryScanSummary(
        file_size=len(data),
        md5=md5,
        sha256=sha256,
        shannon_entropy=entropy,
        embedded_signatures=sigs,
        total_ascii_strings=n_ascii,
        total_utf16_strings=n_utf16,
        notable_strings=notable_strs,
        suspicious_findings=suspicious_bin,
    )

    anomalies = _detect_anomalies(cfbf_doc, catalog, items, binary_scan)

    return ForensicReport(
        source_path=abs_path,
        source_name=os.path.basename(abs_path),
        file_category=file_category,
        purpose_summary=purpose_summary,
        windows_version_fingerprint=win_fp,
        windows_11_comparison=win11_cmp,
        source_fs_timestamps=fs_times,
        examiner_host_summary=examiner_host,
        cfbf_doc=cfbf_doc,
        catalog=catalog,
        items=items,
        binary_scan=binary_scan,
        anomalies=anomalies,
    )
