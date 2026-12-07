"""Pure-Python Microsoft Compound File Binary Format (CFBF / OLE2) parser.

Parses headers, DIFAT, FAT, MiniFAT, Directory Entries, and MiniStreams while
collecting forensic sector-boundary and slack-space diagnostics.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple

CFBF_MAGIC = b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1"

FREESECT = 0xFFFFFFFF
ENDOFCHAIN = 0xFFFFFFFE
FATSECT = 0xFFFFFFFD
DIFSECT = 0xFFFFFFFC
MAXREGSECT = 0xFFFFFFFA
NOSTREAM = 0xFFFFFFFF


def filetime_to_utc_str(ft: int) -> Optional[str]:
    """Convert a 64-bit Windows FILETIME (100ns ticks since 1601-01-01) to UTC ISO string."""
    if ft <= 0:
        return None
    # Windows epoch 1601-01-01 to Unix epoch 1970-01-01 in 100ns intervals
    epoch_diff = 116444736000000000
    if ft < epoch_diff:
        return None
    us = (ft - epoch_diff) // 10
    try:
        dt = datetime.fromtimestamp(us / 1_000_000, tz=timezone.utc)
        return dt.strftime("%Y-%m-%d %H:%M:%S.%f")[:-3] + " UTC"
    except (OverflowError, OSError, ValueError):
        return None


@dataclass
class CFBFHeader:
    """Parsed 512-byte CFBF header fields."""

    magic_hex: str
    clsid_hex: str
    minor_version: int
    major_version: int
    byte_order: str
    sector_size: int
    mini_sector_size: int
    num_dir_sectors: int
    num_fat_sectors: int
    first_dir_sector: int
    transaction_sig: int
    mini_stream_cutoff: int
    first_minifat_sector: int
    num_minifat_sectors: int
    first_difat_sector: int
    num_difat_sectors: int


@dataclass
class CFBFDirectoryEntry:
    """Single 128-byte CFBF directory entry."""

    index: int
    name: str
    obj_type: int
    obj_type_name: str
    color_flag: int
    left_sibling_id: int
    right_sibling_id: int
    child_id: int
    clsid_hex: str
    state_bits: int
    created_utc: Optional[str]
    modified_utc: Optional[str]
    start_sector: int
    stream_size: int


@dataclass
class CFBFSectorAudit:
    """Forensic sector allocation, boundary, and slack-space summary."""

    file_size: int
    total_data_sectors: int
    fat_allocated_sectors: int
    fat_free_sectors: int
    fat_meta_sectors: int
    fat_endofchain_count: int
    free_sectors_with_nonzero_bytes: List[int] = field(default_factory=list)
    total_dir_slots: int = 0
    used_dir_slots: int = 0
    unused_dir_slots_with_nonzero_payload: List[int] = field(default_factory=list)
    total_mini_sectors: int = 0
    used_mini_sectors: int = 0
    free_mini_sectors: int = 0
    free_mini_sectors_with_nonzero_bytes: List[int] = field(default_factory=list)
    last_sector_trailing_slack_bytes: int = 0
    last_sector_trailing_nonzero_bytes: int = 0
    stream_boundaries: List[Dict[str, object]] = field(default_factory=list)


@dataclass
class CFBFDocument:
    """Complete parsed CFBF container with streams and forensic audit."""

    header: CFBFHeader
    entries: List[CFBFDirectoryEntry]
    streams: Dict[str, bytes]
    audit: CFBFSectorAudit


_OBJ_TYPES = {
    0: "Unallocated",
    1: "Storage",
    2: "Stream",
    5: "Root Entry",
}


def is_cfbf(data: bytes) -> bool:
    """Return True if raw bytes start with the OLE2/CFBF magic signature."""
    return len(data) >= 512 and data[:8] == CFBF_MAGIC


def parse_cfbf(data: bytes) -> CFBFDocument:
    """Parse a CFBF byte buffer into header, directory entries, streams, and sector audit."""
    if not is_cfbf(data):
        raise ValueError("File is not a valid CFBF/OLE2 container (missing D0 CF 11 E0 A1 B1 1A E1).")

    clsid_hex = data[0x08:0x18].hex()
    minor_ver, major_ver, byte_order_val, sector_shift, mini_shift = struct.unpack_from("<HHHHH", data, 0x18)
    byte_order = "Little-Endian (0xFFFE)" if byte_order_val == 0xFFFE else f"0x{byte_order_val:04X}"
    sector_size = 1 << sector_shift
    mini_sector_size = 1 << mini_shift

    (
        num_dir_sectors,
        num_fat_sectors,
        first_dir_sector,
        transaction_sig,
        mini_cutoff,
        first_minifat_sector,
        num_minifat_sectors,
        first_difat_sector,
        num_difat_sectors,
    ) = struct.unpack_from("<IIIIIIIII", data, 0x28)

    header = CFBFHeader(
        magic_hex=data[:8].hex(" ").upper(),
        clsid_hex=clsid_hex,
        minor_version=minor_ver,
        major_version=major_ver,
        byte_order=byte_order,
        sector_size=sector_size,
        mini_sector_size=mini_sector_size,
        num_dir_sectors=num_dir_sectors,
        num_fat_sectors=num_fat_sectors,
        first_dir_sector=first_dir_sector,
        transaction_sig=transaction_sig,
        mini_stream_cutoff=mini_cutoff,
        first_minifat_sector=first_minifat_sector,
        num_minifat_sectors=num_minifat_sectors,
        first_difat_sector=first_difat_sector,
        num_difat_sectors=num_difat_sectors,
    )

    def read_sector(sid: int) -> bytes:
        off = (sid + 1) * sector_size
        if off < 0 or off >= len(data):
            return b""
        return data[off : off + sector_size]

    # Collect DIFAT entries (109 in header + optional DIFAT sector chain)
    fat_sector_ids: List[int] = []
    for i in range(109):
        sid = struct.unpack_from("<I", data, 0x4C + i * 4)[0]
        if sid < MAXREGSECT:
            fat_sector_ids.append(sid)

    curr_difat = first_difat_sector
    visited_difat = set()
    entries_per_sector = (sector_size // 4) - 1
    while curr_difat < MAXREGSECT and curr_difat not in visited_difat:
        visited_difat.add(curr_difat)
        sec = read_sector(curr_difat)
        if len(sec) < sector_size:
            break
        for i in range(entries_per_sector):
            sid = struct.unpack_from("<I", sec, i * 4)[0]
            if sid < MAXREGSECT:
                fat_sector_ids.append(sid)
        curr_difat = struct.unpack_from("<I", sec, entries_per_sector * 4)[0]

    # Build FAT array
    fat: List[int] = []
    for fsid in fat_sector_ids:
        sec = read_sector(fsid)
        for off in range(0, len(sec) - 3, 4):
            fat.append(struct.unpack_from("<I", sec, off)[0])

    def read_chain(start_sid: int) -> Tuple[bytes, List[int]]:
        chunks: List[bytes] = []
        chain: List[int] = []
        curr = start_sid
        visited = set()
        while curr < MAXREGSECT and curr not in visited:
            visited.add(curr)
            chain.append(curr)
            chunks.append(read_sector(curr))
            if curr >= len(fat):
                break
            curr = fat[curr]
        return b"".join(chunks), chain

    # Directory stream
    dir_bytes, dir_chain = read_chain(first_dir_sector)
    entries: List[CFBFDirectoryEntry] = []
    unused_dir_nonzero: List[int] = []
    total_dir_slots = len(dir_bytes) // 128

    for idx in range(total_dir_slots):
        off = idx * 128
        raw_entry = dir_bytes[off : off + 128]
        name_len = struct.unpack_from("<H", raw_entry, 0x40)[0]
        obj_type = raw_entry[0x42]
        if obj_type == 0:
            # Standard empty CFBF slot may have 0xFFFFFFFF in left/right/child (0x44..0x4F)
            cleaned = bytearray(raw_entry)
            for ptr_off in (0x44, 0x48, 0x4C):
                if struct.unpack_from("<I", cleaned, ptr_off)[0] == NOSTREAM:
                    cleaned[ptr_off : ptr_off + 4] = b"\x00\x00\x00\x00"
            if any(cleaned):
                unused_dir_nonzero.append(idx)
            continue

        raw_name = raw_entry[: max(0, min(64, name_len - 2))] if name_len >= 2 else b""
        name = raw_name.decode("utf-16-le", errors="replace")
        color_flag = raw_entry[0x43]
        left_id, right_id, child_id = struct.unpack_from("<III", raw_entry, 0x44)
        entry_clsid = raw_entry[0x50:0x60].hex()
        state_bits = struct.unpack_from("<I", raw_entry, 0x60)[0]
        ctime, mtime = struct.unpack_from("<QQ", raw_entry, 0x64)
        start_sec = struct.unpack_from("<I", raw_entry, 0x74)[0]
        stream_size = struct.unpack_from("<Q", raw_entry, 0x78)[0]
        if major_ver == 3:
            stream_size &= 0xFFFFFFFF

        entries.append(
            CFBFDirectoryEntry(
                index=idx,
                name=name,
                obj_type=obj_type,
                obj_type_name=_OBJ_TYPES.get(obj_type, f"Type({obj_type})"),
                color_flag=color_flag,
                left_sibling_id=left_id,
                right_sibling_id=right_id,
                child_id=child_id,
                clsid_hex=entry_clsid,
                state_bits=state_bits,
                created_utc=filetime_to_utc_str(ctime),
                modified_utc=filetime_to_utc_str(mtime),
                start_sector=start_sec,
                stream_size=stream_size,
            )
        )

    # MiniStream & MiniFAT
    root_entry = next((e for e in entries if e.obj_type == 5), None)
    mini_stream = b""
    root_chain: List[int] = []
    if root_entry and root_entry.start_sector < MAXREGSECT:
        mini_stream_full, root_chain = read_chain(root_entry.start_sector)
        mini_stream = mini_stream_full[: root_entry.stream_size]

    minifat: List[int] = []
    minifat_chain: List[int] = []
    if first_minifat_sector < MAXREGSECT:
        mf_bytes, minifat_chain = read_chain(first_minifat_sector)
        for off in range(0, len(mf_bytes) - 3, 4):
            minifat.append(struct.unpack_from("<I", mf_bytes, off)[0])

    def read_mini_chain(start_msid: int, size: int) -> Tuple[bytes, List[int]]:
        chunks: List[bytes] = []
        chain: List[int] = []
        curr = start_msid
        visited = set()
        while curr < MAXREGSECT and curr not in visited:
            visited.add(curr)
            chain.append(curr)
            off = curr * mini_sector_size
            chunks.append(mini_stream[off : off + mini_sector_size])
            if curr >= len(minifat):
                break
            curr = minifat[curr]
        return b"".join(chunks)[:size], chain

    # Extract streams and record exact stream boundaries
    streams: Dict[str, bytes] = {}
    stream_boundaries: List[Dict[str, object]] = []

    for e in entries:
        if e.obj_type != 2:
            continue
        if e.stream_size < mini_cutoff:
            content, mchain = read_mini_chain(e.start_sector, e.stream_size)
            alloc_bytes = len(mchain) * mini_sector_size
            storage_loc = "MiniStream"
            chain_preview = f"mini[{mchain[0]}..{mchain[-1]}] ({len(mchain)}x{mini_sector_size}B)" if mchain else "empty"
        else:
            raw_content, schain = read_chain(e.start_sector)
            content = raw_content[: e.stream_size]
            alloc_bytes = len(schain) * sector_size
            storage_loc = "RegularFAT"
            chain_preview = f"sec[{schain[0]}..{schain[-1]}] ({len(schain)}x{sector_size}B)" if schain else "empty"

        streams[e.name] = content
        stream_boundaries.append(
            {
                "name": e.name,
                "location": storage_loc,
                "logical_size": e.stream_size,
                "allocated_size": alloc_bytes,
                "slack_bytes": max(0, alloc_bytes - e.stream_size),
                "chain": chain_preview,
            }
        )

    # Sector-level slack & FAT audit
    total_data_sectors = max(0, (len(data) - sector_size) // sector_size)
    fat_view = fat[:total_data_sectors]
    fat_free_ids = [idx for idx, val in enumerate(fat_view) if val == FREESECT]
    fat_meta_count = sum(1 for val in fat_view if val in (FATSECT, DIFSECT))
    fat_eoc_count = sum(1 for val in fat_view if val == ENDOFCHAIN)
    fat_alloc_count = total_data_sectors - len(fat_free_ids) - fat_meta_count

    free_sectors_nonzero = [sid for sid in fat_free_ids if any(read_sector(sid))]

    total_mini_sectors = len(mini_stream) // mini_sector_size
    mf_view = minifat[:total_mini_sectors]
    free_mini_ids = [idx for idx, val in enumerate(mf_view) if val == FREESECT]
    free_mini_nonzero = [
        mid
        for mid in free_mini_ids
        if any(mini_stream[mid * mini_sector_size : (mid + 1) * mini_sector_size])
    ]

    # Check trailing slack in the last sector of Root Entry MiniStream (if any)
    last_slack_len = 0
    last_slack_nz = 0
    if root_entry and root_chain:
        last_sec = read_sector(root_chain[-1])
        used_in_last = root_entry.stream_size % sector_size
        if used_in_last != 0 and len(last_sec) == sector_size:
            tail = last_sec[used_in_last:]
            last_slack_len = len(tail)
            last_slack_nz = sum(1 for b in tail if b != 0)

    audit = CFBFSectorAudit(
        file_size=len(data),
        total_data_sectors=total_data_sectors,
        fat_allocated_sectors=fat_alloc_count,
        fat_free_sectors=len(fat_free_ids),
        fat_meta_sectors=fat_meta_count,
        fat_endofchain_count=fat_eoc_count,
        free_sectors_with_nonzero_bytes=free_sectors_nonzero,
        total_dir_slots=total_dir_slots,
        used_dir_slots=len(entries),
        unused_dir_slots_with_nonzero_payload=unused_dir_nonzero,
        total_mini_sectors=total_mini_sectors,
        used_mini_sectors=total_mini_sectors - len(free_mini_ids),
        free_mini_sectors=len(free_mini_ids),
        free_mini_sectors_with_nonzero_bytes=free_mini_nonzero,
        last_sector_trailing_slack_bytes=last_slack_len,
        last_sector_trailing_nonzero_bytes=last_slack_nz,
        stream_boundaries=stream_boundaries,
    )

    return CFBFDocument(header=header, entries=entries, streams=streams, audit=audit)
