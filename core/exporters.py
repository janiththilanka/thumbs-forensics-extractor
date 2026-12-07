"""Exporters for human-readable reports, contact sheets, and token-optimized AI datasets."""

from __future__ import annotations

import base64
import html
import io
import math
import os
import re
import sys
from dataclasses import dataclass
from datetime import datetime
from typing import Dict, List

from PIL import Image, ImageDraw, ImageFont

from .thumbs_analyzer import ExtractedItem, ForensicReport


def get_default_desktop_output_dir(app_name: str = "ThumbsForensics") -> str:
    """Return a timestamped folder path on the user's Desktop (e.g. Desktop/ThumbsForensics_2026-12-07_12-00-00)."""
    desktop = os.path.join(os.path.expanduser("~"), "Desktop")
    if sys.platform.startswith("win"):
        try:
            import winreg

            with winreg.OpenKey(
                winreg.HKEY_CURRENT_USER,
                r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders",
            ) as key:
                val, _ = winreg.QueryValueEx(key, "Desktop")
                expanded = os.path.expandvars(val)
                if expanded:
                    desktop = expanded
        except Exception:
            pass
    stamp = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
    return os.path.join(desktop, f"{app_name}_{stamp}")


@dataclass
class ExportResult:
    """Paths and stats for all generated forensic & AI-ready artifacts."""

    output_dir: str
    raw_images_dir: str
    png_images_dir: str
    contact_sheet_path: str
    human_md_path: str
    human_html_path: str
    ai_data_path: str
    ai_upscale_grid_path: str
    ai_prompt_pdf_path: str
    ai_prompt_upscale_path: str
    ai_combined_html_path: str
    ai_data_chars: int
    ai_data_est_tokens: int
    ai_pdf_prompt_text: str
    ai_upscale_prompt_text: str


def _safe_filename(name: str) -> str:
    return re.sub(r"[^a-zA-Z0-9._-]", "_", name)


def _load_font(size: int) -> ImageFont.ImageFont:
    for cand in ("consola.ttf", "arial.ttf", "segoeui.ttf"):
        try:
            return ImageFont.truetype(cand, size)
        except Exception:
            continue
    return ImageFont.load_default()


def _build_grid_image(
    items: List[ExtractedItem],
    out_path: str,
    scale: int = 3,
    for_ai_upscale: bool = False,
) -> None:
    """Create a clean labeled image grid (contact sheet for humans or compact 1-upload grid for AI)."""
    if not items:
        img = Image.new("RGB", (600, 120), (245, 247, 250))
        draw = ImageDraw.Draw(img)
        draw.text((20, 48), "No embedded images recovered.", fill=(40, 40, 40), font=_load_font(16))
        img.save(out_path, "PNG")
        return

    cols = 3 if len(items) >= 3 else len(items)
    rows = math.ceil(len(items) / cols)
    thumb_box = 96 * scale
    cell_w = thumb_box + 44
    label_h = 34 if for_ai_upscale else 66
    cell_h = thumb_box + label_h + 24
    pad = 16
    header_h = 40 if for_ai_upscale else 56

    canvas_w = cols * cell_w + (cols + 1) * pad
    canvas_h = header_h + rows * cell_h + (rows + 1) * pad
    canvas = Image.new("RGB", (canvas_w, canvas_h), (255, 255, 255) if for_ai_upscale else (246, 248, 252))
    draw = ImageDraw.Draw(canvas)

    font_title = _load_font(17 if not for_ai_upscale else 14)
    font_lbl = _load_font(12)

    title_txt = (
        f"AI Upscale Input Grid ({len(items)} thumbnails, {scale}x Lanczos base)"
        if for_ai_upscale
        else f"Forensic Contact Sheet - {len(items)} Recovered Images"
    )
    draw.text((pad, 14), title_txt, fill=(20, 28, 45), font=font_title)

    for idx, it in enumerate(items):
        r = idx // cols
        c = idx % cols
        x0 = pad + c * (cell_w + pad)
        y0 = header_h + pad + r * (cell_h + pad)

        draw.rectangle([x0, y0, x0 + cell_w, y0 + cell_h], fill=(255, 255, 255), outline=(210, 218, 230), width=1)

        try:
            with Image.open(io.BytesIO(it.raw_image_bytes)) as src:
                rgb = src.convert("RGB")
                # Scale preserving aspect ratio to fit thumb_box
                ratio = min(thumb_box / max(1, rgb.width), thumb_box / max(1, rgb.height))
                nw = max(1, int(round(rgb.width * ratio)))
                nh = max(1, int(round(rgb.height * ratio)))
                resized = rgb.resize((nw, nh), Image.Resampling.LANCZOS)
                px = x0 + (cell_w - nw) // 2
                py = y0 + 10 + (thumb_box - nh) // 2
                canvas.paste(resized, (px, py))
        except Exception:
            pass

        ly = y0 + thumb_box + 16
        if for_ai_upscale:
            draw.text((x0 + 10, ly), f"[{it.item_id}] {it.original_filename}", fill=(15, 23, 42), font=font_lbl)
        else:
            ts_short = (it.catalog_timestamp_utc or "No timestamp").replace(" UTC", "")
            draw.text((x0 + 10, ly), f"[{it.item_id}] {it.original_filename}", fill=(15, 23, 42), font=font_lbl)
            draw.text(
                (x0 + 10, ly + 17),
                f"{it.image_info.width}x{it.image_info.height} | {it.image_info.byte_size} B | {ts_short}",
                fill=(71, 85, 105),
                font=font_lbl,
            )
            draw.text((x0 + 10, ly + 34), f"MD5: {it.image_info.md5[:16]}...", fill=(100, 116, 139), font=font_lbl)

    canvas.save(out_path, "PNG", optimize=True)


def _format_camera_summary(it: ExtractedItem) -> str:
    inf = it.image_info
    parts = []
    if inf.camera_make or inf.camera_model:
        parts.append(f"cam={inf.camera_make or ''} {inf.camera_model or ''}".strip())
    if inf.datetime_original:
        parts.append(f"shot={inf.datetime_original}")
    if inf.shutter_speed:
        parts.append(f"shutter={inf.shutter_speed}")
    if inf.aperture:
        parts.append(f"f={inf.aperture}")
    if inf.iso:
        parts.append(f"iso={inf.iso}")
    if inf.focal_length:
        parts.append(f"fl={inf.focal_length}")
    if inf.gps_coords:
        parts.append(f"gps={inf.gps_coords}")
    if inf.software:
        parts.append(f"sw={inf.software}")
    return "; ".join(parts) if parts else "STRIPPED/NONE"


def _build_ai_compact_dataset(report: ForensicReport) -> str:
    """Build a super-token-optimized structured forensic dataset for AI consumption."""
    lines: List[str] = []
    b = report.binary_scan

    lines.append("# FORENSIC_AI_DATASET v1 (token-optimized)")
    lines.append("[PURPOSE]")
    lines.append(f"file={report.source_name}|cat={report.file_category}")
    lines.append(f"desc={report.purpose_summary}")

    lines.append("[WINDOWS_PC]")
    lines.append(f"os_fingerprint={report.windows_version_fingerprint}")
    lines.append(f"win11_method={report.windows_11_comparison}")
    lines.append(
        "disk_times="
        + f"c:{report.source_fs_timestamps.get('disk_created_utc','')}; "
        + f"m:{report.source_fs_timestamps.get('disk_modified_utc','')}; "
        + f"a:{report.source_fs_timestamps.get('disk_accessed_utc','')}"
    )
    lines.append(f"host={report.examiner_host_summary}")

    if report.cfbf_doc:
        h = report.cfbf_doc.header
        a = report.cfbf_doc.audit
        lines.append("[ANATOMY_CFBF]")
        lines.append(
            f"magic={h.magic_hex}|ver={h.major_version}.{h.minor_version}|order={h.byte_order}|"
            f"sec={h.sector_size}B|minisec={h.mini_sector_size}B|minicutoff={h.mini_stream_cutoff}B|"
            f"fat_secs={h.num_fat_sectors}|first_dir={h.first_dir_sector}|first_minifat={h.first_minifat_sector}({h.num_minifat_sectors})|"
            f"difat={h.num_difat_sectors}|clsid={h.clsid_hex}"
        )
        lines.append("dir_entries: idx|name|type|start_sec|sizeB|created|modified")
        for e in report.cfbf_doc.entries:
            lines.append(
                f"{e.index}|{e.name}|{e.obj_type_name}|{e.start_sector}|{e.stream_size}|{e.created_utc or '-'}|{e.modified_utc or '-'}"
            )
        if report.catalog:
            c = report.catalog
            lines.append(
                f"catalog: ver={c.version}|count={c.item_count}|box={c.thumb_width}x{c.thumb_height}|bytes={c.catalog_byte_size}|"
                f"trailing={c.trailing_bytes}|fn_pad_nonzero={sum(x.padding_nonzero_bytes for x in c.entries)}"
            )
        lines.append("[SECTORS_BOUNDARIES]")
        lines.append(
            f"fileB={a.file_size}|data_secs={a.total_data_sectors}|fat_alloc={a.fat_allocated_sectors}|"
            f"fat_free={a.fat_free_sectors}|fat_meta={a.fat_meta_sectors}|eoc={a.fat_endofchain_count}|"
            f"free_sec_nonzero={a.free_sectors_with_nonzero_bytes or 0}|"
            f"dir_slots={a.used_dir_slots}/{a.total_dir_slots}|dir_slack_nonzero={a.unused_dir_slots_with_nonzero_payload or 0}|"
            f"mini_secs={a.used_mini_sectors}/{a.total_mini_sectors}(free={a.free_mini_sectors},nz={a.free_mini_sectors_with_nonzero_bytes or 0})|"
            f"last_sec_tail_slackB={a.last_sector_trailing_slack_bytes}(nz={a.last_sector_trailing_nonzero_bytes})"
        )
        lines.append("stream_bounds: name|loc|logicalB|allocB|slackB|chain")
        for sb in a.stream_boundaries:
            lines.append(
                f"{sb['name']}|{sb['location']}|{sb['logical_size']}|{sb['allocated_size']}|{sb['slack_bytes']}|{sb['chain']}"
            )
    else:
        lines.append("[ANATOMY]")
        lines.append(f"container={report.file_category}|sizeB={b.file_size}")

    lines.append("[BINARY_SCAN]")
    sig_str = ",".join(f"{k}:{v}" for k, v in b.embedded_signatures.items()) or "none"
    lines.append(
        f"md5={b.md5}|sha256={b.sha256}|entropy={b.shannon_entropy}|sigs={sig_str}|"
        f"ascii_strs={b.total_ascii_strings}|utf16_strs={b.total_utf16_strings}"
    )
    if b.notable_strings:
        lines.append("notable_strs=" + "; ".join(b.notable_strings[:12]))
    else:
        lines.append("notable_strs=NONE (only JFIF/Huffman boilerplate and compressed image entropy)")

    # Deduplicate shared encoder profile to save tokens
    lines.append("[EXTRACTED_FILES]")
    if report.items:
        j0 = report.items[0].image_info
        same_jfif = all(it.image_info.jfif_info == j0.jfif_info for it in report.items)
        same_dqt = all(it.image_info.dqt0_prefix == j0.dqt0_prefix for it in report.items)
        no_exif_any = all(not it.image_info.has_exif for it in report.items)
        if same_jfif and same_dqt and no_exif_any:
            lines.append(
                f"shared_profile: jfif={j0.jfif_info}|sub={j0.subsampling}|dqt0={j0.dqt0_prefix}|"
                f"exif_gps_camera_shutter=STRIPPED_BY_WINDOWS (0 APP1/EXIF, 0 GPS, 0 COM)"
            )
        lines.append("id|orig_name|catalog_ts_utc|dim|streamB|imgB|hdr_off|eoi_trailB|md5|sha256_16|cam_exif_gps")
        for it in report.items:
            inf = it.image_info
            cam = "STRIPPED" if (no_exif_any and same_jfif) else _format_camera_summary(it)
            lines.append(
                f"{it.item_id}|{it.original_filename}|{it.catalog_timestamp_utc or '-'}|"
                f"{inf.width}x{inf.height}|{it.stream_size}|{inf.byte_size}|{it.image_offset_in_stream}|"
                f"{inf.trailing_bytes}|{inf.md5}|{inf.sha256[:16]}|{cam}"
            )
    else:
        lines.append("NONE")

    lines.append("[ANOMALIES]")
    for an in report.anomalies:
        lines.append(f"- {an}")

    return "\n".join(lines) + "\n"


def _build_pdf_prompt(report: ForensicReport, est_tokens: int) -> str:
    return f"""You are a Senior Digital Forensics Analyst. I have attached a token-optimized forensic dataset (`ai_forensic_data.txt`, ~{est_tokens} tokens) and the extracted thumbnail grid image (`ai_upscale_grid.png`) from `{report.source_name}`.

Using ONLY the verified facts in `ai_forensic_data.txt` and visual inspection of the attached image(s), generate a complete, structured, academic/court-ready **PDF Forensic Investigation Report** (create and provide the downloadable `.pdf` file).

Your PDF report MUST include these sections clearly:
1. **Executive Summary & Purpose of the File**: Explain what `{report.source_name}` is, how Windows creates it, and why it is critical forensic evidence even after original files are deleted.
2. **File Anatomy & Internal Structure**: Detail the container format (`CFBF/OLE2` or `CMMM`), sector/mini-sector geometry, `Catalog` header & entry layout, and thumbnail stream headers.
3. **CFBF Header & Root Entry Details**: Present a clean table of all CFBF header fields, Root Entry `FILETIME` modification timestamp, and Directory Entries.
4. **Extracted Files & Image Inventory**: Full table with Stream ID, Original Filename, Catalog Timestamp (UTC), Dimensions, Stream Size, Image Size, MD5, SHA-256 prefix, and visual description of each image from the attached grid.
5. **Camera Model, GPS, Shutter Speed & EXIF Analysis**: Explicitly report every EXIF/Camera/GPS/Shutter field found—or if `STRIPPED_BY_WINDOWS`, explain why Windows thumbnailers strip `APP1`/EXIF/GPS metadata and what encoder fingerprints (`JFIF`, `DPI`, `DQT`, `4:2:0`) remain.
6. **Windows Version & PC Provenance Indicators**: Explain what Windows version fingerprinted this artifact, contrast XP `Thumbs.db` with **Windows 11** (`thumbcache_*.db` CMMM + SQLite `Windows.db`), and distinguish source disk timestamps from the examiner workstation.
7. **Full Binary Scan**: Report file hashes, Shannon entropy, embedded magic signatures, ASCII/UTF-16 string scan results, and `Catalog` padding verification.
8. **Sectors & Stream Boundaries Audit**: Report FAT sector allocation, MiniStream mini-sector usage, unallocated/slack-space checks, directory slot slack, and exact stream boundaries.
9. **Timeline Reconstruction & Anomaly Analysis**: Explain all chronological gaps, camera vs. web-download naming patterns, seasonal/date mismatches, and overall container integrity.

Strict Accuracy Rule: Do NOT fabricate missing EXIF, camera models, or GPS coordinates. Clearly label any visual observations from low-resolution thumbnails appropriately."""


def _build_upscale_prompt(report: ForensicReport) -> str:
    return f"""You are a Digital Image Enhancement & Forensic Visualization Specialist.
I am uploading extracted low-resolution thumbnail image(s) from `{report.source_name}` (`ai_upscale_grid.png` or individual `images_png/*.png` files).

Please perform the following:
1. **Upscale & Clear Each Image**: Reduce JPEG `8x8` block artifacts, gently denoise, balance contrast/white balance, and upscale cleanly (`4x`) while preserving original geometry, colors, and proportions.
2. **Provide Downloadable Output**: Save the enhanced/upscaled image(s) cleanly labeled with their original ID and filename (`[1] DSC02196.JPG`, etc.).
3. **Visual Scene Description**: For each enhanced image, describe key visible details (people, clothing, vehicles/locomotives, landscapes, buildings, and any readable or partially legible signs).
4. **Forensic Integrity Disclaimer**: Clearly separate **observed pixel evidence** from **AI-reconstructed/sharpened detail**, and explicitly note that AI upscaling cannot serve as standalone proof for facial identification or unreadable text."""


def _build_human_markdown(report: ForensicReport, rel_img_map: Dict[str, str]) -> str:
    b = report.binary_scan
    out: List[str] = [
        f"# Digital Forensics Analysis Report: `{report.source_name}`",
        "",
        "## 1. What This File Is",
        f"- **Category:** {report.file_category}",
        f"- **Purpose:** {report.purpose_summary}",
        f"- **Source Path:** `{report.source_path}`",
        f"- **MD5:** `{b.md5}`",
        f"- **SHA-256:** `{b.sha256}`",
        f"- **File Size:** `{b.file_size:,}` bytes",
        "",
        "## 2. Windows Version & PC Data",
        f"- **Artifact OS Fingerprint:** {report.windows_version_fingerprint}",
        f"- **Windows 11 Comparison:** {report.windows_11_comparison}",
        f"- **Disk Timestamps (on current filesystem):** Created `{report.source_fs_timestamps['disk_created_utc']}` | Modified `{report.source_fs_timestamps['disk_modified_utc']}` | Accessed `{report.source_fs_timestamps['disk_accessed_utc']}`",
        f"- **Examiner Host:** {report.examiner_host_summary}",
        "",
    ]

    if report.cfbf_doc:
        h = report.cfbf_doc.header
        a = report.cfbf_doc.audit
        out.extend([
            "## 3. CFBF Header & Root Entry Anatomy",
            f"- **Magic:** `{h.magic_hex}` | **CFBF Version:** `{h.major_version}.{h.minor_version}` | **Byte Order:** `{h.byte_order}`",
            f"- **Sector Size:** `{h.sector_size}` bytes | **Mini-Sector Size:** `{h.mini_sector_size}` bytes | **Mini-Stream Cutoff:** `{h.mini_stream_cutoff}` bytes",
            f"- **FAT Sectors:** `{h.num_fat_sectors}` | **First Dir Sector:** `{h.first_dir_sector}` | **First MiniFAT Sector:** `{h.first_minifat_sector}` (`{h.num_minifat_sectors}` sectors) | **DIFAT Sectors:** `{h.num_difat_sectors}`",
            "",
            "| Index | Name | Type | Start Sector | Size (Bytes) | Created (UTC) | Modified (UTC) |",
            "| :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
        ])
        for e in report.cfbf_doc.entries:
            out.append(
                f"| {e.index} | `{e.name}` | {e.obj_type_name} | {e.start_sector} | {e.stream_size} | {e.created_utc or '-'} | {e.modified_utc or '-'} |"
            )
        out.append("")
        if report.catalog:
            c = report.catalog
            out.extend([
                "### `Catalog` Stream Structure",
                f"- **Catalog Version:** `{c.version}` | **Item Count:** `{c.item_count}` | **Thumbnail Box:** `{c.thumb_width}×{c.thumb_height}` | **Total Size:** `{c.catalog_byte_size}` bytes | **Trailing Bytes:** `{c.trailing_bytes}`",
                "",
            ])

        out.extend([
            "## 4. Sectors & Stream Boundaries Audit",
            f"- **Total 512B Data Sectors:** `{a.total_data_sectors}` (Allocated: `{a.fat_allocated_sectors}`, Meta FAT/DIFAT: `{a.fat_meta_sectors}`, Free: `{a.fat_free_sectors}`, End-of-Chain markers: `{a.fat_endofchain_count}`)",
            f"- **Unallocated FAT Sectors with Non-Zero Bytes:** `{a.free_sectors_with_nonzero_bytes or 'None (0)'}`",
            f"- **Directory Slots:** `{a.used_dir_slots}/{a.total_dir_slots}` used | **Unused Slots with Non-Zero Payload:** `{a.unused_dir_slots_with_nonzero_payload or 'None (0)'}`",
            f"- **MiniStream Mini-Sectors (64B):** `{a.used_mini_sectors}/{a.total_mini_sectors}` used (`{a.free_mini_sectors}` free, non-zero free: `{a.free_mini_sectors_with_nonzero_bytes or 'None (0)'}`)",
            f"- **Final Sector Tail Slack:** `{a.last_sector_trailing_slack_bytes}` bytes (`{a.last_sector_trailing_nonzero_bytes}` non-zero)",
            "",
            "| Stream | Location | Logical Size | Allocated Size | Slack Bytes | Sector/Mini Chain |",
            "| :--- | :--- | :--- | :--- | :--- | :--- |",
        ])
        for sb in a.stream_boundaries:
            out.append(
                f"| `{sb['name']}` | {sb['location']} | {sb['logical_size']} B | {sb['allocated_size']} B | {sb['slack_bytes']} B | `{sb['chain']}` |"
            )
        out.append("")

    out.extend([
        "## 5. Full Binary Scan",
        f"- **Shannon Entropy:** `{b.shannon_entropy}` bits/byte",
        f"- **Embedded Magic Signatures:** `{b.embedded_signatures}`",
        f"- **ASCII Strings (>=6 chars):** `{b.total_ascii_strings}` | **UTF-16LE Strings (>=5 chars):** `{b.total_utf16_strings}`",
        "- **Notable Filtered Strings:** " + (", ".join(f"`{s}`" for s in b.notable_strings) if b.notable_strings else "None (only standard JFIF/Huffman tables and compressed scan entropy)"),
        "",
        "## 6. Extracted Photos & Camera / EXIF / GPS / Shutter Data",
        "| ID | Original Name | Catalog Timestamp (UTC) | Dimensions | Size (B) | MD5 | Trailing | JFIF / Encoder | Camera / EXIF / GPS / Shutter |",
        "| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
    ])
    for it in report.items:
        inf = it.image_info
        out.append(
            f"| {it.item_id} | `{it.original_filename}` | {it.catalog_timestamp_utc or '-'} | "
            f"{inf.width}×{inf.height} | {inf.byte_size} | `{inf.md5}` | {inf.trailing_bytes} B | "
            f"`{inf.jfif_info or inf.format_name}` | `{_format_camera_summary(it)}` |"
        )
    out.extend(["", "## 7. Timeline & Forensic Anomalies"])
    for an in report.anomalies:
        out.append(f"- {an}")
    out.append("")
    return "\n".join(out)


def _build_human_html(report: ForensicReport, rel_img_map: Dict[str, str]) -> str:
    b = report.binary_scan
    cards = []
    for it in report.items:
        inf = it.image_info
        rel = html.escape(rel_img_map.get(it.item_id, ""))
        cards.append(
            f"<div class='card'>"
            f"<img src='{rel}' alt='{html.escape(it.original_filename)}'/>"
            f"<div class='meta'><b>[{html.escape(it.item_id)}] {html.escape(it.original_filename)}</b><br>"
            f"Timestamp: {html.escape(it.catalog_timestamp_utc or '-')}<br>"
            f"Dims: {inf.width}x{inf.height} | Size: {inf.byte_size} B | Trail: {inf.trailing_bytes} B<br>"
            f"MD5: <code>{inf.md5}</code><br>"
            f"Camera/EXIF/GPS: {html.escape(_format_camera_summary(it))}</div></div>"
        )

    anomalies_html = "".join(f"<li>{html.escape(a)}</li>" for a in report.anomalies)
    cfbf_block = ""
    if report.cfbf_doc:
        h = report.cfbf_doc.header
        a = report.cfbf_doc.audit
        dir_rows = "".join(
            f"<tr><td>{e.index}</td><td><code>{html.escape(e.name)}</code></td><td>{html.escape(e.obj_type_name)}</td>"
            f"<td>{e.start_sector}</td><td>{e.stream_size}</td><td>{html.escape(e.modified_utc or '-')}</td></tr>"
            for e in report.cfbf_doc.entries
        )
        cfbf_block = f"""
        <h2>CFBF / OLE2 &amp; Sector Boundary Audit</h2>
        <p><b>Magic:</b> <code>{h.magic_hex}</code> | <b>Version:</b> {h.major_version}.{h.minor_version} |
        <b>Sector/Mini:</b> {h.sector_size}B / {h.mini_sector_size}B | <b>MiniCutoff:</b> {h.mini_stream_cutoff}B</p>
        <p><b>Sectors:</b> {a.total_data_sectors} total (Free: {a.fat_free_sectors}, Free NonZero: {len(a.free_sectors_with_nonzero_bytes)}) |
        <b>MiniSectors:</b> {a.used_mini_sectors}/{a.total_mini_sectors} |
        <b>Tail Slack NonZero:</b> {a.last_sector_trailing_nonzero_bytes} B</p>
        <table><tr><th>Idx</th><th>Name</th><th>Type</th><th>StartSec</th><th>Size</th><th>Modified UTC</th></tr>{dir_rows}</table>
        """

    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<title>Forensic Report - {html.escape(report.source_name)}</title>
<style>
body{{font-family:Segoe UI,Arial,sans-serif;max-width:1100px;margin:28px auto;padding:0 18px;color:#1e293b;background:#f8fafc}}
h1,h2{{color:#0f172a;border-bottom:1px solid #cbd5e1;padding-bottom:6px}}
.box{{background:#fff;border:1px solid #e2e8f0;border-radius:8px;padding:14px 18px;margin-bottom:16px}}
.grid{{display:grid;grid-template-columns:repeat(auto-fill,minmax(290px,1fr));gap:14px}}
.card{{background:#fff;border:1px solid #cbd5e1;border-radius:8px;padding:10px;display:flex;gap:12px;align-items:center}}
.card img{{width:96px;height:96px;object-fit:contain;background:#0f172a10;border-radius:4px}}
.meta{{font-size:12px;line-height:1.45;word-break:break-all}}
table{{width:100%;border-collapse:collapse;background:#fff;font-size:13px;margin-top:8px}}
th,td{{border:1px solid #cbd5e1;padding:6px 8px;text-align:left}} th{{background:#e2e8f0}}
code{{background:#f1f5f9;padding:1px 4px;border-radius:3px}}
</style></head><body>
<h1>Digital Forensics Report: <code>{html.escape(report.source_name)}</code></h1>
<div class="box">
<p><b>Category:</b> {html.escape(report.file_category)}</p>
<p><b>Purpose:</b> {html.escape(report.purpose_summary)}</p>
<p><b>Size:</b> {b.file_size:,} bytes | <b>MD5:</b> <code>{b.md5}</code> | <b>SHA-256:</b> <code>{b.sha256}</code> | <b>Entropy:</b> {b.shannon_entropy}</p>
<p><b>Windows Fingerprint:</b> {html.escape(report.windows_version_fingerprint)}</p>
<p><b>Windows 11 Comparison:</b> {html.escape(report.windows_11_comparison)}</p>
</div>
<div class="box">{cfbf_block}
<h2>Full Binary Scan</h2>
<p><b>Signatures:</b> <code>{html.escape(str(b.embedded_signatures))}</code></p>
<p><b>Strings:</b> ASCII={b.total_ascii_strings}, UTF-16LE={b.total_utf16_strings}</p>
<h2>Forensic Anomalies &amp; Timeline</h2><ul>{anomalies_html}</ul>
</div>
<h2>Recovered Images ({len(report.items)})</h2>
<div class="grid">{''.join(cards)}</div>
</body></html>"""


def _build_ai_combined_html(
    report: ForensicReport,
    ai_data_text: str,
    pdf_prompt: str,
    upscale_prompt: str,
    png_paths: Dict[str, str],
) -> str:
    """Build a single self-contained HTML bundle combining AI instructions, compact data, and base64 images."""
    img_blocks: List[str] = []
    for it in report.items:
        p = png_paths.get(it.item_id)
        if not p or not os.path.isfile(p):
            continue
        with open(p, "rb") as f:
            b64 = base64.b64encode(f.read()).decode("ascii")
        inf = it.image_info
        img_blocks.append(
            f"<figure class='img-card' data-id='{html.escape(it.item_id)}' "
            f"data-filename='{html.escape(it.original_filename)}' "
            f"data-timestamp='{html.escape(it.catalog_timestamp_utc or '-')}' "
            f"data-md5='{inf.md5}'>"
            f"<img src='data:image/png;base64,{b64}' alt='[{html.escape(it.item_id)}] {html.escape(it.original_filename)}' />"
            f"<figcaption><b>[{html.escape(it.item_id)}] {html.escape(it.original_filename)}</b><br>"
            f"TS: {html.escape(it.catalog_timestamp_utc or '-')} | {inf.width}x{inf.height} | "
            f"{inf.byte_size} B | MD5: <code>{inf.md5}</code></figcaption></figure>"
        )

    combined_instructions = f"""=== MASTER AI INSTRUCTIONS (SINGLE-FILE WORKFLOW) ===
You have been given this self-contained HTML forensic dossier (`ai_combined_bundle.html`) extracted from `{report.source_name}`.
It contains THREE complete sections below:
  1. THESE AI INSTRUCTIONS (PDF Report + Image Upscaling rules)
  2. THE TOKEN-OPTIMIZED FORENSIC DATASET (`#forensic-dataset`)
  3. ALL RECOVERED IMAGES AS EMBEDDED BASE64 PNGs (`#embedded-images`)

REQUIRED AI OUTPUT:
1. Extract/decode each embedded base64 `<figure class="img-card">` PNG from `#embedded-images`, upscale & clarify them (4x, deblock JPEG artifacts, denoise, balance contrast) WITHOUT fabricating unseen text/facial identity.
2. Using ONLY verified facts in `#forensic-dataset` plus visual observations of the upscaled images, generate and provide a downloadable **PDF Forensic Investigation Report** containing:
   - Purpose & forensic significance of `{report.source_name}`
   - Full file anatomy (container, directory, Catalog, stream headers)
   - CFBF Header & Root Entry details
   - Complete file inventory table (ID, Original Name, Catalog Timestamp UTC, Dimensions, Size, MD5, SHA-256)
   - Embedded **upscaled images** paired with their metadata and scene descriptions (plus forensic AI-enhancement disclaimer)
   - Camera Model, GPS, Shutter Speed & EXIF findings (explicitly note `STRIPPED_BY_WINDOWS` if stripped, plus JFIF/DPI/DQT fingerprints)
   - Windows Version & PC indicators (including XP `Thumbs.db` vs Windows 11 `thumbcache_*.db` + SQLite `Windows.db` comparison)
   - Full Binary Scan (MD5/SHA-256, entropy, signatures, string scan)
   - Sectors & Stream Boundaries audit (FAT/MiniFAT/slack checks)
   - Timeline reconstruction & forensic anomaly analysis

--- PDF REPORT PROMPT REFERENCE ---
{pdf_prompt}

--- IMAGE UPSCALE PROMPT REFERENCE ---
{upscale_prompt}
"""

    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<title>AI Combined Forensic Bundle - {html.escape(report.source_name)}</title>
<style>
body{{font-family:Segoe UI,Arial,sans-serif;max-width:1100px;margin:24px auto;padding:0 16px;color:#0f172a;background:#f8fafc}}
h1,h2,h3{{color:#0f172a;border-bottom:1px solid #cbd5e1;padding-bottom:5px}}
section{{background:#fff;border:1px solid #cbd5e1;border-radius:8px;padding:14px 18px;margin-bottom:18px}}
pre{{background:#0f172a;color:#e2e8f0;padding:12px;border-radius:6px;overflow-x:auto;font-size:12px;line-height:1.45;white-space:pre-wrap}}
.gallery{{display:grid;grid-template-columns:repeat(auto-fill,minmax(240px,1fr));gap:12px}}
.img-card{{margin:0;border:1px solid #cbd5e1;border-radius:6px;padding:10px;background:#f8fafc;text-align:center}}
.img-card img{{width:144px;height:144px;object-fit:contain;image-rendering:auto;border-radius:4px;background:#fff}}
figcaption{{font-size:11.5px;margin-top:8px;line-height:1.4;word-break:break-all;text-align:left}}
</style></head><body>
<h1>AI-Ready Combined Forensic Bundle: <code>{html.escape(report.source_name)}</code></h1>
<section id="ai-instructions">
<h2>1. AI Instructions (PDF Generation + Image Upscaling)</h2>
<pre>{html.escape(combined_instructions)}</pre>
</section>
<section id="forensic-dataset">
<h2>2. Token-Optimized Forensic Dataset</h2>
<pre>{html.escape(ai_data_text)}</pre>
</section>
<section id="embedded-images">
<h2>3. Embedded Images ({len(img_blocks)} Lossless PNGs)</h2>
<div class="gallery">{''.join(img_blocks)}</div>
</section>
</body></html>"""


def export_forensic_package(
    report: ForensicReport,
    output_root: str,
    direct_output_dir: bool = False,
) -> ExportResult:
    """Write human reports, extracted images, token-optimized AI bundle, and combined AI HTML."""
    base_name = _safe_filename(os.path.splitext(report.source_name)[0] or "artifact")
    out_dir = (
        os.path.abspath(output_root)
        if direct_output_dir
        else os.path.abspath(os.path.join(output_root, f"{base_name}_forensics"))
    )
    raw_dir = os.path.join(out_dir, "images_raw")
    png_dir = os.path.join(out_dir, "images_png")
    ai_dir = os.path.join(out_dir, "ai_package")

    for d in (out_dir, raw_dir, png_dir, ai_dir):
        os.makedirs(d, exist_ok=True)

    rel_img_map: Dict[str, str] = {}
    png_paths: Dict[str, str] = {}
    for it in report.items:
        ext = (it.image_info.format_name or "jpg").lower()
        if ext == "jpeg":
            ext = "jpg"
        stem = _safe_filename(f"{it.item_id}_{os.path.splitext(it.original_filename)[0]}")
        raw_path = os.path.join(raw_dir, f"{stem}.{ext}")
        with open(raw_path, "wb") as f:
            f.write(it.raw_image_bytes)
        rel_img_map[it.item_id] = f"images_raw/{stem}.{ext}"

        png_path = os.path.join(png_dir, f"{stem}.png")
        try:
            with Image.open(io.BytesIO(it.raw_image_bytes)) as img:
                img.convert("RGB").save(png_path, "PNG", optimize=True)
            png_paths[it.item_id] = png_path
        except Exception:
            pass

    contact_sheet_path = os.path.join(out_dir, "contact_sheet.png")
    _build_grid_image(report.items, contact_sheet_path, scale=3, for_ai_upscale=False)

    ai_grid_path = os.path.join(ai_dir, "ai_upscale_grid.png")
    _build_grid_image(report.items, ai_grid_path, scale=3, for_ai_upscale=True)

    ai_data_text = _build_ai_compact_dataset(report)
    ai_data_path = os.path.join(ai_dir, "ai_forensic_data.txt")
    with open(ai_data_path, "w", encoding="utf-8") as f:
        f.write(ai_data_text)

    est_tokens = max(1, round(len(ai_data_text) / 4))
    pdf_prompt = _build_pdf_prompt(report, est_tokens)
    upscale_prompt = _build_upscale_prompt(report)

    ai_prompt_pdf_path = os.path.join(ai_dir, "AI_PROMPT_PDF_REPORT.txt")
    with open(ai_prompt_pdf_path, "w", encoding="utf-8") as f:
        f.write(pdf_prompt)

    ai_prompt_upscale_path = os.path.join(ai_dir, "AI_PROMPT_UPSCALE.txt")
    with open(ai_prompt_upscale_path, "w", encoding="utf-8") as f:
        f.write(upscale_prompt)

    ai_combined_html_path = os.path.join(ai_dir, "ai_combined_bundle.html")
    combined_html = _build_ai_combined_html(
        report, ai_data_text, pdf_prompt, upscale_prompt, png_paths
    )
    with open(ai_combined_html_path, "w", encoding="utf-8") as f:
        f.write(combined_html)

    human_md_path = os.path.join(out_dir, "report_human.md")
    with open(human_md_path, "w", encoding="utf-8") as f:
        f.write(_build_human_markdown(report, rel_img_map))

    human_html_path = os.path.join(out_dir, "report_human.html")
    with open(human_html_path, "w", encoding="utf-8") as f:
        f.write(_build_human_html(report, rel_img_map))

    return ExportResult(
        output_dir=out_dir,
        raw_images_dir=raw_dir,
        png_images_dir=png_dir,
        contact_sheet_path=contact_sheet_path,
        human_md_path=human_md_path,
        human_html_path=human_html_path,
        ai_data_path=ai_data_path,
        ai_upscale_grid_path=ai_grid_path,
        ai_prompt_pdf_path=ai_prompt_pdf_path,
        ai_prompt_upscale_path=ai_prompt_upscale_path,
        ai_combined_html_path=ai_combined_html_path,
        ai_data_chars=len(ai_data_text),
        ai_data_est_tokens=est_tokens,
        ai_pdf_prompt_text=pdf_prompt,
        ai_upscale_prompt_text=upscale_prompt,
    )
