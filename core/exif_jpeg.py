"""Byte-level JPEG/PNG/BMP inspector and EXIF (Camera, GPS, Shutter) extractor."""

from __future__ import annotations

import hashlib
import io
import struct
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from PIL import ExifTags, Image


@dataclass
class ImageForensicInfo:
    """Extracted technical and metadata profile for a recovered image."""

    format_name: str
    width: int
    height: int
    byte_size: int
    md5: str
    sha256: str
    jfif_info: Optional[str] = None
    subsampling: Optional[str] = None
    dqt0_prefix: Optional[str] = None
    markers: List[str] = field(default_factory=list)
    eoi_offset: Optional[int] = None
    trailing_bytes: int = 0
    has_exif: bool = False
    has_xmp: bool = False
    has_iptc: bool = False
    comments: List[str] = field(default_factory=list)
    camera_make: Optional[str] = None
    camera_model: Optional[str] = None
    software: Optional[str] = None
    datetime_original: Optional[str] = None
    shutter_speed: Optional[str] = None
    aperture: Optional[str] = None
    iso: Optional[str] = None
    focal_length: Optional[str] = None
    gps_coords: Optional[str] = None
    extra_exif: Dict[str, str] = field(default_factory=dict)


def _rational_to_float(val: Any) -> Optional[float]:
    try:
        if hasattr(val, "numerator") and hasattr(val, "denominator"):
            return float(val.numerator) / float(val.denominator) if val.denominator else None
        if isinstance(val, tuple) and len(val) == 2:
            return float(val[0]) / float(val[1]) if val[1] else None
        return float(val)
    except (TypeError, ValueError, ZeroDivisionError):
        return None


def _dms_to_decimal(dms: Any, ref: Optional[str]) -> Optional[float]:
    if not isinstance(dms, (list, tuple)) or len(dms) != 3:
        return None
    d = _rational_to_float(dms[0])
    m = _rational_to_float(dms[1])
    s = _rational_to_float(dms[2])
    if d is None or m is None or s is None:
        return None
    dec = d + (m / 60.0) + (s / 3600.0)
    if ref in ("S", "W"):
        dec = -dec
    return round(dec, 6)


def _parse_jpeg_internals(data: bytes) -> Dict[str, Any]:
    """Walk JPEG marker segments from SOI (FFD8) to SOS/EOI without decoding entropy."""
    info: Dict[str, Any] = {
        "jfif": None,
        "subsampling": None,
        "dqt0": None,
        "markers": [],
        "eoi_offset": None,
        "trailing": 0,
        "has_exif": False,
        "has_xmp": False,
        "has_iptc": False,
        "comments": [],
    }
    if len(data) < 4 or data[:2] != b"\xFF\xD8":
        return info

    pos = 2
    n = len(data)
    while pos < n - 1:
        if data[pos] != 0xFF:
            pos += 1
            continue
        while pos < n and data[pos] == 0xFF:
            pos += 1
        if pos >= n:
            break
        marker = data[pos]
        pos += 1
        if marker == 0x00 or (0xD0 <= marker <= 0xD7):
            continue
        if marker == 0xD9:
            info["markers"].append("EOI")
            info["eoi_offset"] = pos - 2
            info["trailing"] = n - pos
            break
        if marker == 0xDA:
            info["markers"].append("SOS")
            # Locate last FFD9 EOI in payload
            eoi = data.rfind(b"\xFF\xD9", pos)
            if eoi != -1:
                info["markers"].append("EOI")
                info["eoi_offset"] = eoi
                info["trailing"] = n - (eoi + 2)
            break

        if pos + 2 > n:
            break
        seg_len = struct.unpack_from(">H", data, pos)[0]
        seg_data = data[pos + 2 : pos + seg_len]
        info["markers"].append(f"0x{marker:02X}({seg_len})")

        if marker == 0xE0 and seg_data.startswith(b"JFIF\x00") and len(seg_data) >= 14:
            vmaj, vmin, units, xden, yden, xt, yt = struct.unpack_from(">BBBHHBB", seg_data, 5)
            unit_lbl = {0: "aspect", 1: "DPI", 2: "DPCM"}.get(units, f"u{units}")
            info["jfif"] = f"JFIF {vmaj}.{vmin:02d} {xden}x{yden} {unit_lbl} subthumb={xt}x{yt}"
        elif marker == 0xE1:
            if seg_data.startswith(b"Exif\x00\x00"):
                info["has_exif"] = True
            elif b"http://ns.adobe.com/xap/1.0/" in seg_data[:64]:
                info["has_xmp"] = True
        elif marker == 0xED:
            info["has_iptc"] = True
        elif marker == 0xFE:
            txt = seg_data.decode("utf-8", errors="replace").strip("\x00\r\n ")
            if txt:
                info["comments"].append(txt)
        elif marker == 0xDB and info["dqt0"] is None and len(seg_data) >= 9:
            # First 8 bytes of quantization table 0 (skip 1-byte Pq/Tq)
            info["dqt0"] = ",".join(f"{b:02X}" for b in seg_data[1:9])
        elif marker in (0xC0, 0xC2) and len(seg_data) >= 6:
            prec = seg_data[0]
            nc = seg_data[5]
            samp = []
            for ci in range(nc):
                off = 6 + ci * 3
                if off + 1 < len(seg_data):
                    samp.append(f"{seg_data[off + 1]:02X}")
            info["subsampling"] = f"{prec}bit comp={nc} ({','.join(samp)})"

        pos += seg_len

    return info


def inspect_image_bytes(data: bytes, hint_ext: str = "") -> ImageForensicInfo:
    """Extract format, hashes, JPEG markers, and EXIF/Camera/GPS/Shutter fields."""
    md5 = hashlib.md5(data).hexdigest()
    sha256 = hashlib.sha256(data).hexdigest()

    width, height = 0, 0
    fmt = hint_ext.upper().lstrip(".") or "UNKNOWN"
    exif_fields: Dict[str, Any] = {}
    gps_fields: Dict[str, Any] = {}
    png_comments: List[str] = []

    try:
        with Image.open(io.BytesIO(data)) as img:
            width, height = img.size
            fmt = img.format or fmt
            if hasattr(img, "info"):
                for k, v in img.info.items():
                    if isinstance(v, str) and k.lower() in ("comment", "description", "software", "author"):
                        png_comments.append(f"{k}={v}")
            exif_obj = img.getexif()
            if exif_obj:
                for tag_id, val in exif_obj.items():
                    tag_name = ExifTags.TAGS.get(tag_id, str(tag_id))
                    exif_fields[tag_name] = val
                # Sub-IFDs (ExifOffset = 0x8769, GPSInfo = 0x8825)
                try:
                    exif_ifd = exif_obj.get_ifd(0x8769)
                    for tag_id, val in exif_ifd.items():
                        tag_name = ExifTags.TAGS.get(tag_id, str(tag_id))
                        exif_fields[tag_name] = val
                except Exception:
                    pass
                try:
                    gps_ifd = exif_obj.get_ifd(0x8825)
                    for tag_id, val in gps_ifd.items():
                        tag_name = ExifTags.GPSTAGS.get(tag_id, str(tag_id))
                        gps_fields[tag_name] = val
                except Exception:
                    pass
    except Exception:
        pass

    jinfo = _parse_jpeg_internals(data) if data[:2] == b"\xFF\xD8" else {}
    has_exif = bool(jinfo.get("has_exif")) or bool(exif_fields)

    # Check PNG IEND trailing bytes
    eoi_off = jinfo.get("eoi_offset")
    trailing = int(jinfo.get("trailing", 0))
    if data[:8] == b"\x89PNG\r\n\x1a\n":
        iend = data.find(b"IEND")
        if iend != -1 and iend + 8 <= len(data):
            eoi_off = iend + 8
            trailing = len(data) - (iend + 8)

    # Camera / Shutter / GPS formatting
    make = str(exif_fields.get("Make")).strip("\x00 ") if exif_fields.get("Make") else None
    model = str(exif_fields.get("Model")).strip("\x00 ") if exif_fields.get("Model") else None
    software = str(exif_fields.get("Software")).strip("\x00 ") if exif_fields.get("Software") else None
    dt_orig = (
        str(exif_fields.get("DateTimeOriginal") or exif_fields.get("DateTimeDigitized") or exif_fields.get("DateTime"))
        .strip("\x00 ")
        if (exif_fields.get("DateTimeOriginal") or exif_fields.get("DateTimeDigitized") or exif_fields.get("DateTime"))
        else None
    )

    shutter = None
    if "ExposureTime" in exif_fields:
        et = _rational_to_float(exif_fields["ExposureTime"])
        if et and et > 0:
            shutter = f"1/{round(1 / et)}s ({et:.5f}s)" if et < 1 else f"{et:.3f}s"

    aperture = None
    if "FNumber" in exif_fields:
        fn = _rational_to_float(exif_fields["FNumber"])
        if fn:
            aperture = f"f/{fn:.1f}"

    iso = None
    iso_raw = exif_fields.get("ISOSpeedRatings") or exif_fields.get("PhotographicSensitivity")
    if iso_raw is not None:
        iso = str(iso_raw)

    focal = None
    if "FocalLength" in exif_fields:
        fl = _rational_to_float(exif_fields["FocalLength"])
        if fl:
            focal = f"{fl:.1f}mm"

    gps_coords = None
    if "GPSLatitude" in gps_fields and "GPSLongitude" in gps_fields:
        lat = _dms_to_decimal(gps_fields["GPSLatitude"], gps_fields.get("GPSLatitudeRef"))
        lon = _dms_to_decimal(gps_fields["GPSLongitude"], gps_fields.get("GPSLongitudeRef"))
        if lat is not None and lon is not None:
            alt_str = ""
            if "GPSAltitude" in gps_fields:
                alt = _rational_to_float(gps_fields["GPSAltitude"])
                if alt is not None:
                    alt_str = f", alt={alt:.1f}m"
            gps_coords = f"{lat}, {lon}{alt_str}"

    extra_exif: Dict[str, str] = {}
    for k in ("LensModel", "BodySerialNumber", "Orientation", "Flash", "WhiteBalance", "Artist", "Copyright"):
        if k in exif_fields:
            extra_exif[k] = str(exif_fields[k]).strip("\x00 ")

    comments = list(jinfo.get("comments", [])) + png_comments

    return ImageForensicInfo(
        format_name=fmt,
        width=width,
        height=height,
        byte_size=len(data),
        md5=md5,
        sha256=sha256,
        jfif_info=jinfo.get("jfif"),
        subsampling=jinfo.get("subsampling"),
        dqt0_prefix=jinfo.get("dqt0"),
        markers=list(jinfo.get("markers", [])),
        eoi_offset=eoi_off,
        trailing_bytes=trailing,
        has_exif=has_exif,
        has_xmp=bool(jinfo.get("has_xmp")),
        has_iptc=bool(jinfo.get("has_iptc")),
        comments=comments,
        camera_make=make,
        camera_model=model,
        software=software,
        datetime_original=dt_orig,
        shutter_speed=shutter,
        aperture=aperture,
        iso=iso,
        focal_length=focal,
        gps_coords=gps_coords,
        extra_exif=extra_exif,
    )
