"""Automated tests for CFBF, Catalog, EXIF/JPEG, and token-optimized AI export."""

from __future__ import annotations

import io
import os
import tempfile
import unittest

from PIL import Image

from core.exporters import export_forensic_package, get_default_desktop_output_dir
from core.thumbs_analyzer import analyze_file

SAMPLE_THUMBS_DB = (
    r"C:\Users\Janith Thilanka\.gemini\antigravity\brain\bb403036-ef76-4647-8f53-e39a1f17ee06"
    r"\.user_uploaded\media_1796621497733_76ef4b96.db"
)


class TestForensicExtractor(unittest.TestCase):
    def test_real_thumbs_db_analysis_and_export(self) -> None:
        if not os.path.isfile(SAMPLE_THUMBS_DB):
            self.skipTest("Uploaded Thumbs.db sample not present.")

        report = analyze_file(SAMPLE_THUMBS_DB)
        self.assertEqual(report.binary_scan.file_size, 35328)
        self.assertEqual(report.binary_scan.md5, "266ccc93778e803b4f3e3d48fa646c2f")
        self.assertIsNotNone(report.cfbf_doc)
        self.assertIsNotNone(report.catalog)
        self.assertEqual(report.catalog.version, 7)
        self.assertEqual(report.catalog.item_count, 9)
        self.assertEqual(len(report.items), 9)
        self.assertEqual(report.items[0].original_filename, "DSC02196.JPG")
        self.assertEqual(report.items[0].image_info.md5, "28d021c3c867a7eeecf0aa1e82a7ac4a")

        # Verify clean sector audit
        audit = report.cfbf_doc.audit
        self.assertEqual(audit.total_data_sectors, 68)
        self.assertEqual(audit.fat_free_sectors, 0)
        self.assertEqual(audit.free_sectors_with_nonzero_bytes, [])
        self.assertEqual(audit.unused_dir_slots_with_nonzero_payload, [])
        self.assertEqual(audit.last_sector_trailing_nonzero_bytes, 0)

        with tempfile.TemporaryDirectory() as tmp:
            exp = export_forensic_package(report, tmp)
            self.assertTrue(os.path.isfile(exp.ai_data_path))
            self.assertTrue(os.path.isfile(exp.ai_upscale_grid_path))
            self.assertTrue(os.path.isfile(exp.contact_sheet_path))
            self.assertTrue(os.path.isfile(exp.human_html_path))
            self.assertTrue(os.path.isfile(exp.human_md_path))
            self.assertTrue(os.path.isfile(exp.ai_prompt_pdf_path))
            self.assertTrue(os.path.isfile(exp.ai_prompt_upscale_path))
            self.assertTrue(os.path.isfile(exp.ai_combined_html_path))

            with open(exp.ai_combined_html_path, "r", encoding="utf-8") as f:
                combined_html = f.read()
            self.assertIn("MASTER AI INSTRUCTIONS", combined_html)
            self.assertIn("FORENSIC_AI_DATASET", combined_html)
            self.assertIn("data:image/png;base64,", combined_html)
            self.assertIn("DSC02196.JPG", combined_html)

            # Ensure AI dataset is super token-efficient (< 1500 tokens)
            self.assertLess(exp.ai_data_est_tokens, 1500)

            # Verify default Desktop timestamped path naming
            default_dir = get_default_desktop_output_dir("ThumbsForensics")
            self.assertIn("ThumbsForensics_", os.path.basename(default_dir))

    def test_standalone_jpeg_with_exif_extraction(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            jpg_path = os.path.join(tmp, "camera_test.jpg")
            img = Image.new("RGB", (64, 48), (10, 120, 200))
            exif = img.getexif()
            exif[0x010F] = "TestCam"       # Make
            exif[0x0110] = "Model-X1"      # Model
            exif[0x9003] = "2024:06:15 12:30:00"  # DateTimeOriginal
            img.save(jpg_path, "JPEG", exif=exif.tobytes())

            report = analyze_file(jpg_path)
            self.assertEqual(len(report.items), 1)
            info = report.items[0].image_info
            self.assertTrue(info.has_exif)
            self.assertEqual(info.camera_make, "TestCam")
            self.assertEqual(info.camera_model, "Model-X1")


if __name__ == "__main__":
    unittest.main()
