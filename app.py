"""Forensic Thumbs.db / Thumbcache / Image Extractor & AI-Package Generator.

Run without arguments for the desktop GUI, or pass `--cli <file>` for headless execution.
"""

from __future__ import annotations

import argparse
import io
import os
import subprocess
import sys
from typing import List, Optional

from PIL import Image

from core.exporters import (
    ExportResult,
    export_forensic_package,
    get_default_desktop_output_dir,
)
from core.thumbs_analyzer import ForensicReport, analyze_file


def _open_path_in_os(path: str) -> None:
    if sys.platform.startswith("win"):
        os.startfile(path)  # type: ignore[attr-defined]
    elif sys.platform == "darwin":
        subprocess.Popen(["open", path])
    else:
        subprocess.Popen(["xdg-open", path])


def run_cli(file_path: str, out_dir: Optional[str]) -> int:
    """Execute analysis and export headlessly and print concise summary."""
    use_direct = out_dir is None
    target_out = out_dir or get_default_desktop_output_dir("ThumbsForensics")
    report = analyze_file(file_path)
    res = export_forensic_package(report, target_out, direct_output_dir=use_direct)

    print(f"Analyzed: {report.source_name} ({report.file_category})")
    print(f"File Size: {report.binary_scan.file_size} bytes | MD5: {report.binary_scan.md5}")
    print(f"Recovered Images: {len(report.items)}")
    print(f"Output Folder:       {res.output_dir}")
    print(f"AI Dataset:          {res.ai_data_path} ({res.ai_data_chars} chars, ~{res.ai_data_est_tokens} tokens)")
    print(f"AI Upscale Grid:     {res.ai_upscale_grid_path}")
    print(f"AI Combined HTML:    {res.ai_combined_html_path}")
    print(f"Human Report (HTML): {res.human_html_path}")
    print(f"Human Report (MD):   {res.human_md_path}")
    print(f"Prompts saved in:    {os.path.dirname(res.ai_prompt_pdf_path)}")
    return 0


def launch_gui() -> None:
    """Launch the CustomTkinter desktop forensic extractor UI."""
    import customtkinter as ctk
    from tkinter import filedialog, messagebox

    ctk.set_appearance_mode("dark")
    ctk.set_default_color_theme("blue")

    class ForensicApp(ctk.CTk):
        def __init__(self) -> None:
            super().__init__()
            self.title("CyberForensics Thumbs.db & Image Extractor (AI-Optimized)")
            self.geometry("1160x780")
            self.minsize(980, 660)

            self.selected_file: Optional[str] = None
            self.custom_out_dir: Optional[str] = None
            self.last_report: Optional[ForensicReport] = None
            self.last_export: Optional[ExportResult] = None
            self._tk_image_refs: List[object] = []

            self._build_ui()

        def _build_ui(self) -> None:
            # Top controls frame (clear 3-step workflow)
            top = ctk.CTkFrame(self)
            top.pack(fill="x", padx=14, pady=(12, 6))
            top.grid_columnconfigure(1, weight=1)

            self.btn_browse = ctk.CTkButton(top, text="1. Select File", width=165, command=self._browse_file)
            self.btn_browse.grid(row=0, column=0, padx=(10, 8), pady=(10, 4), sticky="w")

            self.lbl_file = ctk.CTkLabel(
                top,
                text="No file selected (supports Thumbs.db, thumbcache_*.db, JPG/PNG/BMP)",
                anchor="w",
            )
            self.lbl_file.grid(row=0, column=1, padx=6, pady=(10, 4), sticky="ew")

            self.btn_out = ctk.CTkButton(
                top,
                text="2. Select Output Folder",
                width=165,
                fg_color="#334155",
                command=self._browse_out,
            )
            self.btn_out.grid(row=1, column=0, padx=(10, 8), pady=(4, 10), sticky="w")

            self.lbl_out = ctk.CTkLabel(
                top,
                text="Default: Desktop\\ThumbsForensics_<Date_Time> (optional: choose custom folder)",
                anchor="w",
                text_color="#94a3b8",
            )
            self.lbl_out.grid(row=1, column=1, padx=6, pady=(4, 10), sticky="ew")

            self.btn_run = ctk.CTkButton(
                top,
                text="3. Run App",
                width=160,
                height=48,
                font=("Segoe UI", 14, "bold"),
                fg_color="#059669",
                hover_color="#047857",
                command=self._run_analysis,
            )
            self.btn_run.grid(row=0, column=2, rowspan=2, padx=(8, 10), pady=10, sticky="ns")

            # Status bar
            self.lbl_status = ctk.CTkLabel(
                self,
                text="Step 1: Select file -> Step 2: Optional output folder (else saved to Desktop) -> Step 3: Click '3. Run App'.",
                anchor="w",
                text_color="#94a3b8",
            )
            self.lbl_status.pack(fill="x", padx=18, pady=(0, 6))

            # Tabview
            self.tabs = ctk.CTkTabview(self)
            self.tabs.pack(fill="both", expand=True, padx=14, pady=(0, 12))

            self.tab_summary = self.tabs.add("Summary & Anomalies")
            self.tab_gallery = self.tabs.add("Extracted Photos")
            self.tab_binary = self.tabs.add("CFBF, Binary & Sectors")
            self.tab_ai = self.tabs.add("AI Upload Package & Prompts")

            self.txt_summary = ctk.CTkTextbox(self.tab_summary, font=("Consolas", 13), wrap="word")
            self.txt_summary.pack(fill="both", expand=True, padx=6, pady=6)

            self.scroll_gallery = ctk.CTkScrollableFrame(self.tab_gallery)
            self.scroll_gallery.pack(fill="both", expand=True, padx=6, pady=6)

            self.txt_binary = ctk.CTkTextbox(self.tab_binary, font=("Consolas", 12.5), wrap="word")
            self.txt_binary.pack(fill="both", expand=True, padx=6, pady=6)

            self._build_ai_tab()

        def _build_ai_tab(self) -> None:
            bar = ctk.CTkFrame(self.tab_ai)
            bar.pack(fill="x", padx=6, pady=(6, 8))

            self.lbl_ai_stats = ctk.CTkLabel(bar, text="AI Dataset Token Estimate: --", anchor="w", font=("Segoe UI", 13, "bold"))
            self.lbl_ai_stats.pack(side="left", padx=10, pady=8)

            ctk.CTkButton(bar, text="Open AI Package Folder", width=165, command=self._open_ai_folder).pack(side="right", padx=6, pady=8)
            ctk.CTkButton(
                bar,
                text="Open Combined AI HTML",
                width=175,
                fg_color="#0284c7",
                hover_color="#0369a1",
                command=self._open_combined_ai_html,
            ).pack(side="right", padx=6, pady=8)
            ctk.CTkButton(bar, text="Open HTML Report", width=145, fg_color="#334155", command=self._open_html_report).pack(side="right", padx=6, pady=8)

            split = ctk.CTkFrame(self.tab_ai, fg_color="transparent")
            split.pack(fill="both", expand=True, padx=6, pady=4)
            split.grid_columnconfigure(0, weight=1)
            split.grid_columnconfigure(1, weight=1)
            split.grid_rowconfigure(0, weight=1)

            # Left: Token-optimized AI dataset preview
            left = ctk.CTkFrame(split)
            left.grid(row=0, column=0, sticky="nsew", padx=(0, 6))
            ctk.CTkLabel(left, text="ai_forensic_data.txt (Upload this + ai_upscale_grid.png to AI)", font=("Segoe UI", 13, "bold")).pack(
                anchor="w", padx=10, pady=(8, 4)
            )
            self.txt_ai_data = ctk.CTkTextbox(left, font=("Consolas", 12), wrap="none")
            self.txt_ai_data.pack(fill="both", expand=True, padx=8, pady=(0, 8))

            # Right: Prompts with one-click copy
            right = ctk.CTkFrame(split)
            right.grid(row=0, column=1, sticky="nsew", padx=(6, 0))

            hdr1 = ctk.CTkFrame(right, fg_color="transparent")
            hdr1.pack(fill="x", padx=8, pady=(8, 2))
            ctk.CTkLabel(hdr1, text="Prompt 1: Full Forensic PDF Report", font=("Segoe UI", 13, "bold")).pack(side="left")
            ctk.CTkButton(hdr1, text="Copy PDF Prompt", width=140, command=lambda: self._copy_text(self.txt_pdf_prompt)).pack(side="right")

            self.txt_pdf_prompt = ctk.CTkTextbox(right, font=("Consolas", 12), wrap="word", height=220)
            self.txt_pdf_prompt.pack(fill="both", expand=True, padx=8, pady=(2, 8))

            hdr2 = ctk.CTkFrame(right, fg_color="transparent")
            hdr2.pack(fill="x", padx=8, pady=(4, 2))
            ctk.CTkLabel(hdr2, text="Prompt 2: Upscale & Clear Images", font=("Segoe UI", 13, "bold")).pack(side="left")
            ctk.CTkButton(hdr2, text="Copy Upscale Prompt", width=150, command=lambda: self._copy_text(self.txt_upscale_prompt)).pack(side="right")

            self.txt_upscale_prompt = ctk.CTkTextbox(right, font=("Consolas", 12), wrap="word", height=180)
            self.txt_upscale_prompt.pack(fill="both", expand=True, padx=8, pady=(2, 8))

        def _browse_file(self) -> None:
            path = filedialog.askopenfilename(
                title="Select Thumbs.db, thumbcache_*.db, or Image File",
                filetypes=[
                    ("Forensic Thumbnail & Image Files", "*.db;*.jpg;*.jpeg;*.png;*.bmp"),
                    ("All Files", "*.*"),
                ],
            )
            if path:
                self.selected_file = path
                self.lbl_file.configure(text=path)
                self.lbl_status.configure(
                    text="File selected. Optionally pick an output folder (Step 2), then click '3. Run App'.",
                    text_color="#38bdf8",
                )

        def _browse_out(self) -> None:
            d = filedialog.askdirectory(title="Select Output Directory")
            if d:
                self.custom_out_dir = d
                self.lbl_out.configure(text=d, text_color="#e2e8f0")

        def _run_analysis(self) -> None:
            if not self.selected_file or not os.path.isfile(self.selected_file):
                messagebox.showwarning("No File", "Please select a valid Thumbs.db, thumbcache_*.db, or image file first.")
                return
            use_direct = self.custom_out_dir is None
            out_root = self.custom_out_dir or get_default_desktop_output_dir("ThumbsForensics")
            self.lbl_status.configure(text="Running forensic extraction and generating outputs...", text_color="#38bdf8")
            self.update_idletasks()
            try:
                report = analyze_file(self.selected_file)
                exp = export_forensic_package(report, out_root, direct_output_dir=use_direct)
            except Exception as exc:
                messagebox.showerror("Analysis Error", f"Failed to analyze file:\n{exc}")
                return

            self.last_report = report
            self.last_export = exp
            self._populate_views(report, exp)
            self.lbl_status.configure(
                text=f"Done! Extracted {len(report.items)} image(s) -> {exp.output_dir} | AI data: ~{exp.ai_data_est_tokens} tokens",
                text_color="#34d399",
            )

        def _populate_views(self, report: ForensicReport, exp: ExportResult) -> None:
            # 1. Summary
            summary_lines = [
                f"FILE: {report.source_name}",
                f"CATEGORY: {report.file_category}",
                f"PURPOSE: {report.purpose_summary}",
                f"SIZE: {report.binary_scan.file_size:,} bytes | MD5: {report.binary_scan.md5}",
                f"SHA-256: {report.binary_scan.sha256}",
                "",
                "--- WINDOWS VERSION & PC DATA ---",
                f"Artifact OS Fingerprint: {report.windows_version_fingerprint}",
                f"Windows 11 Comparison:   {report.windows_11_comparison}",
                f"Disk Created (UTC):      {report.source_fs_timestamps['disk_created_utc']}",
                f"Disk Modified (UTC):     {report.source_fs_timestamps['disk_modified_utc']}",
                f"Examiner Host:           {report.examiner_host_summary}",
                "",
                "--- FORENSIC ANOMALIES & TIMELINE ---",
                *[f"* {a}" for a in report.anomalies],
                "",
                "--- GENERATED FILES ---",
                f"* Human HTML Report:  {exp.human_html_path}",
                f"* Human MD Report:    {exp.human_md_path}",
                f"* Contact Sheet PNG:  {exp.contact_sheet_path}",
                f"* AI Data (Compact):  {exp.ai_data_path} ({exp.ai_data_chars} chars, ~{exp.ai_data_est_tokens} tokens)",
                f"* AI Upscale Grid:    {exp.ai_upscale_grid_path}",
                f"* AI Combined HTML:   {exp.ai_combined_html_path}",
            ]
            self.txt_summary.delete("1.0", "end")
            self.txt_summary.insert("1.0", "\n".join(summary_lines))

            # 2. Gallery
            for w in self.scroll_gallery.winfo_children():
                w.destroy()
            self._tk_image_refs.clear()

            for it in report.items:
                card = ctk.CTkFrame(self.scroll_gallery)
                card.pack(fill="x", padx=8, pady=6)
                try:
                    with Image.open(io.BytesIO(it.raw_image_bytes)) as pil_img:
                        disp = pil_img.convert("RGB")
                        disp.thumbnail((120, 120), Image.Resampling.LANCZOS)
                        cimg = ctk.CTkImage(light_image=disp, dark_image=disp, size=disp.size)
                        self._tk_image_refs.append(cimg)
                        ctk.CTkLabel(card, image=cimg, text="").pack(side="left", padx=10, pady=10)
                except Exception:
                    ctk.CTkLabel(card, text="[No Preview]", width=100).pack(side="left", padx=10, pady=10)

                inf = it.image_info
                cam_parts = []
                if inf.camera_make or inf.camera_model:
                    cam_parts.append(f"{inf.camera_make or ''} {inf.camera_model or ''}".strip())
                if inf.shutter_speed:
                    cam_parts.append(f"Shutter: {inf.shutter_speed}")
                if inf.gps_coords:
                    cam_parts.append(f"GPS: {inf.gps_coords}")
                cam_line = " | ".join(cam_parts) if cam_parts else "Stripped by Windows thumbnailer (no EXIF/Camera/GPS/Shutter)"

                meta_txt = (
                    f"[{it.item_id}] {it.original_filename}   (Stream '{it.stream_name}', {it.stream_size} B)\n"
                    f"Catalog Timestamp: {it.catalog_timestamp_utc or 'N/A'}\n"
                    f"Dimensions: {inf.width}x{inf.height} | Image Size: {inf.byte_size} B | Trailing Bytes: {inf.trailing_bytes} B\n"
                    f"MD5: {inf.md5} | Encoder: {inf.jfif_info or inf.format_name} | DQT0: {inf.dqt0_prefix or '-'}\n"
                    f"Camera / EXIF / GPS / Shutter: {cam_line}"
                )
                ctk.CTkLabel(card, text=meta_txt, justify="left", anchor="w", font=("Consolas", 12)).pack(
                    side="left", fill="x", expand=True, padx=8, pady=8
                )

            # 3. Binary & Sectors
            with open(exp.human_md_path, "r", encoding="utf-8") as f:
                md_text = f.read()
            self.txt_binary.delete("1.0", "end")
            self.txt_binary.insert("1.0", md_text)

            # 4. AI Package Tab
            with open(exp.ai_data_path, "r", encoding="utf-8") as f:
                ai_text = f.read()
            self.lbl_ai_stats.configure(
                text=f"AI Dataset: {exp.ai_data_chars} chars (~{exp.ai_data_est_tokens} tokens) + 1 grid PNG"
            )
            self.txt_ai_data.delete("1.0", "end")
            self.txt_ai_data.insert("1.0", ai_text)
            self.txt_pdf_prompt.delete("1.0", "end")
            self.txt_pdf_prompt.insert("1.0", exp.ai_pdf_prompt_text)
            self.txt_upscale_prompt.delete("1.0", "end")
            self.txt_upscale_prompt.insert("1.0", exp.ai_upscale_prompt_text)

        def _copy_text(self, textbox: ctk.CTkTextbox) -> None:
            content = textbox.get("1.0", "end").strip()
            self.clipboard_clear()
            self.clipboard_append(content)
            self.lbl_status.configure(text="Copied prompt to clipboard!", text_color="#38bdf8")

        def _open_ai_folder(self) -> None:
            if self.last_export:
                _open_path_in_os(os.path.dirname(self.last_export.ai_data_path))

        def _open_combined_ai_html(self) -> None:
            if self.last_export:
                _open_path_in_os(self.last_export.ai_combined_html_path)

        def _open_html_report(self) -> None:
            if self.last_export:
                _open_path_in_os(self.last_export.human_html_path)

    app = ForensicApp()
    app.mainloop()


def main() -> int:
    parser = argparse.ArgumentParser(description="Forensic Thumbs.db / Thumbcache / Image Extractor")
    parser.add_argument("--cli", metavar="FILE", help="Run in headless CLI mode on the given file")
    parser.add_argument("-o", "--out", metavar="DIR", help="Output root directory (CLI mode)")
    args = parser.parse_args()

    if args.cli:
        return run_cli(args.cli, args.out)
    launch_gui()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
