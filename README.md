# CyberForensics Thumbs.db & Image Extractor

A Windows-focused Python desktop and command-line utility for examining thumbnail databases and image files. It extracts recoverable images, records file and image metadata, scans binary structures for forensic indicators, and creates human-readable and AI-assisted review packages.

> **Forensic note:** This tool is an aid for triage and analysis. Validate important findings with appropriate forensic methods and preserve the original evidence. AI-generated image enhancements can introduce visual details; treat them as interpretive aids, never as original evidence.

## Features

### Supported inputs

- Windows `Thumbs.db` files using the CFBF/OLE2 container format.
- Windows `thumbcache_*.db` databases using the `CMMM` format.
- Standalone JPEG/JPG, PNG, and BMP images.

### Analysis

- Calculates whole-file MD5 and SHA-256 hashes and Shannon entropy.
- Scans for embedded file signatures, ASCII and UTF-16LE strings, and notable or suspicious indicators.
- Examines image properties and available JPEG/PNG metadata, including JPEG markers and EXIF fields such as camera, capture date, exposure, and GPS when present.
- Parses `Thumbs.db` catalog and CFBF/OLE2 structures, including directory entries, FAT/MiniFAT chains, timestamps, and sector or allocation slack indicators.
- Reports Windows-version and provenance indicators, including a comparison note for Windows 11 thumbnail-cache and Search index context.
- Flags timeline and structural anomalies for examiner review.

### Desktop application

- Three-step workflow: **1. Select File**, **2. Select Output Folder** (optional), **3. Run App**.
- Selecting a file does not start analysis; extraction begins only when **3. Run App** is clicked.
- If no output folder is selected, results go to a timestamped folder on the Desktop: `ThumbsForensics_<YYYY-MM-DD_HH-MM-SS>`.
- Four result tabs: **Summary & Anomalies**, **Extracted Photos**, **CFBF, Binary & Sectors**, and **AI Upload Package & Prompts**.
- The AI tab previews the compact dataset and token estimate, opens generated reports and the AI package, and provides one-click copy buttons for the PDF and image-upscale prompts.

## Screenshots

### Summary and anomaly findings

![Summary and anomaly findings in the desktop app](docs/screenshots/summary-and-anomalies.png)

### Binary and forensic report details

![CFBF, binary, and sector analysis in the desktop app](docs/screenshots/binary-analysis-report.png)

### AI upload package and report prompts

![AI dataset, report prompts, and package controls in the desktop app](docs/screenshots/ai-upload-package.png)

### Generated output

Each analysis creates an output directory containing:

```text
<output>\
├── images_raw\                 # Recovered image bytes as extracted
├── images_png\                 # PNG conversions for viewing and AI workflows
├── contact_sheet.png            # Labeled contact sheet
├── report_human.html            # Human-readable HTML report
├── report_human.md              # Human-readable Markdown report
└── ai_package\
    ├── ai_forensic_data.txt     # Compact forensic dataset
    ├── ai_upscale_grid.png      # Composite image grid for AI review
    ├── AI_PROMPT_PDF_REPORT.txt # Prompt to prepare a forensic PDF report
    ├── AI_PROMPT_UPSCALE.txt    # Prompt for image enhancement/review
    └── ai_combined_bundle.html  # Self-contained dossier with instructions,
                                # dataset, and embedded PNG images
```

The combined HTML includes master AI instructions, the compact forensic dataset, and extracted PNGs embedded as base64 with identifying metadata. It can be opened directly from the desktop app or uploaded as one file where the AI service supports HTML uploads. The separate prompt and data files remain available for services that require individual uploads.

### Create a detailed AI-assisted report

1. Run the analysis in the app and open the generated `ai_package` folder.
2. Upload **`ai_combined_bundle.html`** to an AI assistant that accepts HTML file uploads. The bundle already contains the forensic instructions, dataset, and embedded extracted images, so you do not need to upload those separately.
3. Ask the assistant to follow the included instructions and produce a complete, detailed forensic report as a downloadable PDF.

The app prepares the self-contained bundle; the AI assistant creates the detailed report. Review AI-written conclusions against the original evidence. If your AI service cannot accept HTML files, upload `ai_forensic_data.txt` and `ai_upscale_grid.png` and use `AI_PROMPT_PDF_REPORT.txt` instead.

The dataset size and image count depend on the input. Any example counts or token estimates are not guaranteed for other files.

## Requirements

- Windows (the GUI and default Desktop output behavior are Windows-oriented).
- Python 3.10 or later.
- Python packages: `Pillow` and `customtkinter`.

## Install

Open PowerShell in the project directory and run:

```powershell
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install pillow customtkinter
```

If PowerShell blocks virtual-environment activation, use `py -3 -m pip install --user pillow customtkinter`, then run the commands below with `py -3`.

## Run the desktop app

Launch with the included Windows batch file:

```powershell
.\run_app.bat
```

Or launch directly:

```powershell
py -3 app.py
```

Then:

1. Click **1. Select File** and choose a supported database or image.
2. Optionally click **2. Select Output Folder**. If skipped, a new timestamped folder is created on the Desktop.
3. Click **3. Run App**. When analysis completes, browse the four tabs to review the findings, extracted photos, binary details, and AI package.

## Run from the command line

Analyze a file and write results under the default Desktop location:

```powershell
py -3 app.py --cli "C:\path\to\Thumbs.db"
```

Choose a custom output directory:

```powershell
py -3 app.py --cli "C:\path\to\thumbcache_123.db" -o "C:\path\to\results"
```

The CLI also accepts supported standalone images:

```powershell
py -3 app.py --cli "C:\path\to\photo.jpg" -o "C:\path\to\results"
```

## Run the tests

```powershell
py -3 -m unittest discover -s tests -v
```

## Project layout

```text
app.py                 # Desktop GUI and CLI entry point
run_app.bat            # Windows launcher
core/
  cfbf_parser.py       # CFBF/OLE2 container and sector parsing
  exif_jpeg.py         # Image, JPEG marker, and EXIF inspection
  thumbs_analyzer.py   # Input analysis and forensic report model
  exporters.py         # Reports, contact sheets, and AI package
tests/
  test_analyzer.py     # Analyzer tests
```

## Responsible use and interpretation

- Work from a forensic copy when possible and document the source and handling of evidence.
- Hashes identify the analyzed input; retain the original file and record its hash in your case notes.
- Timestamps, metadata, signatures, strings, and anomaly indicators require context and may be incomplete or misleading.
- Windows may strip camera metadata from cached thumbnails. Missing EXIF does not by itself prove that metadata was absent from the original image.
- Resizing, denoising, deblocking, and contrast changes can alter appearance. Keep extracted originals and clearly label any enhanced output.
- The optional Windows 11 Search index comparison requires access to the relevant `Windows.db`; the tool's report provides context and does not establish provenance on its own.

## License

No license file is currently included. Add a license before publishing if you want to grant others explicit reuse, modification, or redistribution rights.
