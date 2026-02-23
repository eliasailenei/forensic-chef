## License / Usage

Use responsibly. This tool is meant for **legitimate forensic analysis, coursework, and CTF-style challenges**.

MIT License

Copyright (c) 2026 Elias Ailenei

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.


# Forensic Chef 🧪🔍
CyberChef-style CLI + Interactive Playground for forensic analysis.

Forensic Chef is a single-file Python tool that helps you **identify**, **decode**, **transform**, and **triage** “mystery files” (encoded text blobs, stego images, corrupted headers, unknown binaries, etc.). It supports both:

- **CLI mode** (direct commands like `detect`, `b64dec`, `chain`, `md`, etc.)
- **Interactive Playground mode** (`play`) with menus **A/B/C/D** and quality-of-life features (history, undo, exporting, logs, and CyberChef recipe sharing)

---

## Why I recommend Linux (or WSL)
You can run this on Windows/macOS, but **Linux is the smoothest experience** because common forensic helpers are easiest to install and work reliably:

- **`exiftool`**: richer metadata extraction for images and many file types  
- **`zsteg`**: powerful PNG/BMP steganography scanning (Ruby gem)

Linux (or **WSL Ubuntu**) is typically where these tools install cleanly and behave consistently. On Windows they can work, but PATH/runtime issues are more common.

---

## Quick Start

### 1) Run a basic CLI command
```bash
python3 forensic_chef.py detect mystery.bin
````

### 2) Launch the interactive playground

```bash
python3 forensic_chef.py play mystery.bin
```

### 3) Use a recipe pipeline (chain mode)

```bash
python3 forensic_chef.py chain file.txt "vigdec:KEY | b64dec | detect" -o out.jpg
```

---

## Installation / Dependencies

### Built-in auto setup (venv + pip)

Forensic Chef can automatically create a local virtual environment:

* Creates: `.forensic_chef_env/`
* Installs: `Pillow`, `pyperclip`, `colorama` (if missing)
* Re-runs itself inside the venv so features “just work”

### Recommended external tools (Linux)

These are **optional**, but give you the best results:

#### exiftool

```bash
sudo apt update
sudo apt install -y exiftool
```

#### zsteg (Ruby)

```bash
sudo apt install -y ruby
gem install zsteg
```

#### steghide (optional)

```bash
sudo apt install -y steghide
```

---

## Features Overview

### CLI Commands (one-shot tools)

The CLI exposes small “forensic recipes” as commands:

* **Type + structure**: `detect`, `hex`, `strings`, `entropy`, `search`
* **Decoding/transforms**: `b64enc/b64dec`, `vigenc/vigdec`, `vig64enc/vig64dec`, `xor`, `rot`
* **Steg + repair**: `lsb`, `jpeginject`
* **Automation**: `chain`, `auto`, `brutevig`
* **Metadata**: `md` (rich file metadata report)

---

## Interactive Playground Mode (Menus A / B / C / D)

Playground is the “CyberChef vibe”: you have a **buffer**, you apply operations to it, and every step is recorded.

### A — Transform (apply operations to the buffer)

This section is where you **modify the current buffer** using common transforms:

* **A1/A2**: Base64 decode / encode
* **A3/A4**: Vigenère decrypt/encrypt (alphabetic)
* **A5/A6**: Vigenère decrypt/encrypt on base64 alphabet (mod 64)
* **A7**: XOR with hex or ascii key
* **A8**: ROT-N (default 13)
* **A9**: Reverse bytes
* **A10**: LSB extraction (stylesuxx method via Pillow)
* **A11/A12**: Hex encode / hex decode
* **A13/A14**: Head / tail slicing
* **A15**: Strip first N bytes (useful for “prefix junk” like `/9p/` style situations)
* **A16**: Guided Vigenère key recovery from known headers (jpg/png/pdf/zip/wav etc.)
* **A17**: Chain recipe inside the playground (pipe-separated steps)
* **A18**: Brute-force Vigenère with a wordlist (detects if decode becomes a real file type)
* **A19**: `zsteg` integration (PNG/BMP analysis)
* **A20**: `steghide` extraction (password-based)
* **A21**: Inject JPEG header (full JFIF or minimal)

**Why it matters:** you can iteratively “peel the onion” and keep your steps reproducible.

---

### B — Export / View (save and inspect the buffer)

This section is for **output + inspection** without changing meaningfully:

* Save current buffer to disk (auto-suggests a filename with correct extension)
* Quick hexdumps (first 256 bytes or larger previews)
* Detect type + show entropy quickly
* Print as text (when it looks printable)
* Raw stdout output (useful for piping)
* Copy hex to clipboard (when `pyperclip` is available)

**Why it matters:** you can safely view/emit artifacts and keep a clean workflow.

---

### C — Undo / History (time travel + bin)

This section makes the playground feel like an editor:

* Undo last step / undo N steps
* Revert to a specific step number
* View full history
* Bin discarded states (and optionally restore them)
* Compare current buffer with an older step (find first byte difference)

**Why it matters:** you can experiment aggressively without fear.

---

### D — Load / Analyze (context + discovery)

This section focuses on importing and triaging:

* Load a new file (or paste a path directly at the prompt for auto-load)
* Auto-analyze the current buffer (type guess, entropy, header/tail preview, base64 likelihood, common transform attempts, embedded markers)
* Extract strings (quick “what’s inside?”)
* Search for ASCII or hex patterns
* Embedded file scan (find magic bytes inside blobs)
* Block entropy map (spot encrypted/compressed regions)
* Load from raw text input
* Load from hex input
* Metadata report (MD) against a real file path

**Why it matters:** this is the “forensic triage dashboard” of the tool.

---

## QoL Features (the “nice stuff”)

### Logs (session logs)

When you exit the playground, it writes a full session log to:

* `./session_logs/forensic_chef_session_YYYYMMDD_HHMMSS.log`

The log includes:

* start time, final buffer type/size
* every operation performed (with timestamps)
* the final “recipe” pipeline
* any binned steps

This makes your analysis reproducible and easy to reference in reports.

---

### CF — CyberChef URL Export

In playground mode, `CF` builds a **CyberChef URL** from your operation history.

* It maps supported operations into CyberChef recipe syntax
* It lists unsupported operations (if any)
* It can optionally include the original input (if < 10KB) so CyberChef can replay it
* Copies to clipboard if `pyperclip` is installed

This is perfect for sharing workflows with someone who prefers the CyberChef GUI.

---

### MD — Rich Metadata Report

The `md` command (and `D9` inside playground) prints a detailed report:

* File timestamps (modified/accessed/created/changed)
* MD5 + SHA-256 hashes
* Entropy
* MIME guess + signature-based type detection
* OOXML core metadata extraction for docx/xlsx/pptx
* Image metadata:

  * **prefers `exiftool`** (best coverage)
  * falls back to Pillow EXIF/GPS/PNG text + IPTC + XMP extraction
* Windows-only: attempts WinAPI “version info” metadata for PE files

---

### “Recipe at exit” (pipeline summary)

When you quit the playground, it prints:

* A step-by-step pipeline summary (LOAD → operations → final buffer)
* The **full recipe string** (the exact operations you performed)
* Final buffer size/type

So even if you don’t save logs, you still get a clean “what happened” summary.

---

## Examples

### Detect a mismatch (file extension vs true signature)

```bash
python3 forensic_chef.py detect suspicious.jpg
```

### Base64 decode to an output file

```bash
python3 forensic_chef.py b64dec blob.txt -o decoded.bin
```

### Recover a Vigenère key using known JPEG header

```bash
python3 forensic_chef.py findkey ciphertext.txt --type jpg --explain
```

### Chain: Vigenère decrypt → base64 decode → detect

```bash
python3 forensic_chef.py chain ciphertext.txt "vigdec:MYKEY | b64dec | detect" -o out.jpg
```

### Metadata report (best on Linux with exiftool installed)

```bash
python3 forensic_chef.py md image.png
```

---

## Notes / Tips

* If your buffer is “weird text”, try **key recovery (A16 / findkey)** before b64 decode.
* High entropy (~7.5–8.0) often suggests compression/encryption.
* For stego images:

  * PNG/BMP → `zsteg` (A19) + LSB (A10)
  * JPEG/BMP/WAV/AU → `steghide` (A20)
* If a JPEG is missing a header, use **A21 / jpeginject** to “bring it to life”.

---

## Folder Outputs

* Virtual env: `./.forensic_chef_env/`
* Session logs: `./session_logs/`
* Playground exports default to the script directory unless you choose a different path

---



