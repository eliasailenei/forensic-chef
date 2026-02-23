#!/usr/bin/env python3
"""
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
forensic_chef.py - CyberChef-style CLI + Interactive Playground for forensic analysis.

Usage:
    python3 forensic_chef.py <command> [options] <file>
    python3 forensic_chef.py play [file]          ← Interactive playground mode!

Commands (CLI):
    detect      <file>              Detect file type, true extension, and metadata
    b64enc      <file> [-o OUT]     Base64 encode
    b64dec      <file> [-o OUT]     Base64 decode
    vigenc      <file> -k KEY [-o OUT]     Vigenère encode (alpha-only)
    vigdec      <file> -k KEY [-o OUT]     Vigenère decode (alpha-only)
    vig64enc    <file> -k KEY [-o OUT]     Vigenère encode (base64 alphabet, mod-64)
    vig64dec    <file> -k KEY [-o OUT]     Vigenère decode (base64 alphabet, mod-64)
    findkey     <file> [--header HEX | --type jpg] [--explain]
                                           Find Vigenère key from known header bytes
    xor         <file> -k KEY [-o OUT]     XOR with key (hex or ascii)
    rot         <file> [-n N] [-o OUT]     ROT-N (default 13)
    strings     <file> [-n MIN]            Extract printable strings
    hex         <file>                     Hexdump first 256 bytes
    lsb         <file> [-o OUT]            Extract LSB steganography (stylesuxx method)
    jpeginject  <file> [-o OUT] [--minimal] Inject JPEG header (JFIF or minimal)
    entropy     <file>                     Calculate file entropy
    search      <file> -p PATTERN          Search for hex/ascii pattern in binary
    chain       <file> RECIPE [-o OUT]     Chain operations: "b64dec | vigdec:KEY | detect"
    auto        <file>                     Auto-detect + try common transforms
    brutevig    <file> -w WORDLIST         Brute-force Vigenère key using wordlist
    play        [file]                     Interactive playground mode

Examples:
    python3 forensic_chef.py detect image.jpg
    python3 forensic_chef.py play mystery_file
    python3 forensic_chef.py chain file.txt "vigdec:KEY | b64dec" -o out.jpg
"""

import sys, os, re, math, struct, argparse, base64, io, json, copy, shutil, subprocess, mimetypes, hashlib
from collections import Counter
from datetime import datetime, timezone

# ─── .env LOADER ──────────────────────────────────────────────────────────────

def _load_dotenv(path: str) -> dict:
    """Load key=value pairs from a .env file (no dependency needed)."""
    env = {}
    if not os.path.isfile(path):
        return env
    with open(path, 'r', encoding='utf-8') as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith('#'):
                continue
            if '=' not in line:
                continue
            key, _, value = line.partition('=')
            key = key.strip()
            value = value.strip()
            # Strip optional surrounding quotes
            if len(value) >= 2 and value[0] in ('"', "'") and value[-1] == value[0]:
                value = value[1:-1]
            env[key] = value
    return env

_SCRIPT_DIR_EARLY = os.path.dirname(os.path.abspath(__file__))
_DOTENV = _load_dotenv(os.path.join(_SCRIPT_DIR_EARLY, '.env'))

# Sensitive defaults loaded from .env (never hardcode these)
_DEFAULT_VIG_KEY = _DOTENV.get('DEFAULT_VIG_KEY', '')
_KNOWN_KEY_HINTS_CSV = _DOTENV.get('KNOWN_KEY_HINTS', '')
_AUTO_TRY_KEYS_CSV = _DOTENV.get('AUTO_TRY_KEYS', '')

_KNOWN_KEY_HINTS_LIST = [k.strip() for k in _KNOWN_KEY_HINTS_CSV.split(',') if k.strip()]
_AUTO_TRY_KEYS_LIST   = [k.strip() for k in _AUTO_TRY_KEYS_CSV.split(',') if k.strip()]

# ─── AUTO-SETUP: venv + pip ───────────────────────────────────────────────────

_SCRIPT_DIR  = os.path.dirname(os.path.abspath(__file__))
_VENV_DIR    = os.path.join(_SCRIPT_DIR, '.forensic_chef_env')
# pip package name  →  top-level import name used to test if it's present
_REQUIRED_PKGS = {
    'Pillow':     'PIL',
    'pyperclip':  'pyperclip',
    'colorama':   'colorama',
}

def _venv_python() -> str:
    if os.name == 'nt':
        return os.path.join(_VENV_DIR, 'Scripts', 'python.exe')
    return os.path.join(_VENV_DIR, 'bin', 'python3')

def _running_in_venv() -> bool:
    """True if the current interpreter is the venv we manage."""
    return os.path.abspath(sys.executable).startswith(os.path.abspath(_VENV_DIR))

def _apt_install_venv():
    """Try to install python3-venv via apt on Debian/Ubuntu (silent sudo)."""
    ver = f"python{sys.version_info.major}.{sys.version_info.minor}-venv"
    for pkg in (ver, 'python3-venv', 'python3-pip'):
        try:
            ret = subprocess.call(
                ['sudo', '-n', 'apt-get', 'install', '-y', '--quiet', pkg],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
            )
            if ret == 0:
                return True
        except FileNotFoundError:
            pass
    return False

def _venv_has_pip() -> bool:
    """Check if the managed venv has a working pip."""
    vpy = _venv_python()
    if not os.path.exists(vpy):
        return False
    try:
        ret = subprocess.call(
            [vpy, '-m', 'pip', '--version'],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
        )
        return ret == 0
    except Exception:
        return False

def _missing_pkgs() -> list:
    """Return list of pip names whose top-level import is not available."""
    missing = []
    for pip_name, import_name in _REQUIRED_PKGS.items():
        try:
            __import__(import_name)
        except ImportError:
            missing.append(pip_name)
    return missing


def _reexec(python: str):
    """Re-execute this script under a different Python interpreter.

    On Unix  : os.execv() replaces the process in-place (clean, no stray prompt).
    On Windows: os.execv() spawns a child and exits, causing the CMD prompt to
                appear mid-output.  Use subprocess.run() so the parent waits and
                the shell only gets control back after the child finishes.
    """
    cmd = [python] + sys.argv
    if os.name == 'nt':
        result = subprocess.run(cmd)
        sys.exit(result.returncode)
    else:
        os.execv(python, cmd)


def _ensure_deps():
    """Create venv + install packages if missing, then re-exec inside it."""
    missing = _missing_pkgs()
    if not missing:
        return

    vpy = _venv_python()
    venv_ready = False

    # ── create venv if the venv python + pip don't exist yet ──
    if not _venv_has_pip():
        import shutil as _shutil
        # Clean up any broken partial venv first
        if os.path.exists(_VENV_DIR):
            _shutil.rmtree(_VENV_DIR, ignore_errors=True)

        print(f"[forensic_chef] Creating virtual environment at {_VENV_DIR} ...")
        try:
            subprocess.check_call(
                [sys.executable, '-m', 'venv', _VENV_DIR],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
            )
            venv_ready = _venv_has_pip()
        except (subprocess.CalledProcessError, FileNotFoundError):
            pass

        if not venv_ready:
            # Try to fix by installing python3-venv via apt
            print(f"[forensic_chef] venv unavailable — trying: sudo apt install python3-venv ...")
            if _apt_install_venv():
                _shutil.rmtree(_VENV_DIR, ignore_errors=True)
                try:
                    subprocess.check_call([sys.executable, '-m', 'venv', _VENV_DIR],
                                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                    venv_ready = _venv_has_pip()
                except (subprocess.CalledProcessError, FileNotFoundError):
                    pass

        if not venv_ready:
            # Last resort: pip install --user into the system interpreter
            _shutil.rmtree(_VENV_DIR, ignore_errors=True)
            print(f"[forensic_chef] Falling back to: pip install --user {' '.join(missing)}")
            try:
                subprocess.check_call(
                    [sys.executable, '-m', 'pip', 'install', '--quiet',
                     '--disable-pip-version-check', '--user'] + missing
                )
                print(f"[forensic_chef] Done. Restarting ...\n")
                _reexec(sys.executable)
            except (subprocess.CalledProcessError, FileNotFoundError):
                # Try bootstrapping pip if available (often disabled on distro python)
                try:
                    subprocess.check_call(
                        [sys.executable, '-m', 'ensurepip', '--upgrade'],
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                    )
                    subprocess.check_call(
                        [sys.executable, '-m', 'pip', 'install', '--quiet',
                         '--disable-pip-version-check', '--user'] + missing
                    )
                    print(f"[forensic_chef] Done. Restarting ...\n")
                    _reexec(sys.executable)
                except Exception:
                    print("[forensic_chef] Dependency bootstrap failed (pip unavailable).")
                    print("[forensic_chef] Continuing without optional packages.")
                    print("[forensic_chef] To enable all features, install:")
                    print("  sudo apt update && sudo apt install -y python3-venv python3-pip")
                    print(f"  python3 -m pip install --user {' '.join(missing)}")
                    return
    else:
        venv_ready = True

    # ── install ALL required packages into the venv ──
    # (venv is isolated so it needs everything, even if some are on the system)
    all_pkgs = list(_REQUIRED_PKGS.keys())
    print(f"[forensic_chef] Installing {', '.join(all_pkgs)} ...")
    try:
        subprocess.check_call(
            [vpy, '-m', 'pip', 'install', '--quiet',
             '--disable-pip-version-check', '--upgrade'] + all_pkgs
        )

        # ── re-exec inside the venv so imports work ──
        print(f"[forensic_chef] Restarting inside virtual environment ...\n")
        _reexec(vpy)
    except (subprocess.CalledProcessError, FileNotFoundError):
        print("[forensic_chef] Could not install dependencies into virtual environment.")
        print("[forensic_chef] Continuing with current interpreter and available packages.")
        return

# Only run setup when we're NOT already inside our managed venv.
# (Avoids infinite re-exec loops.)
if not _running_in_venv():
    _ensure_deps()

# ─── OPTIONAL STDLIB EXTRAS ───────────────────────────────────────────────────
try:
    import readline          # arrow-key navigation + history in input() – Unix only
except ImportError:
    pass                     # Windows / minimal builds: silently skip

try:
    import colorama
    if os.name == 'nt':
        colorama.init(autoreset=True)   # only needed on Windows; Linux has native ANSI
except ImportError:
    pass

try:
    import pyperclip as _pyperclip
except ImportError:
    _pyperclip = None


# Common file headers used for guided key recovery
KNOWN_HEADER_HEX = {
    # Full JFIF header gives enough alpha chars to recover longer keys
    'jpg': 'ffd8ffe000104a46494600010100000100010000',
    'jpeg': 'ffd8ffe000104a46494600010100000100010000',
    'png': '89504e47',
    'gif': '47494638',
    'pdf': '25504446',
    'zip': '504b0304',
    'wav': '52494646',
    'bmp': '424d',
}

# Challenge/common key hints loaded from .env
KNOWN_KEY_HINTS = _KNOWN_KEY_HINTS_LIST


def _is_ascii_alpha(c: str) -> bool:
    return ('A' <= c <= 'Z') or ('a' <= c <= 'z')


def _derive_vigenere_key_stream(encoded_text: str, known_plaintext_hex: str) -> str:
    """Derive raw key-stream chars from encoded text and known plaintext bytes."""
    known_bytes = bytes.fromhex(known_plaintext_hex)
    expected_b64 = base64.b64encode(known_bytes).decode()

    encoded_alpha = [c for c in encoded_text if _is_ascii_alpha(c)]
    expected_alpha = [c for c in expected_b64 if _is_ascii_alpha(c)]
    n = min(len(encoded_alpha), len(expected_alpha))
    if n == 0:
        return ''

    out = []
    for i in range(n):
        enc = encoded_alpha[i]
        exp = expected_alpha[i]
        shift = (ord(enc.lower()) - ord(exp.lower())) % 26
        out.append(chr(shift + ord('a')))
    return ''.join(out)


def suggest_known_key(key_stream: str) -> tuple:
    """Return (best_key, matched_prefix_len) from KNOWN_KEY_HINTS, or ('', 0)."""
    best_key = ''
    best_n = 0
    for k in KNOWN_KEY_HINTS:
        n = 0
        m = min(len(k), len(key_stream))
        while n < m and key_stream[n] == k[n]:
            n += 1
        if n > best_n:
            best_n = n
            best_key = k
    return best_key, best_n

# ─── FILE SIGNATURES ──────────────────────────────────────────────────────────

SIGNATURES = [
    # (magic_bytes, offset, extension, description)
    (b'\xff\xd8\xff\xe0',     0, '.jpg',    'JPEG (JFIF)'),
    (b'\xff\xd8\xff\xe1',     0, '.jpg',    'JPEG (EXIF)'),
    (b'\xff\xd8\xff\xdb',     0, '.jpg',    'JPEG (raw)'),
    (b'\xff\xd8\xff',         0, '.jpg',    'JPEG (generic)'),
    (b'\x89PNG\r\n\x1a\n',   0, '.png',    'PNG'),
    (b'GIF87a',               0, '.gif',    'GIF87a'),
    (b'GIF89a',               0, '.gif',    'GIF89a'),
    (b'BM',                   0, '.bmp',    'BMP'),
    (b'II\x2a\x00',          0, '.tif',    'TIFF (little-endian)'),
    (b'MM\x00\x2a',          0, '.tif',    'TIFF (big-endian)'),
    (b'\x00\x00\x01\x00',    0, '.ico',    'ICO'),
    (b'\x00\x00\x02\x00',    0, '.cur',    'CUR'),
    (b'RIFF',                 0, '.wav',    'RIFF (WAV/AVI)'),
    (b'\x1a\x45\xdf\xa3',    0, '.mkv',    'Matroska/WebM'),
    (b'\x00\x00\x00\x1c\x66\x74\x79\x70', 0, '.mp4', 'MP4/M4A'),
    (b'\x00\x00\x00\x18\x66\x74\x79\x70', 0, '.mp4', 'MP4 (small header)'),
    (b'\x00\x00\x00\x20\x66\x74\x79\x70', 0, '.mp4', 'MP4 (large header)'),
    (b'fLaC',                 0, '.flac',   'FLAC'),
    (b'OggS',                 0, '.ogg',    'OGG'),
    (b'\xff\xfb',             0, '.mp3',    'MP3 (no ID3)'),
    (b'\xff\xf3',             0, '.mp3',    'MP3 (no ID3, v2)'),
    (b'ID3',                  0, '.mp3',    'MP3 (ID3 tag)'),
    (b'PK\x03\x04',          0, '.zip',    'ZIP archive'),
    (b'PK\x05\x06',          0, '.zip',    'ZIP (empty archive)'),
    (b'\x1f\x8b',             0, '.gz',     'GZIP'),
    (b'BZh',                  0, '.bz2',    'BZIP2'),
    (b'\xfd7zXZ\x00',        0, '.xz',     'XZ'),
    (b'7z\xbc\xaf\x27\x1c',  0, '.7z',     '7-Zip'),
    (b'Rar!\x1a\x07',        0, '.rar',    'RAR'),
    (b'\x25PDF',              0, '.pdf',    'PDF'),
    (b'%PDF',                 0, '.pdf',    'PDF'),
    (b'\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1', 0, '.doc', 'MS Office (OLE2)'),
    (b'{\x5c\x72\x74\x66',   0, '.rtf',    'Rich Text Format'),
    (b'{\\rtf',               0, '.rtf',    'Rich Text Format'),
    (b'\x7fELF',              0, '.elf',    'ELF executable'),
    (b'MZ',                   0, '.exe',    'PE/DOS executable'),
    (b'\xca\xfe\xba\xbe',    0, '.class',  'Java class / Mach-O fat'),
    (b'\xfe\xed\xfa',        0, '.macho',  'Mach-O binary'),
    (b'SQLite format 3',     0, '.sqlite',  'SQLite database'),
    (b'\x00asm',              0, '.wasm',   'WebAssembly'),
    (b'<!DOCTYPE',            0, '.html',   'HTML'),
    (b'<html',                0, '.html',   'HTML'),
    (b'<?xml',                0, '.xml',    'XML'),
    (b'regf',                 0, '.reg',    'Windows Registry hive'),
    (b'\x54\x72\x75\x65\x43\x72\x79\x70\x74', 0, '.tc', 'TrueCrypt volume'),
    (b'\x00' * 64,            0, '.vc',     'Possible VeraCrypt volume (null header)'),
]

# Extra checks for ZIP subtypes
ZIP_SUBTYPES = {
    'word/':           ('.docx',  'MS Word (OOXML)'),
    'xl/':             ('.xlsx',  'MS Excel (OOXML)'),
    'ppt/':            ('.pptx',  'MS PowerPoint (OOXML)'),
    'META-INF/':       ('.jar',   'Java JAR'),
    'AndroidManifest': ('.apk',   'Android APK'),
}

# RIFF subtypes
RIFF_SUBTYPES = {
    b'WAVE': ('.wav',  'WAV audio'),
    b'AVI ': ('.avi',  'AVI video'),
    b'WEBP': ('.webp', 'WebP image'),
}


# ─── CORE FUNCTIONS ───────────────────────────────────────────────────────────

def detect_file_type(data: bytes) -> tuple:
    """Detect file type from magic bytes. Returns (extension, description)."""
    # Check RIFF subtypes first
    if data[:4] == b'RIFF' and len(data) >= 12:
        subtype = data[8:12]
        if subtype in RIFF_SUBTYPES:
            return RIFF_SUBTYPES[subtype]
        return ('.riff', f'RIFF ({subtype!r})')

    # Check ZIP subtypes
    if data[:4] == b'PK\x03\x04':
        try:
            import zipfile
            zf = zipfile.ZipFile(io.BytesIO(data))
            names = zf.namelist()
            for pattern, (ext, desc) in ZIP_SUBTYPES.items():
                if any(pattern in n for n in names):
                    return (ext, desc)
            return ('.zip', 'ZIP archive')
        except:
            return ('.zip', 'ZIP archive (possibly corrupt)')

    # Check against signature table
    for magic, offset, ext, desc in SIGNATURES:
        if data[offset:offset+len(magic)] == magic:
            # Skip the generic VeraCrypt check if file is too small or has known sigs
            if ext == '.vc' and len(data) < 512:
                continue
            return (ext, desc)

    # Heuristics
    try:
        text = data[:4096].decode('utf-8')
        if re.match(r'^[A-Za-z0-9+/\s=]+$', text.strip()):
            return ('.b64', 'Base64 encoded text')
        if text.isprintable() or text.strip().isprintable():
            return ('.txt', 'Plain text (UTF-8)')
    except:
        pass

    try:
        text = data[:4096].decode('ascii')
        if text.isprintable():
            return ('.txt', 'Plain text (ASCII)')
    except:
        pass

    return ('.bin', 'Unknown binary data')


def file_entropy(data: bytes) -> float:
    """Calculate Shannon entropy of data (0-8 bits)."""
    if not data:
        return 0.0
    freq = Counter(data)
    length = len(data)
    return -sum((c / length) * math.log2(c / length) for c in freq.values() if c)


def entropy_assessment(ent: float) -> str:
    if ent < 1.0:
        return "Very low - likely sparse/null data"
    elif ent < 3.5:
        return "Low - likely text or structured data"
    elif ent < 5.0:
        return "Medium - could be code or light compression"
    elif ent < 7.0:
        return "High - compressed or encoded data"
    elif ent < 7.9:
        return "Very high - compressed/encrypted data"
    else:
        return "Near-maximum - encrypted or random data"


def hexdump(data: bytes, length: int = 256, offset: int = 0) -> str:
    """Classic hexdump format."""
    lines = []
    for i in range(0, min(len(data), length), 16):
        hex_part = ' '.join(f'{b:02x}' for b in data[i:i+16])
        ascii_part = ''.join(chr(b) if 32 <= b < 127 else '.' for b in data[i:i+16])
        lines.append(f'{offset+i:08x}  {hex_part:<48s}  |{ascii_part}|')
    return '\n'.join(lines)


def extract_strings(data: bytes, min_len: int = 6) -> list:
    """Extract printable ASCII strings of minimum length."""
    pattern = rb'[\x20-\x7e]{' + str(min_len).encode() + rb',}'
    return [m.group().decode('ascii') for m in re.finditer(pattern, data)]


def _fmt_utc(ts: float | int | None) -> str:
    if not ts:
        return 'N/A'
    try:
        return datetime.fromtimestamp(ts, timezone.utc).strftime('%Y-%m-%d %H:%M:%S GMT')
    except Exception:
        return 'N/A'


def _hashes(data: bytes) -> tuple[str, str]:
    md5 = hashlib.md5(data).hexdigest()
    sha256 = hashlib.sha256(data).hexdigest()
    return md5, sha256


def _extract_ooxml_core_props(data: bytes) -> dict:
    """Extract basic OOXML core metadata from docProps/core.xml if present."""
    out = {}
    try:
        import zipfile
        import xml.etree.ElementTree as ET
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            if 'docProps/core.xml' not in zf.namelist():
                return out
            xml_data = zf.read('docProps/core.xml')

        root = ET.fromstring(xml_data)
        ns = {
            'dc': 'http://purl.org/dc/elements/1.1/',
            'cp': 'http://schemas.openxmlformats.org/package/2006/metadata/core-properties',
            'dcterms': 'http://purl.org/dc/terms/',
        }

        mapping = {
            'dc:title': 'Title',
            'dc:creator': 'Author',
            'cp:lastModifiedBy': 'Last Modified By',
            'dcterms:created': 'OOXML Created',
            'dcterms:modified': 'OOXML Modified',
        }
        for qname, label in mapping.items():
            node = root.find(qname, ns)
            if node is not None and node.text:
                out[label] = node.text.strip()
    except Exception:
        pass
    return out


# ─── IMAGE METADATA HELPERS ───────────────────────────────────────────────────

_IMAGE_EXTS = {'.jpg', '.jpeg', '.png', '.gif', '.bmp', '.tif', '.tiff',
               '.webp', '.ico', '.heic', '.heif', '.avif', '.svg'}

_EXIF_ORIENTATION = {
    1: 'Normal', 2: 'Mirrored horizontal', 3: 'Rotated 180\u00b0',
    4: 'Mirrored vertical', 5: 'Mirrored horiz. then rotated 270\u00b0',
    6: 'Rotated 90\u00b0 CW', 7: 'Mirrored horiz. then rotated 90\u00b0',
    8: 'Rotated 270\u00b0 CW',
}
_EXIF_METERING = {
    0: 'Unknown', 1: 'Average', 2: 'Center-weighted average',
    3: 'Spot', 4: 'Multi-spot', 5: 'Pattern', 6: 'Partial', 255: 'Other',
}
_EXIF_EXPOSURE_PROG = {
    0: 'Not defined', 1: 'Manual', 2: 'Normal program',
    3: 'Aperture priority', 4: 'Shutter priority', 5: 'Creative program',
    6: 'Action program', 7: 'Portrait mode', 8: 'Landscape mode',
}
_EXIF_FLASH = {
    0x0: 'No Flash', 0x1: 'Fired', 0x5: 'Fired, return not detected',
    0x7: 'Fired, return detected', 0x8: 'On, did not fire',
    0x9: 'On, fired', 0xD: 'On, return not detected',
    0xF: 'On, return detected', 0x10: 'Off, did not fire',
    0x18: 'Auto, did not fire', 0x19: 'Auto, fired',
    0x1D: 'Auto, fired, return not detected',
    0x1F: 'Auto, fired, return detected', 0x20: 'No flash function',
    0x41: 'Fired, red-eye reduction', 0x49: 'On, red-eye reduction',
    0x59: 'Auto, fired, red-eye reduction',
}
_EXIF_WHITE_BALANCE = {0: 'Auto', 1: 'Manual'}
_EXIF_EXPOSURE_MODE = {0: 'Auto', 1: 'Manual', 2: 'Auto bracket'}
_EXIF_SCENE_CAPTURE = {0: 'Standard', 1: 'Landscape', 2: 'Portrait', 3: 'Night scene'}
_EXIF_COLOR_SPACE = {1: 'sRGB', 2: 'Adobe RGB', 0xFFFF: 'Uncalibrated'}
_EXIF_RESOLUTION_UNIT = {1: 'No unit', 2: 'inches', 3: 'centimeters'}
_EXIF_SENSING_METHOD = {
    1: 'Not defined', 2: 'One-chip color area', 3: 'Two-chip color area',
    4: 'Three-chip color area', 5: 'Color sequential area',
    7: 'Trilinear', 8: 'Color sequential linear',
}
_EXIF_LIGHT_SOURCE = {
    0: 'Unknown', 1: 'Daylight', 2: 'Fluorescent', 3: 'Tungsten',
    4: 'Flash', 9: 'Fine weather', 10: 'Cloudy', 11: 'Shade',
    17: 'Standard light A', 18: 'Standard light B', 19: 'Standard light C',
    20: 'D55', 21: 'D65', 22: 'D75', 23: 'D50',
    24: 'ISO studio tungsten', 255: 'Other',
}

_EXIF_ENUM_MAP = {
    'Orientation': _EXIF_ORIENTATION,
    'MeteringMode': _EXIF_METERING,
    'ExposureProgram': _EXIF_EXPOSURE_PROG,
    'Flash': _EXIF_FLASH,
    'WhiteBalance': _EXIF_WHITE_BALANCE,
    'ExposureMode': _EXIF_EXPOSURE_MODE,
    'SceneCaptureType': _EXIF_SCENE_CAPTURE,
    'ColorSpace': _EXIF_COLOR_SPACE,
    'ResolutionUnit': _EXIF_RESOLUTION_UNIT,
    'SensingMethod': _EXIF_SENSING_METHOD,
    'LightSource': _EXIF_LIGHT_SOURCE,
}


def _format_exif_value(tag_name: str, val) -> str:
    """Format an EXIF value for human-readable display."""
    # Enum lookups for known tags
    if isinstance(val, int):
        lut = _EXIF_ENUM_MAP.get(tag_name)
        if lut and val in lut:
            return f"{lut[val]} ({val})"

    # Exposure time as fraction
    if tag_name == 'ExposureTime':
        try:
            fv = float(val)
            if 0 < fv < 1:
                return f"1/{int(round(1/fv))} s"
            return f"{fv} s"
        except Exception:
            pass

    # F-number
    if tag_name == 'FNumber':
        try:
            return f"f/{float(val):.1f}"
        except Exception:
            pass

    # Focal length
    if tag_name in ('FocalLength', 'FocalLengthIn35mmFilm'):
        try:
            return f"{float(val):.1f} mm"
        except Exception:
            pass

    # Bytes
    if isinstance(val, bytes):
        try:
            decoded = val.decode('utf-8', errors='replace').strip('\x00').strip()
            if decoded and all(c.isprintable() or c in '\n\r\t' for c in decoded):
                if len(decoded) > 200:
                    return decoded[:200] + '...'
                return decoded
        except Exception:
            pass
        if len(val) <= 48:
            return val.hex()
        return f"<{len(val)} bytes>"

    if isinstance(val, tuple):
        return ', '.join(str(x) for x in val)

    return str(val)


def _gps_decimal(coord, ref) -> str:
    """Convert EXIF GPS coord to human-readable decimal-degrees string."""
    try:
        d, m, s = [float(x) for x in coord]
        dec = d + m / 60.0 + s / 3600.0
        if ref in ('S', 'W'):
            dec = -dec
        return f"{abs(dec):.6f}\u00b0 {ref}  (decimal {dec:.6f})"
    except Exception:
        return str(coord)


def _extract_iptc_tags(data: bytes) -> dict:
    """Extract IPTC metadata tags from image data.
    
    IPTC data is usually embedded in JPEG markers (Photoshop IRB / APP13).
    This extracts caption, keywords, copyright, creator, location, etc.
    """
    iptc_tags = {}
    try:
        marker = b'Photoshop 3.0\x00'
        pos = data.find(marker)
        if pos == -1:
            return iptc_tags

        iptc_map = {
            (2, 5): 'IPTC Title',
            (2, 10): 'IPTC Urgency',
            (2, 15): 'IPTC Category',
            (2, 20): 'IPTC Supplemental Category',
            (2, 25): 'IPTC Keywords',
            (2, 40): 'IPTC Special Instructions',
            (2, 55): 'IPTC Date Created',
            (2, 60): 'IPTC Time Created',
            (2, 80): 'IPTC Byline (Author)',
            (2, 85): 'IPTC Byline Title',
            (2, 90): 'IPTC City',
            (2, 95): 'IPTC State',
            (2, 100): 'IPTC Country Code',
            (2, 101): 'IPTC Country',
            (2, 103): 'IPTC Reference Service',
            (2, 105): 'IPTC Reference Date',
            (2, 110): 'IPTC Credit Line',
            (2, 115): 'IPTC Source',
            (2, 116): 'IPTC Copyright Notice',
        }

        search_pos = pos + len(marker)
        while search_pos < len(data) - 10:
            if data[search_pos:search_pos+1] == b'\x1c':
                try:
                    record = data[search_pos+1]
                    tag = data[search_pos+2]
                    length = (data[search_pos+3] << 8) | data[search_pos+4]
                    if length > 1000:
                        break
                    if search_pos + 5 + length <= len(data):
                        value = data[search_pos+5:search_pos+5+length]
                        key = (record, tag)
                        if key in iptc_map:
                            try:
                                val_str = value.decode('utf-8', errors='replace').strip('\x00').strip()
                                if val_str:
                                    iptc_tags[iptc_map[key]] = val_str
                            except Exception:
                                pass
                        search_pos += 5 + length
                    else:
                        break
                except Exception:
                    break
            else:
                search_pos += 1
    except Exception:
        pass

    return iptc_tags


def _extract_xmp_tags(data: bytes) -> dict:
    """Extract XMP metadata from image data.
    
    XMP is embedded as XML, typically in APP1 (XMP) or APP2 markers.
    Extracts creator, title, description, keywords, copyright, dates, etc.
    """
    xmp_tags = {}
    try:
        import xml.etree.ElementTree as ET

        xmp_start = data.find(b'http://www.adobe.com/xap')
        if xmp_start == -1:
            xmp_start = data.find(b'<?xpacket')
        if xmp_start == -1:
            return xmp_tags

        xml_start = data.rfind(b'<', 0, xmp_start + 100)
        if xml_start == -1:
            xml_start = xmp_start - 100
        xml_start = max(0, xml_start)

        xml_end = data.find(b'xpacket end', xmp_start)
        if xml_end == -1:
            xml_end = data.find(b'</rdf:RDF>', xmp_start)
        if xml_end == -1:
            xml_end = len(data)
        else:
            xml_end += 50

        xmp_data = data[xml_start:xml_end]

        try:
            root = ET.fromstring(xmp_data)
            ns = {
                'rdf': 'http://www.w3.org/1999/02/22-rdf-syntax-ns#',
                'dc': 'http://purl.org/dc/elements/1.1/',
                'xmp': 'http://ns.adobe.com/xap/1.0/',
                'exif': 'http://ns.adobe.com/exif/1.0/',
                'photoshop': 'http://ns.adobe.com/photoshop/1.0/',
                'crs': 'http://ns.adobe.com/camera-raw-settings/1.0/',
            }

            xmp_map = {
                './/dc:title': 'XMP Title',
                './/dc:description': 'XMP Description',
                './/dc:creator': 'XMP Creator',
                './/dc:subject': 'XMP Keywords',
                './/dc:rights': 'XMP Copyright',
                './/xmp:CreateDate': 'XMP Created',
                './/xmp:ModifyDate': 'XMP Modified',
                './/xmp:CreatorTool': 'XMP Creator Tool',
                './/photoshop:AuthorsPosition': 'XMP Author Position',
                './/photoshop:City': 'XMP City',
                './/photoshop:State': 'XMP State',
                './/photoshop:Country': 'XMP Country',
            }

            for xpath, label in xmp_map.items():
                try:
                    for elem in root.findall(xpath, ns):
                        if elem.text:
                            val = elem.text.strip()
                            if val and len(val) < 500:
                                xmp_tags[label] = val
                except Exception:
                    pass
        except Exception:
            pass
    except Exception:
        pass

    return xmp_tags


def _extract_windows_metadata(path: str) -> dict:
    """Extract Windows-specific metadata using WinAPI (Windows only).
    
    On Windows, extracts: file version, product info, company, description,
    copyright, language, internal name, original filename, etc.
    
    On other systems, returns empty dict.
    """
    win_tags = {}

    if sys.platform != 'win32':
        return win_tags

    try:
        import ctypes
        from ctypes import wintypes

        kernel32 = ctypes.windll.kernel32

        GetFileVersionInfoSizeW = kernel32.GetFileVersionInfoSizeW
        GetFileVersionInfoSizeW.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(wintypes.DWORD)]
        GetFileVersionInfoSizeW.restype = wintypes.DWORD

        size = GetFileVersionInfoSizeW(path, None)
        if size == 0:
            return win_tags

        GetFileVersionInfoW = kernel32.GetFileVersionInfoW
        GetFileVersionInfoW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p]
        GetFileVersionInfoW.restype = wintypes.BOOL

        buf = ctypes.create_string_buffer(size)
        if not GetFileVersionInfoW(path, 0, size, buf):
            return win_tags

        VerQueryValueW = kernel32.VerQueryValueW
        VerQueryValueW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR, ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(wintypes.UINT)]
        VerQueryValueW.restype = wintypes.BOOL

        result = ctypes.c_void_p()
        result_len = wintypes.UINT()

        if VerQueryValueW(buf, r'\\', ctypes.byref(result), ctypes.byref(result_len)):
            ffi = ctypes.cast(result, ctypes.POINTER(ctypes.c_uint32 * 13)).contents
            file_ver = f"{ffi[10] >> 16}.{ffi[10] & 0xFFFF}.{ffi[11] >> 16}.{ffi[11] & 0xFFFF}"
            prod_ver = f"{ffi[12] >> 16}.{ffi[12] & 0xFFFF}"
            win_tags['Windows File Version'] = file_ver
            win_tags['Windows Product Version'] = prod_ver

        string_keys = [
            'CompanyName',
            'FileDescription',
            'FileVersion',
            'InternalName',
            'LegalCopyright',
            'OriginalFilename',
            'ProductName',
            'ProductVersion',
            'SpecialBuild',
            'PrivateBuild',
            'LegalTrademarks',
            'Comments',
        ]

        for key in string_keys:
            try:
                for lang_code in ['040904B0', '0409', '0809', '1009', '1409']:
                    subblock_try = f'\\\\StringFileInfo\\\\{lang_code}\\\\{key}'
                    if VerQueryValueW(buf, subblock_try, ctypes.byref(result), ctypes.byref(result_len)):
                        val_ptr = ctypes.cast(result, ctypes.POINTER(wintypes.LPWSTR))
                        val = val_ptr.contents
                        if val and len(val) < 500:
                            win_tags[f'Windows {key}'] = val
                        break
            except Exception:
                pass
    except Exception:
        pass

    return win_tags


def _run_exiftool(path: str) -> bool:
    """Run exiftool on a file and print its output. Returns True if exiftool ran successfully."""
    try:
        result = subprocess.run(
            ['exiftool', path],
            capture_output=True, text=True, timeout=30
        )
        if result.returncode == 0 and result.stdout.strip():
            print("\nMetadata (via exiftool)")
            print("-" * 72)
            for line in result.stdout.strip().splitlines():
                print(f"  {line}")
            return True
        return False
    except FileNotFoundError:
        return False
    except Exception:
        return False


def _print_image_metadata(data: bytes):
    """Print comprehensive image metadata using Pillow (EXIF, GPS, PNG text, etc.)."""
    try:
        from PIL import Image
        from PIL.ExifTags import TAGS, GPSTAGS, IFD
    except ImportError:
        print("\n  (Install Pillow for full image metadata: pip install Pillow)")
        return

    try:
        img = Image.open(io.BytesIO(data))
    except Exception as e:
        print(f"\n  (Could not parse image: {e})")
        return

    # ── Basic image properties ─────────────────────────────────────────────
    print("\nImage Properties")
    print("-" * 72)
    print(f"  Format:              {img.format or 'Unknown'}")
    print(f"  Dimensions:          {img.width} x {img.height} px")
    print(f"  Color Mode:          {img.mode}")
    mode_bits = {
        '1': '1-bit B&W', 'L': '8-bit grayscale', 'P': '8-bit palette',
        'RGB': '8 bits/channel (24-bit)', 'RGBA': '8 bits/channel (32-bit)',
        'CMYK': '8 bits/channel (32-bit CMYK)', 'YCbCr': '8 bits/channel',
        'I': '32-bit signed integer', 'F': '32-bit float',
        'LA': '8-bit grayscale + alpha', 'PA': '8-bit palette + alpha',
        'I;16': '16-bit unsigned', 'I;16L': '16-bit LE', 'I;16B': '16-bit BE',
        'RGBa': '8 bits/channel (premultiplied alpha)',
    }
    print(f"  Bit Depth:           {mode_bits.get(img.mode, img.mode)}")

    dpi = img.info.get('dpi')
    if dpi:
        print(f"  DPI:                 {dpi[0]:.1f} x {dpi[1]:.1f}")

    # Animation info (GIF / APNG)
    if hasattr(img, 'is_animated') and img.is_animated:
        n = getattr(img, 'n_frames', '?')
        dur = img.info.get('duration', '?')
        print(f"  Animated:            Yes  ({n} frames, {dur} ms/frame)")
    elif img.format == 'GIF':
        print(f"  Animated:            No")

    # ICC profile
    icc = img.info.get('icc_profile')
    if icc:
        print(f"  ICC Profile:         Present ({len(icc)} bytes)")

    # Transparency / alpha
    if 'transparency' in img.info:
        print(f"  Transparency:        Present")

    # ── PNG text metadata ──────────────────────────────────────────────────
    if img.format == 'PNG':
        png_text = {}
        skip_keys = {'icc_profile', 'dpi', 'gamma', 'srgb', 'chromaticity'}
        for key, val in img.info.items():
            if isinstance(val, str) and key.lower() not in skip_keys:
                png_text[key] = val
        if png_text:
            print("\nPNG Text Metadata")
            print("-" * 72)
            for k, v in png_text.items():
                disp = v if len(v) <= 200 else v[:200] + '...'
                print(f"  {k:22s} {disp}")

    # ── EXIF data ──────────────────────────────────────────────────────────
    exif_tags = {}  # tag_name -> value
    gps_tags  = {}  # tag_name -> value

    try:
        exif = img.getexif()
        if exif:
            for tag_id, value in exif.items():
                exif_tags[TAGS.get(tag_id, f"Unknown_0x{tag_id:04X}")] = value

            # Exif sub-IFD (shutter, ISO, dates, etc.)
            try:
                for tag_id, value in exif.get_ifd(IFD.Exif).items():
                    exif_tags[TAGS.get(tag_id, f"Unknown_0x{tag_id:04X}")] = value
            except Exception:
                pass

            # GPS sub-IFD
            try:
                for tag_id, value in exif.get_ifd(IFD.GPSInfo).items():
                    gps_tags[GPSTAGS.get(tag_id, f"GPS_0x{tag_id:04X}")] = value
            except Exception:
                pass
    except Exception:
        pass

    

    if exif_tags:
        # — Camera —
        cam_keys = ['Make', 'Model', 'LensMake', 'LensModel',
                     'LensSpecification', 'Software', 'HostComputer',
                     'BodySerialNumber', 'LensSerialNumber']
        cam = {k: exif_tags[k] for k in cam_keys if k in exif_tags}
        if cam:
            print("\nEXIF \u2014 Camera")
            print("-" * 72)
            for k, v in cam.items():
                print(f"  {k:22s} {_format_exif_value(k, v)}")

        # — Capture settings —
        cap_keys = ['DateTimeOriginal', 'DateTimeDigitized', 'DateTime',
                     'OffsetTimeOriginal', 'OffsetTimeDigitized', 'OffsetTime',
                     'SubsecTimeOriginal', 'SubsecTimeDigitized', 'SubsecTime',
                     'ExposureTime', 'FNumber', 'ISOSpeedRatings',
                     'ExposureBiasValue', 'MaxApertureValue', 'ApertureValue',
                     'ShutterSpeedValue', 'BrightnessValue',
                     'FocalLength', 'FocalLengthIn35mmFilm',
                     'Flash', 'FlashEnergy',
                     'MeteringMode', 'ExposureProgram', 'ExposureMode',
                     'WhiteBalance', 'LightSource', 'SceneCaptureType',
                     'SensingMethod', 'DigitalZoomRatio',
                     'Contrast', 'Saturation', 'Sharpness',
                     'SubjectDistance', 'SubjectDistanceRange', 'GainControl']
        cap = {k: exif_tags[k] for k in cap_keys if k in exif_tags}
        if cap:
            print("\nEXIF \u2014 Capture Settings")
            print("-" * 72)
            for k, v in cap.items():
                print(f"  {k:22s} {_format_exif_value(k, v)}")

        # — Image details —
        img_keys = ['ImageWidth', 'ImageLength', 'ExifImageWidth', 'ExifImageHeight',
                     'XResolution', 'YResolution', 'ResolutionUnit',
                     'Orientation', 'ColorSpace',
                     'BitsPerSample', 'SamplesPerPixel',
                     'PhotometricInterpretation', 'Compression',
                     'CompressedBitsPerPixel',
                     'PixelXDimension', 'PixelYDimension',
                     'YCbCrPositioning', 'YCbCrSubSampling']
        img_d = {k: exif_tags[k] for k in img_keys if k in exif_tags}
        if img_d:
            print("\nEXIF \u2014 Image Details")
            print("-" * 72)
            for k, v in img_d.items():
                print(f"  {k:22s} {_format_exif_value(k, v)}")

        # — Author / copyright —
        auth_keys = ['Artist', 'Copyright', 'ImageDescription', 'UserComment',
                      'DocumentName', 'ImageUniqueID', 'CameraOwnerName']
        auth = {k: exif_tags[k] for k in auth_keys if k in exif_tags}
        if auth:
            print("\nEXIF \u2014 Author / Copyright")
            print("-" * 72)
            for k, v in auth.items():
                print(f"  {k:22s} {_format_exif_value(k, v)}")

        # — Remaining tags not already shown —
        shown = set(cam_keys + cap_keys + img_keys + auth_keys)
        remaining = {k: v for k, v in exif_tags.items() if k not in shown}
        if remaining:
            print("\nEXIF \u2014 Other Tags")
            print("-" * 72)
            for k, v in sorted(remaining.items()):
                print(f"  {k:22s} {_format_exif_value(k, v)}")

    # ── GPS ─────────────────────────────────────────────────────────────────
    if gps_tags:
        print("\nEXIF \u2014 GPS Data")
        print("-" * 72)
        lat     = gps_tags.get('GPSLatitude')
        lat_ref = gps_tags.get('GPSLatitudeRef')
        lon     = gps_tags.get('GPSLongitude')
        lon_ref = gps_tags.get('GPSLongitudeRef')
        if lat and lat_ref:
            print(f"  Latitude:            {_gps_decimal(lat, lat_ref)}")
        if lon and lon_ref:
            print(f"  Longitude:           {_gps_decimal(lon, lon_ref)}")
        alt     = gps_tags.get('GPSAltitude')
        alt_ref = gps_tags.get('GPSAltitudeRef')
        if alt is not None:
            try:
                alt_val = float(alt)
                if alt_ref and alt_ref != 0:
                    alt_val = -alt_val
                    print(f"  Altitude:            {alt_val:.1f} m (below sea level)")
                else:
                    print(f"  Altitude:            {alt_val:.1f} m")
            except Exception:
                print(f"  Altitude:            {alt}")
        # Remaining GPS tags
        skip_gps = {'GPSLatitude', 'GPSLatitudeRef', 'GPSLongitude',
                     'GPSLongitudeRef', 'GPSAltitude', 'GPSAltitudeRef'}
        for k, v in sorted(gps_tags.items()):
            if k not in skip_gps:
                print(f"  {k:22s} {_format_exif_value(k, v)}")

    if not exif_tags and not gps_tags:
        if img.format not in ('PNG',):  # PNG text already shown above
            print("\n  (No EXIF metadata found in image)")

    # ────── IPTC Tags ──────────────────────────────────────────────────────────
    iptc_tags = _extract_iptc_tags(data)
    if iptc_tags:
        print("\nIPTC Metadata")
        print("-" * 72)
        for k, v in sorted(iptc_tags.items()):
            disp = v if len(v) <= 200 else v[:200] + '...'
            print(f"  {k:22s} {disp}")

    # ────── XMP Tags ──────────────────────────────────────────────────────────
    xmp_tags = _extract_xmp_tags(data)
    if xmp_tags:
        print("\nXMP Metadata")
        print("-" * 72)
        for k, v in sorted(xmp_tags.items()):
            disp = v if len(v) <= 200 else v[:200] + '...'
            print(f"  {k:22s} {disp}")


def print_file_metadata(path: str):
    """Print rich file metadata report for a file on disk."""
    if len(path) >= 2 and path[0] in ('"', "'") and path[-1] == path[0]:
        path = path[1:-1]

    if not os.path.exists(path):
        print(f"Error: File not found: {path}")
        return
    if not os.path.isfile(path):
        print(f"Error: Not a regular file: {path}")
        return

    st = os.stat(path)
    with open(path, 'rb') as f:
        data = f.read()

    ext, desc = detect_file_type(data)
    mime, _enc = mimetypes.guess_type(path)
    mime = mime or 'application/octet-stream'
    md5, sha256 = _hashes(data)

    print("\nMetadata")
    print("=" * 72)
    print(f"Name:                  {path}")
    print(f"Type:                  File System")
    print(f"Detected Type:         {desc} ({ext})")
    print(f"MIME Type:             {mime}")
    print(f"Size:                  {len(data)}")
    print(f"File Name Allocation:  {'Allocated' if os.path.exists(path) else 'Unallocated'}")
    print(f"Metadata Allocation:   Allocated")
    print(f"Modified:              {_fmt_utc(st.st_mtime)}")
    print(f"Accessed:              {_fmt_utc(st.st_atime)}")
    print(f"Created:               {_fmt_utc(getattr(st, 'st_birthtime', st.st_ctime))}")
    print(f"Changed:               {_fmt_utc(st.st_ctime)}")
    print(f"MD5:                   {md5}")
    print(f"SHA-256:               {sha256}")
    print(f"Entropy:               {file_entropy(data):.4f} bits/byte")

    # OS-level extras (best effort)
    try:
        import pwd
        import grp
        owner = pwd.getpwuid(st.st_uid).pw_name
        group = grp.getgrgid(st.st_gid).gr_name
        print(f"Owner/Group:           {owner}:{group}")
    except Exception:
        pass

    try:
        print(f"Permissions:           {oct(st.st_mode & 0o777)}")
        print(f"Inode:                 {st.st_ino}")
    except Exception:
        pass

    # OOXML-specific metadata if present
    if ext in ('.docx', '.xlsx', '.pptx', '.zip'):
        extra = _extract_ooxml_core_props(data)
        if extra:
            print("\nOOXML Core Properties")
            print("-" * 72)
            for k, v in extra.items():
                print(f"{k:22s} {v}")

    # Image-specific metadata (EXIF, GPS, PNG text, etc.)
    # Prefer exiftool (works on many file types); fall back to Pillow for images
    exiftool_ok = _run_exiftool(path)
    if not exiftool_ok and (ext in _IMAGE_EXTS or (mime and mime.startswith('image/'))):
        _print_image_metadata(data)

    # Windows-specific metadata (if on Windows)
    win_tags = _extract_windows_metadata(path)
    if win_tags:
        print("\nWindows Metadata")
        print("-" * 72)
        for k, v in sorted(win_tags.items()):
            disp = v if len(v) <= 200 else v[:200] + '...'
            print(f"{k:22s} {disp}")

    print("=" * 72)


# ─── VIGENÈRE CIPHER ──────────────────────────────────────────────────────────

def vigenere_alpha(text: str, key: str, decrypt: bool = False) -> str:
    """Standard alphabetic Vigenère: only shifts A-Z/a-z, skips others."""
    result = []
    ki = 0
    for c in text:
        if _is_ascii_alpha(c):
            shift = ord(key[ki % len(key)].lower()) - ord('a')
            if decrypt:
                shift = -shift
            base = ord('A') if c.isupper() else ord('a')
            result.append(chr((ord(c) - base + shift) % 26 + base))
            ki += 1
        else:
            result.append(c)
    return ''.join(result)


B64_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

def vigenere_b64(text: str, key: str, decrypt: bool = False) -> str:
    """Base64-alphabet Vigenère: operates on base64 chars (mod 64)."""
    b64_set = set(B64_ALPHABET)
    result = []
    ki = 0
    for c in text:
        if c in b64_set:
            ci = B64_ALPHABET.index(c)
            shift = B64_ALPHABET.index(key[ki % len(key)]) if key[ki % len(key)] in b64_set else 0
            if decrypt:
                ni = (ci - shift) % 64
            else:
                ni = (ci + shift) % 64
            result.append(B64_ALPHABET[ni])
            ki += 1
        else:
            result.append(c)
    return ''.join(result)


def find_vigenere_key(encoded_text: str, known_plaintext_hex: str, max_key_len: int = 32) -> list:
    """
    Find Vigenère key given encoded text and known plaintext.
    known_plaintext_hex = hex of the expected decoded bytes (e.g., 'ffd8ffe0' for JPEG).
    Works by: encoded -> vig_dec(key) -> base64 text -> base64_decode -> raw bytes.
    So we need: raw_bytes -> base64_encode -> that's the plaintext base64 chars.
    Then key_char[i] = (encoded_char[i] - plaintext_b64_char[i]) mod 26.
    """
    key_raw = _derive_vigenere_key_stream(encoded_text, known_plaintext_hex)
    if not key_raw:
        return []

    # Try to find repeating key (with score for near-perfect repeats)
    results = []
    scored = []
    max_len = min(max_key_len, len(key_raw))
    for klen in range(1, max_len + 1):
        candidate = key_raw[:klen]
        matches = sum(1 for i, ch in enumerate(key_raw) if ch == candidate[i % klen])
        score = matches / max(len(key_raw), 1)
        if score >= 0.98 and len(key_raw) >= klen * 2:
            scored.append((klen, score, candidate))

    # Prefer shorter keys first (then higher score)
    scored.sort(key=lambda x: (x[0], -x[1]))
    results.extend([c for _, _, c in scored])

    if not results and key_raw:
        results.append(key_raw[:min(32, len(key_raw))])

    return results


def explain_vigenere_header_recovery(encoded_text: str, known_plaintext_hex: str, max_chars: int = 16) -> str:
    """Return a step-by-step explanation for recovering the key from a known header."""
    known_bytes = bytes.fromhex(known_plaintext_hex)
    known_b64 = base64.b64encode(known_bytes).decode()

    encoded_alpha = [c for c in encoded_text if _is_ascii_alpha(c)]
    known_alpha = [c for c in known_b64 if _is_ascii_alpha(c)]
    n = min(len(encoded_alpha), len(known_alpha), max_chars)

    if n == 0:
        return "Could not build explanation (not enough alphabetic characters)."

    shifts = []
    letters = []
    for i in range(n):
        enc = encoded_alpha[i]
        exp = known_alpha[i]
        shift = (ord(enc.lower()) - ord(exp.lower())) % 26
        shifts.append(str(shift))
        letters.append(chr(shift + ord('a')))

    lines = [
        "Step-by-step (Vigenère on base64 text, alphabetic chars only):",
        f"Known bytes header: 0x{known_plaintext_hex}",
        f"Known header in b64: {known_b64}",
        f"Compare first {n} alpha characters:",
        f"  Encrypted: {' '.join(encoded_alpha[:n])}",
        f"  Known b64: {' '.join(known_alpha[:n])}",
        f"  Shift #:   {' '.join(shifts)}",
        f"  Shift ch:  {' '.join(letters)}",
    ]

    # Also show the full recovered key-stream and best repeating key guess
    key_stream = _derive_vigenere_key_stream(encoded_text, known_plaintext_hex)
    if key_stream:
        lines.append(f"Recovered key-stream: {key_stream}")
        best = find_vigenere_key(encoded_text, known_plaintext_hex)
        if best:
            lines.append(f"Best repeating key guess: {best[0]}")
        hint_key, hint_n = suggest_known_key(key_stream)
        if hint_key and hint_n >= 6:
            lines.append(f"Likely full key (known-key hint): {hint_key} (prefix match {hint_n}/{len(hint_key)})")

    return "\n".join(lines)


# ─── STEGANOGRAPHY ────────────────────────────────────────────────────────────

def extract_lsb(data: bytes, null_terminate: bool = True) -> bytes:
    """Extract LSB steganography using stylesuxx method (RGB, MSB-first bit assembly)."""
    try:
        from PIL import Image
        img = Image.open(io.BytesIO(data)).convert('RGB')
    except ImportError:
        print("Error: PIL/Pillow required for LSB extraction. Install with: pip install Pillow")
        return b''
    except Exception as e:
        print(f"Error opening image: {e}")
        return b''

    raw = img.tobytes()   # flat R,G,B,R,G,B,... bytes
    bits = []
    for i in range(0, len(raw), 3):
        bits.append(raw[i]   & 1)  # R
        bits.append(raw[i+1] & 1)  # G
        bits.append(raw[i+2] & 1)  # B

    result = bytearray()
    for i in range(0, len(bits) - 7, 8):
        byte = sum(bits[i+j] << (7-j) for j in range(8))  # MSB-first
        if null_terminate and byte == 0:
            break
        result.append(byte)

    return bytes(result)


JPEG_JFIF_HEADER = bytes.fromhex(
    'ffd8ffe000104a46494600010100000100010000'
)


def inject_jpeg_header(data: bytes, minimal: bool = False) -> bytes:
    """Inject a JPEG header into data if one is not already present."""
    if data.startswith(b'\xff\xd8\xff'):
        return data

    header = b'\xff\xd8\xff\xe0' if minimal else JPEG_JFIF_HEADER
    return header + data


# ─── XOR ──────────────────────────────────────────────────────────────────────

def xor_data(data: bytes, key: bytes) -> bytes:
    """XOR data with repeating key."""
    return bytes(b ^ key[i % len(key)] for i, b in enumerate(data))


# ─── CHAIN / RECIPE PARSER ───────────────────────────────────────────────────

def apply_operation(data: bytes, op_str: str) -> bytes:
    """Apply a single operation string to data. Returns transformed bytes."""
    op_str = op_str.strip()
    parts = op_str.split(':', 1)
    op = parts[0].strip().lower()
    arg = parts[1].strip() if len(parts) > 1 else ''

    if op == 'b64enc':
        return base64.b64encode(data)
    elif op == 'b64dec':
        text = data.decode('utf-8', errors='ignore').strip()
        text = re.sub(r'\s', '', text)
        # Pad if needed
        text += '=' * (-len(text) % 4)
        return base64.b64decode(text)
    elif op == 'vigdec':
        key = arg or _DEFAULT_VIG_KEY
        if not key:
            raise ValueError("No Vigenère key provided and DEFAULT_VIG_KEY is not set in .env")
        text = data.decode('utf-8', errors='ignore')
        return vigenere_alpha(text, key, decrypt=True).encode()
    elif op == 'vigenc':
        key = arg or _DEFAULT_VIG_KEY
        if not key:
            raise ValueError("No Vigenère key provided and DEFAULT_VIG_KEY is not set in .env")
        text = data.decode('utf-8', errors='ignore')
        return vigenere_alpha(text, key, decrypt=False).encode()
    elif op == 'vig64dec':
        key = arg or _DEFAULT_VIG_KEY
        if not key:
            raise ValueError("No Vigenère key provided and DEFAULT_VIG_KEY is not set in .env")
        text = data.decode('utf-8', errors='ignore')
        return vigenere_b64(text, key, decrypt=True).encode()
    elif op == 'vig64enc':
        key = arg or _DEFAULT_VIG_KEY
        if not key:
            raise ValueError("No Vigenère key provided and DEFAULT_VIG_KEY is not set in .env")
        text = data.decode('utf-8', errors='ignore')
        return vigenere_b64(text, key, decrypt=False).encode()
    elif op == 'xor':
        if arg.startswith('0x') or all(c in '0123456789abcdefABCDEF' for c in arg):
            key = bytes.fromhex(arg.replace('0x', ''))
        else:
            key = arg.encode()
        return xor_data(data, key)
    elif op in ('rot', 'rot13'):
        n = int(arg) if arg else 13
        text = data.decode('utf-8', errors='ignore')
        result = []
        for c in text:
            if c.isalpha():
                base = ord('A') if c.isupper() else ord('a')
                result.append(chr((ord(c) - base + n) % 26 + base))
            else:
                result.append(c)
        return ''.join(result).encode()
    elif op == 'rev':
        return data[::-1]
    elif op == 'hex':
        return data.hex().encode()
    elif op == 'unhex':
        return bytes.fromhex(data.decode('utf-8', errors='ignore').strip())
    elif op == 'detect':
        ext, desc = detect_file_type(data)
        print(f"  → Detected: {desc} ({ext}), {len(data)} bytes")
        return data
    elif op == 'head':
        n = int(arg) if arg else 256
        return data[:n]
    elif op == 'tail':
        n = int(arg) if arg else 256
        return data[-n:]
    elif op == 'strip4':
        # Strip first 4 bytes (useful for /9p/ prefix files)
        return data[4:]
    elif op == 'lsb':
        return extract_lsb(data)
    elif op in ('jpginject', 'injectjpg', 'injectjpeg'):
        minimal = arg.strip().lower() in ('min', 'minimal', 'short', '4')
        return inject_jpeg_header(data, minimal=minimal)
    else:
        print(f"  ✗ Unknown operation: {op}")
        return data


def run_chain(data: bytes, recipe: str) -> bytes:
    """Run a chain of operations separated by |."""
    steps = recipe.split('|')
    for i, step in enumerate(steps):
        step = step.strip()
        if not step:
            continue
        try:
            data = apply_operation(data, step)
        except Exception as e:
            print(f"  ✗ Step {i+1} '{step}' failed: {e}")
            break
    return data


# ─── CYBERCHEF URL BUILDER ────────────────────────────────────────────────────

def _map_op_to_cyberchef(op: str, arg: str) -> str | None:
    """Map a single forensic_chef operation to a CyberChef pretty-recipe fragment.
    Returns None if no mapping exists."""
    op = op.lower().strip()

    if op == 'b64dec':
        return "From_Base64('A-Za-z0-9+/=',true,false)"
    elif op == 'b64enc':
        return "To_Base64('A-Za-z0-9+/=')"
    elif op == 'vigdec':
        key = arg or _DEFAULT_VIG_KEY
        if not key:
            return None
        return f"Vigen\u00e8re_Decode('{key}')"
    elif op == 'vigenc':
        key = arg or _DEFAULT_VIG_KEY
        if not key:
            return None
        return f"Vigen\u00e8re_Encode('{key}')"
    elif op == 'xor':
        key_hex = arg or 'ff'
        return f"XOR({{'option':'Hex','string':'{key_hex}'}},'Standard',false)"
    elif op in ('rot', 'rot13'):
        n = int(arg) if arg else 13
        return f"ROT13(true,true,false,{n})"
    elif op == 'rev':
        return "Reverse('Byte')"
    elif op == 'hex':
        return "To_Hex('Space',0)"
    elif op == 'unhex':
        return "From_Hex('Auto')"
    else:
        return None


def build_cyberchef_url(history: list) -> tuple:
    """Build a CyberChef URL from the forensic_chef operation history.

    Returns (url: str, unsupported: list[str]).
    """
    import urllib.parse

    BASE_URL = "https://gchq.github.io/CyberChef/#"

    recipe_parts = []
    unsupported = []

    for state in history[1:]:  # Skip the initial LOAD/EMPTY
        op = state.op_name.lower()
        detail = state.detail

        if op == 'chain':
            # Expand chain sub-operations
            if detail:
                for sub_step in detail.split('|'):
                    sub = sub_step.strip()
                    if not sub:
                        continue
                    parts = sub.split(':', 1)
                    sub_op = parts[0].strip()
                    sub_arg = parts[1].strip() if len(parts) > 1 else ''
                    frag = _map_op_to_cyberchef(sub_op, sub_arg)
                    if frag:
                        recipe_parts.append(frag)
                    else:
                        unsupported.append(sub)
        elif op in ('load', 'empty', 'restore', 'input', 'hexinput'):
            continue  # Skip non-operation entries
        else:
            frag = _map_op_to_cyberchef(op, detail)
            if frag:
                recipe_parts.append(frag)
            else:
                unsupported.append(f"{op}:{detail}" if detail else op)

    recipe_str = ''.join(recipe_parts)

    # Build the URL
    encoded_recipe = urllib.parse.quote(recipe_str, safe="()',_{}:")

    url = BASE_URL + "recipe=" + encoded_recipe

    # Include original input if small enough (< 10 KB) so CyberChef can replay
    if history and history[0].data and len(history[0].data) < 10240:
        input_b64 = base64.b64encode(history[0].data).decode('ascii')
        url += "&input=" + urllib.parse.quote(input_b64, safe="")

    return url, unsupported


# ─── AUTO MODE ────────────────────────────────────────────────────────────────

def auto_analyze(data: bytes, filename: str = ''):
    """Automatically try various transforms and report findings."""
    print(f"\n{'═'*70}")
    print(f"  AUTO ANALYSIS: {filename or '<stdin>'}")
    print(f"  Size: {len(data):,} bytes")
    print(f"{'═'*70}")

    # 1. File type detection
    ext, desc = detect_file_type(data)
    print(f"\n[1] FILE TYPE: {desc} ({ext})")

    # 2. Entropy
    ent = file_entropy(data)
    print(f"[2] ENTROPY: {ent:.4f} bits/byte — {entropy_assessment(ent)}")

    # 3. Hexdump
    print(f"\n[3] HEADER (first 64 bytes):")
    print(hexdump(data, 64))

    # 4. Tail bytes
    if len(data) > 64:
        print(f"\n[4] TAIL (last 32 bytes):")
        print(hexdump(data[-32:], 32, len(data) - 32))

    # 5. Check if text
    is_text = False
    try:
        text = data.decode('utf-8')
        printable_ratio = sum(1 for c in text if c.isprintable() or c in '\n\r\t') / max(len(text), 1)
        if printable_ratio > 0.9:
            is_text = True
            print(f"\n[5] TEXT CONTENT: Yes ({printable_ratio:.1%} printable)")
            print(f"    First 200 chars: {text[:200]!r}")
        else:
            print(f"\n[5] TEXT CONTENT: No ({printable_ratio:.1%} printable)")
    except:
        print(f"\n[5] TEXT CONTENT: Not valid UTF-8")

    # 6. Base64 check
    if is_text:
        stripped = re.sub(r'\s', '', text)
        b64_ratio = sum(1 for c in stripped if c in B64_ALPHABET + '=') / max(len(stripped), 1)
        if b64_ratio > 0.95 and len(stripped) > 16:
            print(f"\n[6] BASE64: Likely ({b64_ratio:.1%} base64 chars)")
            try:
                padded = stripped + '=' * (-len(stripped) % 4)
                decoded = base64.b64decode(padded)
                dec_ext, dec_desc = detect_file_type(decoded)
                print(f"    Direct decode → {dec_desc} ({dec_ext}), {len(decoded)} bytes")
            except Exception as e:
                print(f"    Direct decode failed: {e}")

            # Try Vigenère + base64
            for key in _AUTO_TRY_KEYS_LIST:
                try:
                    vig_text = vigenere_alpha(text, key, decrypt=True)
                    vig_stripped = re.sub(r'\s', '', vig_text)
                    padded = vig_stripped + '=' * (-len(vig_stripped) % 4)
                    decoded = base64.b64decode(padded)
                    dec_ext, dec_desc = detect_file_type(decoded)
                    if dec_ext != '.bin':
                        print(f"    Vigenère({key}) + b64dec → {dec_desc} ({dec_ext}), {len(decoded)} bytes ✓")
                except:
                    pass

            # Try with /9p/ or /9c/ prefix stripped
            if stripped[:4] in ['/9p/', '/9c/', '/9j/', '/9k/']:
                print(f"    Detected prefix: {stripped[:4]} (likely Vigenère-shifted base64 header)")
                for key in _AUTO_TRY_KEYS_LIST:
                    try:
                        vig_text = vigenere_alpha(text, key, decrypt=True)
                        vig_stripped = re.sub(r'\s', '', vig_text)
                        padded = vig_stripped + '=' * (-len(vig_stripped) % 4)
                        decoded = base64.b64decode(padded)
                        dec_ext, dec_desc = detect_file_type(decoded)
                        print(f"    strip+Vig({key})+b64 → {dec_desc} ({dec_ext}), {len(decoded)} bytes")
                    except:
                        pass
        else:
            print(f"\n[6] BASE64: Unlikely ({b64_ratio:.1%} base64 chars)")

    # 7. Image LSB check
    if ext in ('.png', '.bmp', '.tif'):
        try:
            lsb_data = extract_lsb(data)
            if lsb_data:
                try:
                    lsb_text = lsb_data.decode('utf-8')
                    if lsb_text.isprintable():
                        print(f"\n[7] LSB STEG: Found {len(lsb_data)} bytes of text: {lsb_text[:100]!r}")
                    else:
                        print(f"\n[7] LSB STEG: {len(lsb_data)} bytes (binary, first 16: {lsb_data[:16].hex()})")
                except:
                    print(f"\n[7] LSB STEG: {len(lsb_data)} bytes (binary, first 16: {lsb_data[:16].hex()})")
            else:
                print(f"\n[7] LSB STEG: Empty (null at byte 0)")
        except:
            pass

    # 8. Strings
    strs = extract_strings(data, 8)
    if strs:
        interesting = [s for s in strs if not s.startswith(('http', 'xmlns', '<?xml', 'width', 'height'))]
        if interesting:
            print(f"\n[8] INTERESTING STRINGS ({len(interesting)} found, showing first 20):")
            for s in interesting[:20]:
                print(f"    {s!r}")

    # 9. Embedded files
    print(f"\n[9] EMBEDDED FILE SCAN:")
    markers = [
        (b'\xff\xd8\xff', 'JPEG'),
        (b'\x89PNG',      'PNG'),
        (b'PK\x03\x04',  'ZIP/DOCX'),
        (b'%PDF',         'PDF'),
        (b'RIFF',         'RIFF/WAV'),
        (b'\xff\xd9',     'JPEG EOI'),
    ]
    for magic, name in markers:
        positions = []
        pos = 0
        while pos < len(data):
            idx = data.find(magic, pos)
            if idx == -1:
                break
            positions.append(idx)
            pos = idx + 1
            if len(positions) > 10:
                break
        if positions:
            print(f"    {name}: found at offset(s) {positions[:5]}{'...' if len(positions)>5 else ''}")

    # 10. Check for appended data after JPEG
    if ext == '.jpg' and data[:3] == b'\xff\xd8\xff':
        eoi = data.find(b'\xff\xd9')
        if eoi > 0 and eoi + 2 < len(data):
            extra = len(data) - eoi - 2
            print(f"\n[10] APPENDED DATA: {extra} bytes after JPEG EOI at offset {eoi+2}")
            print(f"     Preview: {data[eoi+2:eoi+34].hex()}")

    print(f"\n{'═'*70}\n")


# ─── BRUTE FORCE ──────────────────────────────────────────────────────────────

def brute_vigenere(data: bytes, wordlist_path: str):
    """Try decoding with each key in wordlist, check if result is valid base64 → known file."""
    text = data.decode('utf-8', errors='ignore')
    with open(wordlist_path, 'r') as wf:
        words = [w.strip() for w in wf if w.strip() and not w.startswith('#')]

    print(f"Trying {len(words)} keys...")
    for key in words:
        try:
            dec = vigenere_alpha(text, key, decrypt=True)
            stripped = re.sub(r'\s', '', dec)
            padded = stripped + '=' * (-len(stripped) % 4)
            raw = base64.b64decode(padded)
            ext, desc = detect_file_type(raw)
            if ext != '.bin':
                print(f"  ✓ KEY={key!r} → {desc} ({ext}), {len(raw)} bytes")
        except:
            pass
    print("Done.")


# ─── COMMAND HANDLERS ─────────────────────────────────────────────────────────

def cmd_detect(args):
    data = read_input(args.file)
    ext, desc = detect_file_type(data)
    cur_ext = os.path.splitext(args.file)[1].lower() if args.file != '-' else ''

    print(f"File:        {args.file}")
    print(f"Size:        {len(data):,} bytes ({len(data)/1024:.1f} KB)")
    print(f"Detected:    {desc}")
    print(f"True ext:    {ext}")
    if cur_ext and cur_ext != ext:
        print(f"Current ext: {cur_ext} ← MISMATCH! Should be {ext}")
    ent = file_entropy(data)
    print(f"Entropy:     {ent:.4f} bits/byte — {entropy_assessment(ent)}")
    print(f"\nHeader hex:  {data[:16].hex()}")
    print(f"Header dump:")
    print(hexdump(data, 64))


def cmd_b64enc(args):
    data = read_input(args.file)
    result = base64.b64encode(data)
    write_output(result, args.output)


def cmd_b64dec(args):
    data = read_input(args.file)
    text = data.decode('utf-8', errors='ignore').strip()
    text = re.sub(r'\s', '', text)
    text += '=' * (-len(text) % 4)
    result = base64.b64decode(text)
    write_output(result, args.output)
    if not args.output:
        ext, desc = detect_file_type(result)
        print(f"\nDecoded: {len(result)} bytes → {desc} ({ext})")


def cmd_vigenc(args):
    data = read_input(args.file)
    text = data.decode('utf-8', errors='ignore')
    result = vigenere_alpha(text, args.key, decrypt=False)
    write_output(result.encode(), args.output)


def cmd_vigdec(args):
    data = read_input(args.file)
    text = data.decode('utf-8', errors='ignore')
    result = vigenere_alpha(text, args.key, decrypt=True)
    write_output(result.encode(), args.output)
    if not args.output:
        print(f"\nDecrypted preview: {result[:200]!r}")


def cmd_vig64enc(args):
    data = read_input(args.file)
    text = data.decode('utf-8', errors='ignore')
    result = vigenere_b64(text, args.key, decrypt=False)
    write_output(result.encode(), args.output)


def cmd_vig64dec(args):
    data = read_input(args.file)
    text = data.decode('utf-8', errors='ignore')
    result = vigenere_b64(text, args.key, decrypt=True)
    write_output(result.encode(), args.output)


def cmd_findkey(args):
    data = read_input(args.file)
    text = data.decode('utf-8', errors='ignore')

    header_hex = (args.header or '').lower().replace('0x', '').strip()
    if not header_hex and args.ftype:
        header_hex = KNOWN_HEADER_HEX.get(args.ftype.lower(), '')

    if not header_hex:
        print("Error: provide --header HEX or --type (e.g. jpg/png/pdf/zip/wav).")
        return

    if not re.fullmatch(r'[0-9a-fA-F]+', header_hex) or (len(header_hex) % 2 != 0):
        print(f"Error: invalid hex header: {header_hex!r}")
        return

    keys = find_vigenere_key(text, header_hex)
    if keys:
        print(f"Possible Vigenère key(s) for header 0x{header_hex}:")
        for k in keys:
            print(f"  → {k!r} (length {len(k)})")
            # Verify
            dec = vigenere_alpha(text, k, decrypt=True)
            stripped = re.sub(r'\s', '', dec)
            padded = stripped + '=' * (-len(stripped) % 4)
            try:
                raw = base64.b64decode(padded[:100])
                ext, desc = detect_file_type(raw)
                print(f"    Verify: decodes to {desc} ({ext})")
            except:
                print(f"    Verify: base64 decode failed")

        key_stream = _derive_vigenere_key_stream(text, header_hex)
        hint_key, hint_n = suggest_known_key(key_stream)
        if hint_key and hint_n >= 6:
            print(f"Likely full key (known-key hint): {hint_key} (prefix match {hint_n}/{len(hint_key)})")

        if args.explain:
            print()
            print(explain_vigenere_header_recovery(text, header_hex))
    else:
        print("Could not determine key. Try with a longer header.")


def cmd_xor(args):
    data = read_input(args.file)
    if args.key.startswith('0x') or (len(args.key) % 2 == 0 and all(c in '0123456789abcdefABCDEF' for c in args.key)):
        key = bytes.fromhex(args.key.replace('0x', ''))
    else:
        key = args.key.encode()
    result = xor_data(data, key)
    write_output(result, args.output)


def cmd_rot(args):
    data = read_input(args.file)
    text = data.decode('utf-8', errors='ignore')
    n = args.n or 13
    result = []
    for c in text:
        if c.isalpha():
            base = ord('A') if c.isupper() else ord('a')
            result.append(chr((ord(c) - base + n) % 26 + base))
        else:
            result.append(c)
    write_output(''.join(result).encode(), args.output)


def cmd_strings(args):
    data = read_input(args.file)
    min_len = args.n or 6
    strs = extract_strings(data, min_len)
    for s in strs:
        print(s)
    print(f"\n--- {len(strs)} strings found (min length {min_len}) ---")


def cmd_hex(args):
    data = read_input(args.file)
    print(hexdump(data, 256))


def cmd_lsb(args):
    data = read_input(args.file)
    result = extract_lsb(data)
    if result:
        write_output(result, args.output)
        if not args.output:
            try:
                text = result.decode('utf-8')
                print(f"LSB extracted ({len(result)} bytes): {text!r}")
            except:
                print(f"LSB extracted ({len(result)} bytes, binary): {result[:64].hex()}")
    else:
        print("LSB: No data found (null at byte 0)")


def cmd_jpeginject(args):
    data = read_input(args.file)
    result = inject_jpeg_header(data, minimal=args.minimal)
    write_output(result, args.output)
    if not args.output:
        ext, desc = detect_file_type(result)
        added = len(result) - len(data)
        if added > 0:
            print(f"\nInjected {added} header bytes → {desc} ({ext})")
        else:
            print(f"\nInput already had JPEG header → {desc} ({ext})")


def cmd_entropy(args):
    data = read_input(args.file)
    ent = file_entropy(data)
    print(f"Entropy: {ent:.4f} bits/byte — {entropy_assessment(ent)}")

    # Block entropy analysis
    block_size = max(256, len(data) // 50)
    print(f"\nBlock entropy (block size {block_size} bytes):")
    for i in range(0, len(data), block_size):
        block = data[i:i+block_size]
        bent = file_entropy(block)
        bar = '█' * int(bent * 4)
        print(f"  {i:>10d}: {bent:.3f} {bar}")


def cmd_search(args):
    data = read_input(args.file)
    pattern = args.pattern
    if all(c in '0123456789abcdefABCDEF' for c in pattern) and len(pattern) % 2 == 0:
        search = bytes.fromhex(pattern)
        mode = 'hex'
    else:
        search = pattern.encode()
        mode = 'ascii'

    print(f"Searching for {mode} pattern: {pattern!r}")
    pos = 0
    count = 0
    while pos < len(data):
        idx = data.find(search, pos)
        if idx == -1:
            break
        context = data[max(0,idx-8):idx+len(search)+8]
        print(f"  Offset {idx} (0x{idx:x}): {context.hex()}")
        pos = idx + 1
        count += 1
        if count > 50:
            print("  ... (truncated)")
            break
    print(f"\n{count} match(es) found.")


def cmd_chain(args):
    data = read_input(args.file)
    result = run_chain(data, args.recipe)
    write_output(result, args.output)
    if not args.output:
        ext, desc = detect_file_type(result)
        print(f"\nResult: {len(result)} bytes → {desc} ({ext})")


def cmd_auto(args):
    data = read_input(args.file)
    auto_analyze(data, args.file)


def cmd_brutevig(args):
    data = read_input(args.file)
    brute_vigenere(data, args.wordlist)


def cmd_md(args):
    print_file_metadata(args.file)


# ─── I/O HELPERS ──────────────────────────────────────────────────────────────

def read_input(path: str) -> bytes:
    if path == '-':
        return sys.stdin.buffer.read()
    # Strip surrounding quotes (Windows users sometimes pass "C:\path\file")
    if len(path) >= 2 and path[0] in ('"', "'") and path[-1] == path[0]:
        path = path[1:-1]
    with open(path, 'rb') as f:
        return f.read()


def write_output(data: bytes, output_path: str = None):
    if output_path:
        with open(output_path, 'wb') as f:
            f.write(data)
        ext, desc = detect_file_type(data)
        print(f"Written {len(data):,} bytes to {output_path} [{desc}]")
    else:
        # Only print to stdout if it looks like text
        try:
            if len(data) < 4096:
                text = data.decode('utf-8')
                if text.isprintable() or all(c.isprintable() or c in '\n\r\t' for c in text):
                    sys.stdout.write(text)
                    if not text.endswith('\n'):
                        sys.stdout.write('\n')
                    return
        except:
            pass
        # Binary data - just print stats
        if not sys.stdout.isatty():
            sys.stdout.buffer.write(data)
        else:
            ext, desc = detect_file_type(data)
            print(f"[Binary output: {len(data):,} bytes, {desc}]")
            print(f"Use -o <file> to save. Preview:")
            print(hexdump(data, 64))


# ─── INTERACTIVE PLAYGROUND ───────────────────────────────────────────────────

class PlaygroundState:
    """Snapshot of data at a point in the pipeline."""
    def __init__(self, data: bytes, op_name: str, detail: str = ''):
        self.data = data
        self.op_name = op_name
        self.detail = detail
        self.timestamp = datetime.now().strftime('%H:%M:%S')

    def summary(self) -> str:
        ext, desc = detect_file_type(self.data)
        return f"{self.op_name}" + (f" ({self.detail})" if self.detail else "") + f" → {len(self.data):,}B [{desc}]"


# ─── EXTERNAL STEG HELPERS ────────────────────────────────────────────────────

def _check_command(cmd: str) -> bool:
    """Return True if `cmd` is available on PATH."""
    return shutil.which(cmd) is not None


def _run_zsteg(pg) -> None:
    """Run zsteg on the current buffer (PNG/BMP). Reads only — doesn't modify buffer."""
    if not _check_command('zsteg'):
        pg.c('red', '')  # just for reference
        print(f"    {pg.c('red', '✗')} zsteg not found.")
        print(f"    {pg.c('yellow', '→')} Install Ruby first:  https://www.ruby-lang.org/en/downloads/")
        print(f"    {pg.c('yellow', '→')} Then run:            gem install zsteg")
        return

    # On some Windows setups `where/shutil.which` can find zsteg, but process
    # launch still fails (missing Ruby runtime / broken PATH association).
    try:
        subprocess.run(
            ['zsteg', '--help'],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )
    except (FileNotFoundError, OSError):
        print(f"    {pg.c('red', '✗')} zsteg is not runnable from this shell.")
        print(f"    {pg.c('yellow', '→')} Install Ruby first:  https://www.ruby-lang.org/en/downloads/")
        print(f"    {pg.c('yellow', '→')} Then run:            gem install zsteg")
        print(f"    {pg.c('yellow', '→')} After install, restart your terminal.")
        return

    ext, _ = detect_file_type(pg.data)
    if ext not in ('.png', '.bmp'):
        ans = pg.prompt_input(f"Buffer looks like {ext}, zsteg works best on PNG/BMP. Continue? (y/n)", "y")
        if ans.lower() != 'y':
            return

    # Write buffer to a temp file so zsteg can read it
    import tempfile
    suffix = '.png' if ext == '.png' else ('.bmp' if ext == '.bmp' else '.png')
    with tempfile.NamedTemporaryFile(suffix=suffix, delete=False) as tf:
        tf.write(pg.data)
        tmp_path = tf.name

    mode_choice = pg.prompt_input("Mode: (1) all channels  (2) specific channel  (3) extract channel", "1")
    cmd = ['zsteg']
    detail = 'all'

    try:
        if mode_choice == '2':
            chan = pg.prompt_input("Channel (e.g. b1,rgb,lsb)", "b1,rgb,lsb")
            cmd += ['-c', chan, tmp_path]
            detail = chan
        elif mode_choice == '3':
            chan = pg.prompt_input("Channel to extract (e.g. b1,rgb,lsb)", "b1,rgb,lsb")
            cmd += ['-E', chan, tmp_path]
            detail = f"extract:{chan}"
        else:
            cmd += ['-a', tmp_path]   # -a = all channels

        print(f"\n    {pg.c('dim', '─'*56)}")
        try:
            result = subprocess.run(cmd, capture_output=True, text=True)
        except (FileNotFoundError, OSError):
            print(f"    {pg.c('red', '✗')} Could not launch zsteg (runtime not available).")
            print(f"    {pg.c('yellow', '→')} Install Ruby + zsteg, then reopen terminal:")
            print(f"    {pg.c('yellow', '→')}   gem install zsteg")
            return
        output = result.stdout + result.stderr

        if not output.strip():
            print(f"    {pg.c('dim', 'zsteg found nothing.')}")
        else:
            for line in output.strip().splitlines():
                print(f"    {line}")

            # Offer to load the raw extracted bytes if we ran -E
            if mode_choice == '3' and result.stdout:
                raw = result.stdout.encode('latin-1', errors='replace')
                ans = pg.prompt_input("Load extracted bytes into buffer? (y/n)", "y")
                if ans.lower() == 'y':
                    pg.push(raw, 'zsteg', detail)
                    ext2, desc2 = detect_file_type(raw)
                    print(f"    {pg.c('green', '✓')} Loaded {len(raw):,} bytes → {desc2}")

        print(f"    {pg.c('dim', '─'*56)}\n")
    finally:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass


def _run_steghide(pg) -> 'bytes | None':
    """Run steghide extract on the current buffer. Returns extracted bytes or None."""
    if not _check_command('steghide'):
        print(f"    {pg.c('red', '✗')} steghide not found.")
        print(f"    {pg.c('yellow', '→')} Linux:   sudo apt install steghide")
        print(f"    {pg.c('yellow', '→')} Windows: https://steghide.sourceforge.net/")
        print(f"    {pg.c('yellow', '→')} macOS:   brew install steghide")
        return None

    # Same defensive launch check as zsteg.
    try:
        subprocess.run(
            ['steghide', '--version'],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )
    except (FileNotFoundError, OSError):
        print(f"    {pg.c('red', '✗')} steghide is not runnable from this shell.")
        print(f"    {pg.c('yellow', '→')} Linux:   sudo apt install steghide")
        print(f"    {pg.c('yellow', '→')} Windows: https://steghide.sourceforge.net/")
        print(f"    {pg.c('yellow', '→')} macOS:   brew install steghide")
        return None

    ext, _ = detect_file_type(pg.data)
    if ext not in ('.jpg', '.bmp', '.wav', '.au'):
        ans = pg.prompt_input(
            f"Buffer looks like {ext}, steghide supports JPEG/BMP/WAV/AU. Continue? (y/n)", "y")
        if ans.lower() != 'y':
            return None

    password = pg.prompt_input("Steghide password (leave blank for no password)", "")

    import tempfile
    ext_map = {'.jpg': '.jpg', '.bmp': '.bmp', '.wav': '.wav', '.au': '.au'}
    suffix = ext_map.get(ext, '.jpg')

    with tempfile.NamedTemporaryFile(suffix=suffix, delete=False) as tf:
        tf.write(pg.data)
        tmp_in = tf.name

    tmp_out = tmp_in + '.extracted'

    cmd = [
        'steghide', 'extract',
        '-sf', tmp_in,
        '-xf', tmp_out,
        '-p', password,
        '-f',   # force overwrite
    ]

    try:
        try:
            result = subprocess.run(cmd, capture_output=True, text=True)
        except (FileNotFoundError, OSError):
            print(f"    {pg.c('red', '✗')} Could not launch steghide (not executable in current PATH).")
            return None
        output = (result.stdout + result.stderr).strip()

        for line in output.splitlines():
            print(f"    {line}")

        if result.returncode == 0 and os.path.exists(tmp_out):
            with open(tmp_out, 'rb') as f:
                data = f.read()
            ext2, desc2 = detect_file_type(data)
            print(f"    {pg.c('green', '✓')} Extracted {len(data):,} bytes → {desc2}")
            return data
        else:
            print(f"    {pg.c('red', '✗')} steghide extraction failed (wrong password?)")
            return None
    finally:
        for p in (tmp_in, tmp_out):
            try:
                os.unlink(p)
            except OSError:
                pass


class ForensicPlayground:
    """Interactive forensic analysis playground with undo, history, and export."""

    COLORS = {
        'reset':   '\033[0m',
        'bold':    '\033[1m',
        'dim':     '\033[2m',
        'red':     '\033[91m',
        'green':   '\033[92m',
        'yellow':  '\033[93m',
        'blue':    '\033[94m',
        'magenta': '\033[95m',
        'cyan':    '\033[96m',
        'white':   '\033[97m',
        'bg_blue': '\033[44m',
        'bg_gray': '\033[100m',
    }

    def __init__(self, filepath: str = None):
        self.history: list[PlaygroundState] = []  # full history (completed)
        self.binned: list[PlaygroundState] = []   # discarded states
        self.filepath = filepath

        if filepath:
            data = read_input(filepath)
            self.history.append(PlaygroundState(data, 'LOAD', filepath))
        else:
            self.history.append(PlaygroundState(b'', 'EMPTY', 'no file loaded'))

        self.running = True
        term_w = shutil.get_terminal_size((80, 24)).columns
        self.term_w = min(term_w, 120)

    # ── helpers ──

    def c(self, color: str, text: str) -> str:
        return f"{self.COLORS.get(color, '')}{text}{self.COLORS['reset']}"

    @property
    def current(self) -> PlaygroundState:
        return self.history[-1]

    @property
    def data(self) -> bytes:
        return self.current.data

    def push(self, data: bytes, op_name: str, detail: str = ''):
        self.history.append(PlaygroundState(data, op_name, detail))

    def prompt_input(self, prompt: str, default: str = '') -> str:
        hint = f" [{default}]" if default else ""
        try:
            val = input(f"    {self.c('cyan', '?')} {prompt}{hint}: ").strip()
            if not val:
                return default
            # Strip surrounding quotes that Windows users paste (e.g. "C:\path\file")
            if len(val) >= 2 and val[0] in ('"', "'") and val[-1] == val[0]:
                val = val[1:-1].strip()
            # Normalise path separators
            val = os.path.normpath(val) if os.sep in val or '/' in val else val
            return val
        except (EOFError, KeyboardInterrupt):
            print()
            return default

    def prompt_choice(self, prompt: str, choices: list) -> str:
        try:
            val = input(f"    {self.c('cyan', '?')} {prompt}: ").strip().lower()
            return val
        except (EOFError, KeyboardInterrupt):
            print()
            return ''

    # ── display ──

    def show_banner(self):
        w = self.term_w
        print(f"\n{self.c('bold', self.c('blue', '╔' + '═'*(w-2) + '╗'))}")
        title = "FORENSIC CHEF — Interactive Playground"
        pad = (w - 2 - len(title)) // 2
        print(f"{self.c('bold', self.c('blue', '║'))}{' '*pad}{self.c('bold', self.c('yellow', title))}{' '*(w-2-pad-len(title))}{self.c('bold', self.c('blue', '║'))}")
        print(f"{self.c('bold', self.c('blue', '╚' + '═'*(w-2) + '╝'))}")

    def show_status(self):
        ext, desc = detect_file_type(self.data)
        ent = file_entropy(self.data[:8192]) if self.data else 0.0
        step = len(self.history) - 1
        print(f"\n  {self.c('dim', '─'*60)}")
        print(f"  {self.c('bold', 'Buffer:')} {len(self.data):,} bytes │ {self.c('green', desc)} ({ext}) │ Entropy: {ent:.2f} │ Step {step}")
        if len(self.data) > 0:
            # Quick preview
            try:
                text = self.data[:80].decode('utf-8')
                if all(c.isprintable() or c in '\n\r\t' for c in text):
                    preview = text.replace('\n', '↵').replace('\r', '').replace('\t', '→')
                    if len(self.data) > 80:
                        preview += '…'
                    print(f"  {self.c('dim', 'Preview:')} {preview}")
                else:
                    print(f"  {self.c('dim', 'Hex:')} {self.data[:32].hex()}")
            except:
                print(f"  {self.c('dim', 'Hex:')} {self.data[:32].hex()}")
        print(f"  {self.c('dim', '─'*60)}")

    def show_main_menu(self):
        print(f"""
  {self.c('bold', self.c('yellow', 'A'))} │ {self.c('bold', 'Transform')}       Apply an operation to the buffer
  {self.c('bold', self.c('yellow', 'B'))} │ {self.c('bold', 'Export/View')}     Save, view, hexdump, detect current buffer
  {self.c('bold', self.c('yellow', 'C'))} │ {self.c('bold', 'Undo/History')}   Undo, revert, view history, bin a step
  {self.c('bold', self.c('yellow', 'D'))} │ {self.c('bold', 'Load/Info')}      Load new file, auto-analyze, strings, search
  {self.c('bold', self.c('yellow', 'CF'))}│ {self.c('bold', 'CyberChef URL')}  Export current recipe as CyberChef URL
  {self.c('bold', self.c('yellow', 'Q'))} │ {self.c('bold', 'Quit')}           Show pipeline summary and exit
""")

    def show_transform_menu(self):
        print(f"""
  {self.c('bold', self.c('cyan', 'TRANSFORM OPERATIONS:'))}

  {self.c('yellow', 'A1')}  Base64 decode              {self.c('yellow', 'A2')}  Base64 encode
  {self.c('yellow', 'A3')}  Vigenère decrypt (alpha)    {self.c('yellow', 'A4')}  Vigenère encrypt (alpha)
  {self.c('yellow', 'A5')}  Vigenère decrypt (b64/64)   {self.c('yellow', 'A6')}  Vigenère encrypt (b64/64)
  {self.c('yellow', 'A7')}  XOR with key                {self.c('yellow', 'A8')}  ROT-N (default 13)
  {self.c('yellow', 'A9')}  Reverse bytes               {self.c('yellow', 'A10')} LSB steg extract
  {self.c('yellow', 'A11')} Hex encode                  {self.c('yellow', 'A12')} Hex decode (unhex)
  {self.c('yellow', 'A13')} Head (first N bytes)        {self.c('yellow', 'A14')} Tail (last N bytes)
    {self.c('yellow', 'A15')} Strip first N bytes         {self.c('yellow', 'A16')} Find Vigenère key (guided)
  {self.c('yellow', 'A17')} Chain recipe (pipe ops)     {self.c('yellow', 'A18')} Brute Vigenère (wordlist)
  {self.c('yellow', 'A19')} zsteg (PNG/BMP analysis)    {self.c('yellow', 'A20')} steghide extract (password)
    {self.c('yellow', 'A21')} Inject JPEG header

  {self.c('dim', 'Type the code (e.g. A1) or press Enter to go back')}
""")

    def show_export_menu(self):
        print(f"""
  {self.c('bold', self.c('cyan', 'EXPORT / VIEW:'))}

  {self.c('yellow', 'B1')}  Save to file                {self.c('yellow', 'B2')}  Save as .bin
  {self.c('yellow', 'B3')}  Hexdump (first 256 bytes)   {self.c('yellow', 'B4')}  Hexdump (full, max 4KB)
  {self.c('yellow', 'B5')}  Detect file type             {self.c('yellow', 'B6')}  Show entropy
  {self.c('yellow', 'B7')}  Print as text (first 2KB)   {self.c('yellow', 'B8')}  Print raw (to stdout)
  {self.c('yellow', 'B9')}  Copy hex to clipboard        {self.c('yellow', 'B10')} Show file size

  {self.c('dim', 'Type the code (e.g. B1) or press Enter to go back')}
""")

    def show_history_menu(self):
        print(f"""
  {self.c('bold', self.c('cyan', 'UNDO / HISTORY:'))}

  {self.c('yellow', 'C1')}  Undo last operation          {self.c('yellow', 'C2')}  Undo last N operations
  {self.c('yellow', 'C3')}  Revert to step N             {self.c('yellow', 'C4')}  Show full history
  {self.c('yellow', 'C5')}  Bin (discard) last step      {self.c('yellow', 'C6')}  View binned items
  {self.c('yellow', 'C7')}  Restore from bin             {self.c('yellow', 'C8')}  Compare with step N

  {self.c('dim', 'Type the code (e.g. C1) or press Enter to go back')}
""")

    def show_load_menu(self):
        print(f"""
  {self.c('bold', self.c('cyan', 'LOAD / ANALYZE:'))}

  {self.c('yellow', 'D1')}  Load a new file              {self.c('yellow', 'D2')}  Auto-analyze current buffer
  {self.c('yellow', 'D3')}  Extract strings              {self.c('yellow', 'D4')}  Search for pattern
  {self.c('yellow', 'D5')}  Embedded file scan           {self.c('yellow', 'D6')}  Block entropy map
    {self.c('yellow', 'D7')}  Load from text input         {self.c('yellow', 'D8')}  Load from hex input
    {self.c('yellow', 'D9')}  Metadata report (MD)

  {self.c('dim', 'Type the code (e.g. D1) or press Enter to go back')}
""")

    def show_pipeline_summary(self):
        """Show the complete pipeline when user quits."""
        w = self.term_w
        print(f"\n{self.c('bold', self.c('green', '╔' + '═'*(w-2) + '╗'))}")
        title = "PIPELINE SUMMARY"
        pad = (w - 2 - len(title)) // 2
        print(f"{self.c('bold', self.c('green', '║'))}{' '*pad}{self.c('bold', self.c('white', title))}{' '*(w-2-pad-len(title))}{self.c('bold', self.c('green', '║'))}")
        print(f"{self.c('bold', self.c('green', '╠' + '═'*(w-2) + '╣'))}")

        for i, state in enumerate(self.history):
            marker = self.c('green', '●') if i == len(self.history) - 1 else self.c('dim', '○')
            step_str = f"  {marker} Step {i}: [{state.timestamp}] {state.summary()}"
            print(f"{self.c('bold', self.c('green', '║'))} {step_str}")
            if i < len(self.history) - 1:
                print(f"{self.c('bold', self.c('green', '║'))}   {self.c('dim', '↓')}")

        print(f"{self.c('bold', self.c('green', '╠' + '═'*(w-2) + '╣'))}")

        # Recipe string
        ops = [s.op_name + (f":{s.detail}" if s.detail and s.op_name != 'LOAD' else '') for s in self.history[1:]]
        if ops:
            recipe = ' | '.join(ops)
            print(f"{self.c('bold', self.c('green', '║'))}  {self.c('bold', 'Recipe:')} {recipe}")
        else:
            print(f"{self.c('bold', self.c('green', '║'))}  {self.c('dim', 'No operations applied.')}")

        # Final buffer info
        ext, desc = detect_file_type(self.data)
        print(f"{self.c('bold', self.c('green', '║'))}  {self.c('bold', 'Final:')} {len(self.data):,} bytes → {desc} ({ext})")

        if self.binned:
            print(f"{self.c('bold', self.c('green', '║'))}  {self.c('dim', f'Binned: {len(self.binned)} discarded step(s)')}")

        print(f"{self.c('bold', self.c('green', '╚' + '═'*(w-2) + '╝'))}\n")

    def write_session_log(self) -> str:
        """Write a detailed session log to disk and return the path."""
        log_dir = os.path.join(_SCRIPT_DIR, 'session_logs')
        os.makedirs(log_dir, exist_ok=True)
        ts = datetime.now().strftime('%Y%m%d_%H%M%S')
        log_path = os.path.join(log_dir, f'forensic_chef_session_{ts}.log')

        with open(log_path, 'w', encoding='utf-8') as f:
            f.write("Forensic Chef Interactive Session Log\n")
            f.write("=" * 44 + "\n")
            f.write(f"Generated: {datetime.now().isoformat(timespec='seconds')}\n")
            f.write(f"Script dir: {_SCRIPT_DIR}\n")
            f.write(f"Initial input: {self.filepath or '<none>'}\n")
            f.write(f"Final step: {len(self.history)-1}\n")
            f.write(f"Final size: {len(self.data):,} bytes\n")
            ext, desc = detect_file_type(self.data)
            f.write(f"Final type: {desc} ({ext})\n")
            f.write("\n")

            f.write("Steps performed:\n")
            for i, state in enumerate(self.history):
                f.write(f"  [{i}] [{state.timestamp}] {state.summary()}\n")

            if self.binned:
                f.write("\nBinned/undone steps:\n")
                for i, state in enumerate(self.binned):
                    f.write(f"  [{i}] [{state.timestamp}] {state.summary()}\n")

            ops = [s.op_name + (f":{s.detail}" if s.detail and s.op_name != 'LOAD' else '') for s in self.history[1:]]
            f.write("\nRecipe:\n")
            f.write((" | ".join(ops) if ops else "<no operations>") + "\n")

        return log_path

    # ── transform handlers ──

    def handle_transform(self, code: str):
        code = code.upper()
        try:
            if code == 'A1':   # Base64 decode
                text = self.data.decode('utf-8', errors='ignore').strip()
                text = re.sub(r'\s', '', text)
                text += '=' * (-len(text) % 4)
                result = base64.b64decode(text)
                self.push(result, 'b64dec')
                ext, desc = detect_file_type(result)
                print(f"    {self.c('green', '✓')} Base64 decoded: {len(result):,} bytes → {desc}")

            elif code == 'A2':   # Base64 encode
                result = base64.b64encode(self.data)
                self.push(result, 'b64enc')
                print(f"    {self.c('green', '✓')} Base64 encoded: {len(result):,} bytes")

            elif code == 'A3':   # Vigenère decrypt (alpha)
                key = self.prompt_input("Vigenère key", _DEFAULT_VIG_KEY)
                if not key: return
                text = self.data.decode('utf-8', errors='ignore')
                result = vigenere_alpha(text, key, decrypt=True).encode()
                self.push(result, 'vigdec', key)
                print(f"    {self.c('green', '✓')} Vigenère decrypted (key={key!r})")

            elif code == 'A4':   # Vigenère encrypt (alpha)
                key = self.prompt_input("Vigenère key", _DEFAULT_VIG_KEY)
                if not key: return
                text = self.data.decode('utf-8', errors='ignore')
                result = vigenere_alpha(text, key, decrypt=False).encode()
                self.push(result, 'vigenc', key)
                print(f"    {self.c('green', '✓')} Vigenère encrypted (key={key!r})")

            elif code == 'A5':   # Vigenère decrypt (b64)
                key = self.prompt_input("Vigenère key", _DEFAULT_VIG_KEY)
                if not key: return
                text = self.data.decode('utf-8', errors='ignore')
                result = vigenere_b64(text, key, decrypt=True).encode()
                self.push(result, 'vig64dec', key)
                print(f"    {self.c('green', '✓')} Vigenère b64 decrypted (key={key!r})")

            elif code == 'A6':   # Vigenère encrypt (b64)
                key = self.prompt_input("Vigenère key", _DEFAULT_VIG_KEY)
                if not key: return
                text = self.data.decode('utf-8', errors='ignore')
                result = vigenere_b64(text, key, decrypt=False).encode()
                self.push(result, 'vig64enc', key)
                print(f"    {self.c('green', '✓')} Vigenère b64 encrypted (key={key!r})")

            elif code == 'A7':   # XOR
                key_str = self.prompt_input("XOR key (hex like 'ff' or ascii)")
                if not key_str: return
                if key_str.startswith('0x') or (len(key_str) % 2 == 0 and all(c in '0123456789abcdefABCDEF' for c in key_str)):
                    key = bytes.fromhex(key_str.replace('0x', ''))
                else:
                    key = key_str.encode()
                result = xor_data(self.data, key)
                self.push(result, 'xor', key_str)
                print(f"    {self.c('green', '✓')} XOR applied (key={key_str!r})")

            elif code == 'A8':   # ROT-N
                n_str = self.prompt_input("Rotation amount", "13")
                n = int(n_str) if n_str else 13
                text = self.data.decode('utf-8', errors='ignore')
                result = []
                for ch in text:
                    if ch.isalpha():
                        b = ord('A') if ch.isupper() else ord('a')
                        result.append(chr((ord(ch) - b + n) % 26 + b))
                    else:
                        result.append(ch)
                out = ''.join(result).encode()
                self.push(out, 'rot', str(n))
                print(f"    {self.c('green', '✓')} ROT-{n} applied")

            elif code == 'A9':   # Reverse
                result = self.data[::-1]
                self.push(result, 'rev')
                print(f"    {self.c('green', '✓')} Bytes reversed")

            elif code == 'A10':  # LSB
                result = extract_lsb(self.data)
                if result:
                    self.push(result, 'lsb')
                    try:
                        txt = result.decode('utf-8')
                        print(f"    {self.c('green', '✓')} LSB extracted: {len(result)} bytes → {txt[:80]!r}")
                    except:
                        print(f"    {self.c('green', '✓')} LSB extracted: {len(result)} bytes (binary)")
                else:
                    print(f"    {self.c('red', '✗')} LSB: no data (null at byte 0)")

            elif code == 'A11':  # Hex encode
                result = self.data.hex().encode()
                self.push(result, 'hex')
                print(f"    {self.c('green', '✓')} Hex encoded: {len(result)} bytes")

            elif code == 'A12':  # Hex decode
                text = self.data.decode('utf-8', errors='ignore').strip()
                text = re.sub(r'\s', '', text)
                result = bytes.fromhex(text)
                self.push(result, 'unhex')
                print(f"    {self.c('green', '✓')} Hex decoded: {len(result)} bytes")

            elif code == 'A13':  # Head
                n_str = self.prompt_input("Number of bytes", "256")
                n = int(n_str) if n_str else 256
                result = self.data[:n]
                self.push(result, 'head', str(n))
                print(f"    {self.c('green', '✓')} Kept first {n} bytes")

            elif code == 'A14':  # Tail
                n_str = self.prompt_input("Number of bytes", "256")
                n = int(n_str) if n_str else 256
                result = self.data[-n:]
                self.push(result, 'tail', str(n))
                print(f"    {self.c('green', '✓')} Kept last {n} bytes")

            elif code == 'A15':  # Strip first N
                n_str = self.prompt_input("Bytes to strip from start", "4")
                n = int(n_str) if n_str else 4
                result = self.data[n:]
                self.push(result, 'strip', str(n))
                print(f"    {self.c('green', '✓')} Stripped first {n} bytes")

            elif code == 'A16':  # Find Vigenère key
                hint = self.prompt_input(
                    "Known type or header hex (e.g. jpg / png / ffd8ffe0)",
                    "jpg"
                )
                if not hint:
                    return

                hint_l = hint.lower().replace('0x', '').strip()
                header_hex = KNOWN_HEADER_HEX.get(hint_l, hint_l)
                if not re.fullmatch(r'[0-9a-fA-F]+', header_hex) or (len(header_hex) % 2 != 0):
                    print(f"    {self.c('red', '✗')} Invalid header/type: {hint!r}")
                    return

                text = self.data.decode('utf-8', errors='ignore')
                cur_ext, _ = detect_file_type(self.data)
                printable = sum(1 for c in text if c.isprintable() or c in '\n\r\t') / max(len(text), 1)
                if cur_ext not in ('.txt', '.b64') or printable < 0.7:
                    print(f"    {self.c('yellow', '!')} Buffer does not look like text/base64.")
                    print(f"    {self.c('yellow', '!')} Tip: run key recovery before raw b64 decode.")
                    go = self.prompt_input("Continue anyway? (y/n)", "n")
                    if go.lower() != 'y':
                        return

                keys = find_vigenere_key(text, header_hex)
                if keys:
                    print(f"    {self.c('green', '✓')} Possible key(s):")
                    for k in keys:
                        print(f"      → {self.c('bold', repr(k))} (length {len(k)})")
                    print(f"    {self.c('green', '✓')} Best guess: {self.c('bold', keys[0])}")
                    key_stream = _derive_vigenere_key_stream(text, header_hex)
                    hint_key, hint_n = suggest_known_key(key_stream)
                    if hint_key and hint_n >= 6:
                        print(f"    {self.c('green', '✓')} Likely full key: {self.c('bold', hint_key)}")
                        print(f"    {self.c('dim', f'  (prefix match {hint_n}/{len(hint_key)})')}")
                    show = self.prompt_input("Show step-by-step comparison? (y/n)", "y")
                    if show.lower() == 'y':
                        print()
                        for line in explain_vigenere_header_recovery(text, header_hex).splitlines():
                            print(f"    {line}")
                else:
                    print(f"    {self.c('red', '✗')} Could not determine key")
                return  # Don't modify buffer

            elif code == 'A17':  # Chain recipe
                recipe = self.prompt_input("Recipe (e.g. vigdec:KEY | b64dec)")
                if not recipe: return
                result = run_chain(self.data, recipe)
                self.push(result, 'chain', recipe)
                ext, desc = detect_file_type(result)
                print(f"    {self.c('green', '✓')} Chain complete: {len(result):,} bytes → {desc}")

            elif code == 'A18':  # Brute Vigenère
                wl_path = self.prompt_input("Wordlist path", "wordlist.txt")
                if not wl_path or not os.path.exists(wl_path): 
                    print(f"    {self.c('red', '✗')} Wordlist not found: {wl_path}")
                    return
                text = self.data.decode('utf-8', errors='ignore')
                with open(wl_path, 'r') as wf:
                    words = [w.strip() for w in wf if w.strip() and not w.startswith('#')]
                print(f"    Trying {len(words)} keys...")
                found = []
                for key in words:
                    try:
                        dec = vigenere_alpha(text, key, decrypt=True)
                        stripped = re.sub(r'\s', '', dec)
                        padded = stripped + '=' * (-len(stripped) % 4)
                        raw = base64.b64decode(padded)
                        ext, desc = detect_file_type(raw)
                        if ext != '.bin':
                            print(f"    {self.c('green', '✓')} KEY={key!r} → {desc} ({ext})")
                            found.append((key, raw, desc))
                    except:
                        pass
                if not found:
                    print(f"    {self.c('dim', 'No valid decodes found')}")
                elif len(found) == 1:
                    key, raw, desc = found[0]
                    use = self.prompt_input(f"Load result from key {key!r}? (y/n)", "y")
                    if use.lower() == 'y':
                        self.push(raw, 'brutevig', key)
                return  # Don't auto-push

            elif code == 'A19':  # zsteg
                _run_zsteg(self)
                return  # zsteg only reads, doesn't modify buffer

            elif code == 'A20':  # steghide extract with password
                result = _run_steghide(self)
                if result is not None:
                    self.push(result, 'steghide')
                return

            elif code == 'A21':  # Inject JPEG header
                mode = self.prompt_input("Mode: full JFIF header or minimal? (full/min)", "full")
                minimal = mode.strip().lower().startswith('m')
                result = inject_jpeg_header(self.data, minimal=minimal)
                added = len(result) - len(self.data)
                self.push(result, 'jpeginject', 'minimal' if minimal else 'full')
                if added > 0:
                    print(f"    {self.c('green', '✓')} Injected {added} header bytes")
                else:
                    print(f"    {self.c('yellow', '!')} Buffer already looked like JPEG")
                return

            else:
                print(f"    {self.c('red', '✗')} Unknown code: {code}")
                return

        except Exception as e:
            print(f"    {self.c('red', '✗')} Error: {e}")

    # ── export handlers ──

    def handle_export(self, code: str):
        code = code.upper()
        try:
            if code == 'B1':   # Save to file
                ext, desc = detect_file_type(self.data)
                # Auto-generate a default path: <script_dir>/output_<step>.<ext>
                default_name = os.path.join(
                    _SCRIPT_DIR,
                    f"output_step{len(self.history)-1}{ext}"
                )
                path = self.prompt_input("Output file path (Enter = auto)", default_name)
                if not path:
                    path = default_name
                with open(path, 'wb') as f:
                    f.write(self.data)
                print(f"    {self.c('green', '✓')} Saved {len(self.data):,} bytes to {path} [{desc}]")

            elif code == 'B2':   # Save as .bin
                default_name = os.path.join(_SCRIPT_DIR, f"output_step{len(self.history)-1}")
                name = self.prompt_input("Filename without extension (Enter = auto)", default_name)
                path = (name or default_name) + '.bin'
                with open(path, 'wb') as f:
                    f.write(self.data)
                print(f"    {self.c('green', '✓')} Saved {len(self.data):,} bytes to {path}")

            elif code == 'B3':   # Hexdump 256
                print(f"\n{hexdump(self.data, 256)}\n")

            elif code == 'B4':   # Hexdump full
                limit = min(len(self.data), 4096)
                print(f"\n{hexdump(self.data, limit)}\n")
                if len(self.data) > limit:
                    print(f"    {self.c('dim', f'(showing {limit} of {len(self.data):,} bytes)')}")

            elif code == 'B5':   # Detect
                ext, desc = detect_file_type(self.data)
                ent = file_entropy(self.data)
                print(f"    Type:    {desc} ({ext})")
                print(f"    Size:    {len(self.data):,} bytes")
                print(f"    Entropy: {ent:.4f} bits/byte — {entropy_assessment(ent)}")
                print(f"    Header:  {self.data[:16].hex()}")

            elif code == 'B6':   # Entropy
                ent = file_entropy(self.data)
                print(f"    Entropy: {ent:.4f} bits/byte — {entropy_assessment(ent)}")
                # Mini bar chart
                block_size = max(256, len(self.data) // 20)
                for i in range(0, min(len(self.data), block_size * 20), block_size):
                    block = self.data[i:i+block_size]
                    bent = file_entropy(block)
                    bar = '█' * int(bent * 5)
                    print(f"    {i:>10d}: {bent:.3f} {bar}")

            elif code == 'B7':   # Print text
                try:
                    text = self.data[:2048].decode('utf-8')
                    print(f"\n{text}")
                    if len(self.data) > 2048:
                        print(f"\n    {self.c('dim', f'(showing 2KB of {len(self.data):,} bytes)')}")
                except:
                    print(f"    {self.c('red', '✗')} Not valid UTF-8. Use B3 for hexdump.")

            elif code == 'B8':   # Raw stdout
                sys.stdout.buffer.write(self.data)
                sys.stdout.buffer.flush()
                print()

            elif code == 'B9':   # Copy hex to clipboard
                hex_str = self.data.hex()
                if _pyperclip is not None:
                    try:
                        _pyperclip.copy(hex_str)
                        print(f"    {self.c('green', '✓')} Copied {len(hex_str)} hex chars to clipboard")
                    except Exception as e:
                        print(f"    {self.c('red', '✗')} Clipboard error: {e}")
                        print(f"    Hex: {hex_str[:256]}{'...' if len(hex_str) > 256 else ''}")
                else:
                    print(f"    Hex: {hex_str[:256]}{'...' if len(hex_str) > 256 else ''}")
                    print(f"    {self.c('dim', '(pyperclip not available — showing first 256 chars)')}")

            elif code == 'B10':  # File size
                sz = len(self.data)
                print(f"    {sz:,} bytes | {sz/1024:.1f} KB | {sz/1024/1024:.2f} MB")

            else:
                print(f"    {self.c('red', '✗')} Unknown code: {code}")

        except Exception as e:
            print(f"    {self.c('red', '✗')} Error: {e}")

    # ── history/undo handlers ──

    def handle_history(self, code: str):
        code = code.upper()
        try:
            if code == 'C1':   # Undo last
                if len(self.history) <= 1:
                    print(f"    {self.c('red', '✗')} Nothing to undo (at initial state)")
                    return
                removed = self.history.pop()
                self.binned.append(removed)
                print(f"    {self.c('green', '✓')} Undid: {removed.summary()}")

            elif code == 'C2':   # Undo last N
                n_str = self.prompt_input("How many steps to undo?", "1")
                n = int(n_str) if n_str else 1
                n = min(n, len(self.history) - 1)
                if n <= 0:
                    print(f"    {self.c('red', '✗')} Nothing to undo")
                    return
                for _ in range(n):
                    removed = self.history.pop()
                    self.binned.append(removed)
                print(f"    {self.c('green', '✓')} Undid {n} step(s). Now at step {len(self.history)-1}")

            elif code == 'C3':   # Revert to step N
                self._show_history_list()
                n_str = self.prompt_input("Revert to step #")
                if not n_str: return
                n = int(n_str)
                if n < 0 or n >= len(self.history):
                    print(f"    {self.c('red', '✗')} Invalid step number")
                    return
                removed = self.history[n+1:]
                self.binned.extend(removed)
                self.history = self.history[:n+1]
                print(f"    {self.c('green', '✓')} Reverted to step {n}. Binned {len(removed)} step(s)")

            elif code == 'C4':   # Show history
                self._show_history_list()

            elif code == 'C5':   # Bin last
                if len(self.history) <= 1:
                    print(f"    {self.c('red', '✗')} Nothing to discard")
                    return
                removed = self.history.pop()
                self.binned.append(removed)
                print(f"    {self.c('green', '✓')} Discarded: {removed.summary()}")

            elif code == 'C6':   # View bin
                if not self.binned:
                    print(f"    {self.c('dim', 'Bin is empty')}")
                    return
                print(f"\n    {self.c('bold', 'BINNED ITEMS:')}")
                for i, state in enumerate(self.binned):
                    print(f"    [{i}] [{state.timestamp}] {state.summary()}")

            elif code == 'C7':   # Restore from bin
                if not self.binned:
                    print(f"    {self.c('dim', 'Bin is empty')}")
                    return
                print(f"\n    {self.c('bold', 'BINNED ITEMS:')}")
                for i, state in enumerate(self.binned):
                    print(f"    [{i}] [{state.timestamp}] {state.summary()}")
                n_str = self.prompt_input("Restore item #")
                if not n_str: return
                n = int(n_str)
                if n < 0 or n >= len(self.binned):
                    print(f"    {self.c('red', '✗')} Invalid index")
                    return
                restored = self.binned.pop(n)
                self.history.append(PlaygroundState(restored.data, 'RESTORE', restored.op_name))
                print(f"    {self.c('green', '✓')} Restored: {restored.summary()}")

            elif code == 'C8':   # Compare with step N
                self._show_history_list()
                n_str = self.prompt_input("Compare current with step #")
                if not n_str: return
                n = int(n_str)
                if n < 0 or n >= len(self.history):
                    print(f"    {self.c('red', '✗')} Invalid step number")
                    return
                other = self.history[n]
                print(f"\n    {self.c('bold', f'Step {n}:')} {other.summary()}")
                print(f"    {self.c('bold', f'Current (step {len(self.history)-1}):')} {self.current.summary()}")
                print(f"    Size diff: {len(self.data) - len(other.data):+,} bytes")
                if self.data == other.data:
                    print(f"    {self.c('green', 'Data is IDENTICAL')}")
                else:
                    # Find first difference
                    for i in range(min(len(self.data), len(other.data))):
                        if self.data[i] != other.data[i]:
                            print(f"    First difference at offset {i} (0x{i:x})")
                            break

            else:
                print(f"    {self.c('red', '✗')} Unknown code: {code}")

        except Exception as e:
            print(f"    {self.c('red', '✗')} Error: {e}")

    def _show_history_list(self):
        print(f"\n    {self.c('bold', 'OPERATION HISTORY:')}")
        for i, state in enumerate(self.history):
            marker = self.c('green', '►') if i == len(self.history) - 1 else ' '
            print(f"    {marker} [{i}] [{state.timestamp}] {state.summary()}")

    # ── load/info handlers ──

    def handle_load(self, code: str):
        code = code.upper()
        try:
            if code == 'D1':   # Load file
                path = self.prompt_input("File path")
                if not path: return
                if not os.path.exists(path):
                    print(f"    {self.c('red', '✗')} File not found: {path}")
                    return
                data = read_input(path)
                self.filepath = path
                self.push(data, 'LOAD', path)
                ext, desc = detect_file_type(data)
                print(f"    {self.c('green', '✓')} Loaded {len(data):,} bytes from {path} [{desc}]")

            elif code == 'D2':   # Auto-analyze
                auto_analyze(self.data, self.filepath or '<buffer>')

            elif code == 'D3':   # Strings
                min_str = self.prompt_input("Minimum string length", "6")
                n = int(min_str) if min_str else 6
                strs = extract_strings(self.data, n)
                for s in strs[:50]:
                    print(f"    {s}")
                print(f"\n    {self.c('dim', f'{len(strs)} strings found (min length {n})')}")
                if len(strs) > 50:
                    print(f"    {self.c('dim', '(showing first 50)')}")

            elif code == 'D4':   # Search
                pattern = self.prompt_input("Pattern (hex or ascii)")
                if not pattern: return
                if all(c in '0123456789abcdefABCDEF' for c in pattern) and len(pattern) % 2 == 0:
                    search = bytes.fromhex(pattern)
                    mode = 'hex'
                else:
                    search = pattern.encode()
                    mode = 'ascii'
                print(f"    Searching for {mode}: {pattern!r}")
                pos = 0
                count = 0
                while pos < len(self.data):
                    idx = self.data.find(search, pos)
                    if idx == -1: break
                    ctx = self.data[max(0,idx-8):idx+len(search)+8]
                    print(f"    Offset {idx} (0x{idx:x}): {ctx.hex()}")
                    pos = idx + 1
                    count += 1
                    if count > 30:
                        print(f"    {self.c('dim', '... (truncated)')}")
                        break
                print(f"    {count} match(es)")

            elif code == 'D5':   # Embedded file scan
                markers = [
                    (b'\xff\xd8\xff', 'JPEG'), (b'\x89PNG', 'PNG'), (b'PK\x03\x04', 'ZIP/DOCX'),
                    (b'%PDF', 'PDF'), (b'RIFF', 'RIFF/WAV'), (b'\x7fELF', 'ELF'),
                    (b'MZ', 'PE/EXE'), (b'SQLite', 'SQLite'),
                ]
                for magic, name in markers:
                    positions = []
                    pos = 0
                    while pos < len(self.data):
                        idx = self.data.find(magic, pos)
                        if idx == -1: break
                        positions.append(idx)
                        pos = idx + 1
                        if len(positions) > 10: break
                    if positions:
                        print(f"    {name}: {positions[:5]}{'...' if len(positions)>5 else ''}")

            elif code == 'D6':   # Block entropy
                block_size = max(256, len(self.data) // 40)
                print(f"    Block entropy (block={block_size} bytes):")
                for i in range(0, min(len(self.data), block_size * 40), block_size):
                    block = self.data[i:i+block_size]
                    bent = file_entropy(block)
                    bar = '█' * int(bent * 5)
                    print(f"    {i:>10d}: {bent:.3f} {bar}")

            elif code == 'D7':   # Load from text input
                print("    Enter/paste text (press Enter twice to finish):")
                lines = []
                empty_count = 0
                while True:
                    try:
                        line = input()
                        if line == '':
                            empty_count += 1
                            if empty_count >= 2:
                                break
                            lines.append(line)
                        else:
                            empty_count = 0
                            lines.append(line)
                    except EOFError:
                        break
                text = '\n'.join(lines).rstrip('\n')
                data = text.encode('utf-8')
                self.push(data, 'INPUT', f'{len(data)} bytes text')
                print(f"    {self.c('green', '✓')} Loaded {len(data)} bytes from text input")

            elif code == 'D8':   # Load from hex
                hex_str = self.prompt_input("Hex string (e.g. ffd8ffe000)")
                if not hex_str: return
                hex_str = re.sub(r'\s', '', hex_str)
                data = bytes.fromhex(hex_str)
                self.push(data, 'HEXINPUT', f'{len(data)} bytes')
                print(f"    {self.c('green', '✓')} Loaded {len(data)} bytes from hex input")

            elif code == 'D9':   # Metadata report
                default = self.filepath or ''
                path = self.prompt_input("File path for metadata (Enter = current file)", default)
                if not path:
                    print(f"    {self.c('red', '✗')} No file path available. Load a file first (D1).")
                    return
                print_file_metadata(path)

            else:
                print(f"    {self.c('red', '✗')} Unknown code: {code}")

        except Exception as e:
            print(f"    {self.c('red', '✗')} Error: {e}")

    # ── main loop ──

    def run(self):
        self.show_banner()
        self.show_status()

        while self.running:
            try:
                raw = input(f"\n  {self.c('bold', self.c('yellow', 'forensic'))}:{self.c('bold', self.c('cyan', 'chef'))} [{len(self.history)-1}]> ").strip()
            except (EOFError, KeyboardInterrupt):
                print()
                raw = 'q'

            if not raw:
                self.show_main_menu()
                continue

            cmd = raw.upper()

            # ── single letter = show submenu ──
            if cmd == 'A':
                self.show_transform_menu()
                continue
            elif cmd == 'B':
                self.show_export_menu()
                continue
            elif cmd == 'C':
                self.show_history_menu()
                continue
            elif cmd == 'D':
                self.show_load_menu()
                continue
            elif cmd in ('Q', 'QUIT', 'EXIT'):
                self.show_pipeline_summary()
                try:
                    log_path = self.write_session_log()
                    print(f"  {self.c('green', '✓')} Session log saved: {log_path}")
                except Exception as e:
                    print(f"  {self.c('red', '✗')} Could not save session log: {e}")
                self.running = False
                break
            elif cmd == 'H' or cmd == 'HELP' or cmd == '?':
                self.show_main_menu()
                continue
            elif cmd == 'S' or cmd == 'STATUS':
                self.show_status()
                continue
            elif cmd == 'CF' or cmd == 'CYBERCHEF':
                # Build CyberChef URL from current recipe
                if len(self.history) <= 1:
                    print(f"    {self.c('yellow', '!')} No operations applied yet — nothing to export.")
                    continue
                url, unsupported = build_cyberchef_url(self.history)
                print(f"\n  {self.c('bold', self.c('cyan', 'CyberChef URL:'))}")
                print(f"  {url}")
                if unsupported:
                    print(f"\n  {self.c('yellow', '!')} Unsupported ops (no CyberChef equivalent):")
                    for u in unsupported:
                        print(f"      • {u}")
                # Try to copy to clipboard
                if _pyperclip is not None:
                    try:
                        _pyperclip.copy(url)
                        print(f"\n  {self.c('green', '✓')} Copied to clipboard")
                    except Exception:
                        pass
                print()
                continue

            # ── compound codes like A1, B3, C2 ──
            if len(cmd) >= 2 and cmd[0] in 'ABCD':
                category = cmd[0]
                if category == 'A':
                    self.handle_transform(cmd)
                elif category == 'B':
                    self.handle_export(cmd)
                elif category == 'C':
                    self.handle_history(cmd)
                elif category == 'D':
                    self.handle_load(cmd)
                self.show_status()
                continue

            # ── shortcut aliases ──
            shortcuts = {
                'UNDO': 'C1', 'REVERT': 'C3', 'HISTORY': 'C4', 'BIN': 'C5',
                'SAVE': 'B1', 'HEX': 'B3', 'DETECT': 'B5', 'ENTROPY': 'B6',
                'TEXT': 'B7', 'LOAD': 'D1', 'AUTO': 'D2', 'STRINGS': 'D3',
                'SEARCH': 'D4', 'MD': 'D9', 'META': 'D9', 'METADATA': 'D9',
            }
            if cmd in shortcuts:
                code = shortcuts[cmd]
                cat = code[0]
                if cat == 'A': self.handle_transform(code)
                elif cat == 'B': self.handle_export(code)
                elif cat == 'C': self.handle_history(code)
                elif cat == 'D': self.handle_load(code)
                self.show_status()
                continue

            # If user pastes a path directly, auto-load it (quality-of-life)
            path_try = raw.strip()
            if len(path_try) >= 2 and path_try[0] in ('"', "'") and path_try[-1] == path_try[0]:
                path_try = path_try[1:-1].strip()
            path_try = os.path.normpath(path_try)
            if os.path.exists(path_try):
                try:
                    data = read_input(path_try)
                    self.filepath = path_try
                    self.push(data, 'LOAD', path_try)
                    ext, desc = detect_file_type(data)
                    print(f"    {self.c('green', '✓')} Loaded {len(data):,} bytes from {path_try} [{desc}]")
                    self.show_status()
                    continue
                except Exception as e:
                    print(f"    {self.c('red', '✗')} Failed to load path: {e}")
                    continue

            print(f"    {self.c('red', '✗')} Unknown command: {raw!r}. Press Enter or type H for help.")


def cmd_play(args):
    """Launch interactive playground mode."""
    filepath = getattr(args, 'file', None)
    playground = ForensicPlayground(filepath)
    playground.run()


# ─── MAIN ─────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description='forensic_chef.py — CyberChef-style CLI for forensic analysis',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Chain recipe syntax (pipe-separated operations):
  "vigdec:KEY | b64dec | detect"
  "b64dec | xor:ff | detect"
  "strip4 | vigdec:KEY | b64dec"

Available chain operations:
  b64enc, b64dec, vigenc:KEY, vigdec:KEY, vig64enc:KEY, vig64dec:KEY,
  xor:KEY, rot:N, rev, hex, unhex, detect, head:N, tail:N, strip4, lsb
        """
    )
    sub = parser.add_subparsers(dest='command')

    # detect
    p = sub.add_parser('detect', help='Detect file type, true extension, metadata')
    p.add_argument('file')

    # b64enc
    p = sub.add_parser('b64enc', help='Base64 encode')
    p.add_argument('file')
    p.add_argument('-o', '--output', default=None)

    # b64dec
    p = sub.add_parser('b64dec', help='Base64 decode')
    p.add_argument('file')
    p.add_argument('-o', '--output', default=None)

    # vigenc
    p = sub.add_parser('vigenc', help='Vigenère encode (alpha-only)')
    p.add_argument('file')
    p.add_argument('-k', '--key', required=True)
    p.add_argument('-o', '--output', default=None)

    # vigdec
    p = sub.add_parser('vigdec', help='Vigenère decode (alpha-only)')
    p.add_argument('file')
    p.add_argument('-k', '--key', required=True)
    p.add_argument('-o', '--output', default=None)

    # vig64enc
    p = sub.add_parser('vig64enc', help='Vigenère encode (base64-alphabet, mod-64)')
    p.add_argument('file')
    p.add_argument('-k', '--key', required=True)
    p.add_argument('-o', '--output', default=None)

    # vig64dec
    p = sub.add_parser('vig64dec', help='Vigenère decode (base64-alphabet, mod-64)')
    p.add_argument('file')
    p.add_argument('-k', '--key', required=True)
    p.add_argument('-o', '--output', default=None)

    # findkey
    p = sub.add_parser('findkey', help='Find Vigenère key from known header bytes')
    p.add_argument('file')
    p.add_argument('--header', help='Known plaintext as hex (e.g. ffd8ffe0)')
    p.add_argument('--type', dest='ftype',
                   choices=sorted(set(KNOWN_HEADER_HEX.keys())),
                   help='Known output type (e.g. jpg, png, pdf, zip, wav)')
    p.add_argument('--explain', action='store_true',
                   help='Show step-by-step key derivation from header/base64 chars')

    # xor
    p = sub.add_parser('xor', help='XOR with key')
    p.add_argument('file')
    p.add_argument('-k', '--key', required=True, help='Key as hex (e.g. ff) or ascii')
    p.add_argument('-o', '--output', default=None)

    # rot
    p = sub.add_parser('rot', help='ROT-N cipher (default 13)')
    p.add_argument('file')
    p.add_argument('-n', type=int, default=13, help='Rotation amount')
    p.add_argument('-o', '--output', default=None)

    # strings
    p = sub.add_parser('strings', help='Extract printable strings')
    p.add_argument('file')
    p.add_argument('-n', type=int, default=6, help='Minimum string length')

    # hex
    p = sub.add_parser('hex', help='Hexdump first 256 bytes')
    p.add_argument('file')

    # lsb
    p = sub.add_parser('lsb', help='Extract LSB steganography (stylesuxx method)')
    p.add_argument('file')
    p.add_argument('-o', '--output', default=None)

    # jpeginject
    p = sub.add_parser('jpeginject', help='Inject JPEG header (JFIF or minimal)')
    p.add_argument('file')
    p.add_argument('-o', '--output', default=None)
    p.add_argument('--minimal', action='store_true',
                   help='Inject minimal header only (ffd8ffe0) instead of full JFIF')

    # entropy
    p = sub.add_parser('entropy', help='Calculate file entropy')
    p.add_argument('file')

    # search
    p = sub.add_parser('search', help='Search for hex/ascii pattern')
    p.add_argument('file')
    p.add_argument('-p', '--pattern', required=True)

    # chain
    p = sub.add_parser('chain', help='Chain operations (recipe)')
    p.add_argument('file')
    p.add_argument('recipe', help='Pipe-separated operations, e.g. "vigdec:key | b64dec"')
    p.add_argument('-o', '--output', default=None)

    # auto
    p = sub.add_parser('auto', help='Auto-detect and try common transforms')
    p.add_argument('file')

    # brutevig
    p = sub.add_parser('brutevig', help='Brute-force Vigenère key with wordlist')
    p.add_argument('file')
    p.add_argument('-w', '--wordlist', required=True)

    # md
    p = sub.add_parser('md', help='Show rich file metadata report')
    p.add_argument('file')

    # play (interactive)
    p = sub.add_parser('play', help='Interactive playground mode')
    p.add_argument('file', nargs='?', default=None, help='Optional file to load')

    args = parser.parse_args()

    if not args.command:
        parser.print_help()
        sys.exit(1)

    handlers = {
        'detect':    cmd_detect,
        'b64enc':    cmd_b64enc,
        'b64dec':    cmd_b64dec,
        'vigenc':    cmd_vigenc,
        'vigdec':    cmd_vigdec,
        'vig64enc':  cmd_vig64enc,
        'vig64dec':  cmd_vig64dec,
        'findkey':   cmd_findkey,
        'xor':       cmd_xor,
        'rot':       cmd_rot,
        'strings':   cmd_strings,
        'hex':       cmd_hex,
        'lsb':       cmd_lsb,
        'jpeginject': cmd_jpeginject,
        'entropy':   cmd_entropy,
        'search':    cmd_search,
        'chain':     cmd_chain,
        'auto':      cmd_auto,
        'brutevig':  cmd_brutevig,
        'md':        cmd_md,
        'play':      cmd_play,
    }

    try:
        handlers[args.command](args)
    except FileNotFoundError:
        print(f"Error: File not found: {args.file}")
        sys.exit(1)
    except Exception as e:
        print(f"Error: {e}")
        sys.exit(1)


if __name__ == '__main__':
    main()
