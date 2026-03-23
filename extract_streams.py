#!/usr/bin/env python3
"""
Extracts all stream objects from a PDF file.

Usage:
    python extract_streams.py input.pdf [output_dir]

If output_dir is omitted, the current working directory is used.
The script will create one binary file per stream object in the
PDF, named stream_<objid>_<generation>.bin.

Dependencies:
    pikepdf  (install via pip: pip install pikepdf)

Note:
    Streams may contain compressed or encoded data. This script
    extracts the raw bytes as stored in the PDF. If you need to
    decompress or decode (e.g., for images), additional logic
    must be added.
"""

import sys
import os
from pathlib import Path

try:
    import pikepdf
    from pikepdf import Stream
except ImportError as e:
    sys.stderr.write("pikepdf not installed. Install with: pip install pikepdf\n")
    sys.exit(1)


def analyze_stream(data: bytes) -> bool:
    """
    Analyzes the raw stream data for known suspicious patterns.
    Returns True if suspicious patterns are found, otherwise False.
    """
    suspicious_patterns = [
        b'/JS', b'/JavaScript', b'eval(', b'unescape(', 
        b'cmd.exe', b'powershell', b'wscript', b'cscript',
        b'shellcode', b'VBScript', b'MZ'
    ]
    data_lower = data.lower()
    for pattern in suspicious_patterns:
        if pattern.lower() in data_lower:
            return True
    return False

def extract_streams(pdf_path: Path, out_dir: Path):
    out_dir.mkdir(parents=True, exist_ok=True)
    with pikepdf.open(pdf_path) as pdf:
        # pikepdf.Pdf.objects provides a list of all objects
        for obj in pdf.objects:
            if isinstance(obj, Stream):  # pyre-ignore: isinstance on generic object
                try:
                    objid, gen = obj.objnum, obj.generation  # pyre-ignore[16]
                except AttributeError:
                    objid, gen = id(obj), 0
                
                # File name: stream_<objid>_<gen>.bin
                fname = out_dir / f"stream_{objid}_{gen}.bin"
                try:
                    data = obj.read_bytes()  # pyre-ignore: method read_bytes not found on generic object
                except Exception as exc:
                    sys.stderr.write(f"Error reading stream {objid} {gen}: {exc}\n")
                    continue
                
                with open(fname, "wb") as f:
                    f.write(data)
                
                is_malicious = analyze_stream(data)
                status = "🚨 MALICIOUS" if is_malicious else "✅ Benign"
                print(f"[{status}] Extracted stream {objid} {gen} to {fname}")

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python extract_streams.py input.pdf [output_dir]", file=sys.stderr)
        sys.exit(1)
    pdf_path = Path(sys.argv[1])
    if not pdf_path.is_file():
        sys.stderr.write(f"File not found: {pdf_path}\n")
        sys.exit(1)
    out_dir = Path(sys.argv[2]) if len(sys.argv) > 2 else Path.cwd()
    extract_streams(pdf_path, out_dir)
