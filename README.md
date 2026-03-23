# PDF Stream Extractor & Malware Analyzer

A Python script that extracts internal stream objects from PDF files and performs heuristic checks to identify potentially malicious payloads (e.g., embedded JavaScript, shellcode, evasive PowerShell commands). 

## Requirements
- Python 3.6+
- `pikepdf` library

## Installation

1. Clean or create a new Python virtual environment (recommended):
   ```bash
   python3 -m venv venv
   source venv/bin/activate
   ```

2. Install the necessary dependencies:
   ```bash
   pip install -r requirements.txt
   ```

## Usage

Run the script by passing the path to a PDF file as the first argument. You can also optionally specify an output directory for the extracted streams.

```bash
# Basic usage, outputs streams to the current directory
python extract_streams.py test.pdf

# Outputs streams to a specific folder
python extract_streams.py test.pdf output_folder/
```

### Analysis Output

During the stream extraction, the tool analyzes the extracted bytes for suspicious keywords and known malicious traits.
- `🚨 MALICIOUS`: The stream contains suspicious/malicious code indicators.
- `✅ Benign`: The stream appears clean based on our basic heuristics.

Example:
```text
[🚨 MALICIOUS] Extracted stream 23 0 to output_folder/stream_23_0.bin
[✅ Benign] Extracted stream 24 0 to output_folder/stream_24_0.bin
```
