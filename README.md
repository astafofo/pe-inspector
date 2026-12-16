# pe-inspector

A read-only metadata viewer for Windows Portable Executable (PE) files. It reports structural headers and section sizes without executing or modifying the inspected file.

## Features

- Architecture, PE format, machine type, and section count
- Entry point, image base, subsystem, and header characteristics
- Section names, virtual sizes, raw sizes, and offsets
- Import-library count when present

## Requirements

Python 3.9 or newer. The `pefile` package is required.

## Installation

```bash
python -m pip install -r requirements.txt
```

## Usage

```bash
python main.py --help
python main.py path/to/program.exe
```

Inspection is read-only. This tool does not execute or alter files.

## Migration note

This replaces the previous `Dll` project with a read-only Windows PE metadata viewer. Existing commits remain in history; previous releases, if any, are unchanged.

## Author

Astafofo — [GitHub](https://github.com/astafofo) · [Website](https://astafofo-site.vercel.app)
