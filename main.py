"""Display selected metadata from a Windows Portable Executable file."""

import argparse
import struct
import sys

try:
    import pefile
except ImportError:
    pefile = None


MACHINES = {
    0x014C: "x86 (32-bit)",
    0x8664: "x64 (64-bit)",
    0x01C0: "ARM",
    0x01C4: "ARMv7",
    0xAA64: "ARM64",
}
SUBSYSTEMS = {
    1: "Native",
    2: "Windows GUI",
    3: "Windows console",
    7: "POSIX console",
    9: "Windows CE GUI",
    10: "EFI application",
}


def inspect(path):
    image = pefile.PE(path, fast_load=True)
    try:
        image.parse_data_directories()
        optional = image.OPTIONAL_HEADER
        headers = image.FILE_HEADER
        is_64 = optional.Magic == 0x20B
        print(f"File: {path}")
        print(f"Architecture: {MACHINES.get(headers.Machine, f'Unknown (0x{headers.Machine:04X})')}")
        print(f"Format: {'PE32+' if is_64 else 'PE32' if optional.Magic == 0x10B else f'Unknown (0x{optional.Magic:04X})'}")
        print(f"Machine: 0x{headers.Machine:04X}")
        print(f"Sections: {headers.NumberOfSections}")
        print(f"Timestamp: {headers.TimeDateStamp} (PE header value)")
        print(f"Entry point RVA: 0x{optional.AddressOfEntryPoint:X}")
        print(f"Image base: 0x{optional.ImageBase:X}")
        print(f"Subsystem: {SUBSYSTEMS.get(optional.Subsystem, f'Unknown ({optional.Subsystem})')}")
        print(f"Characteristics: 0x{headers.Characteristics:04X}")
        print("\nSections")
        print(f"{'Name':<10} {'Virtual size':>14} {'Raw size':>12} {'Raw offset':>12}")
        for section in image.sections:
            name = section.Name.rstrip(b"\0").decode("ascii", errors="replace")
            print(f"{name:<10} {section.Misc_VirtualSize:>14} {section.SizeOfRawData:>12} {section.PointerToRawData:>12}")
        if getattr(image, "DIRECTORY_ENTRY_IMPORT", None):
            print(f"\nImport libraries: {len(image.DIRECTORY_ENTRY_IMPORT)}")
    finally:
        image.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("file", help="path to a PE file to inspect (read-only)")
    args = parser.parse_args()
    if pefile is None:
        print("pe-inspector: missing dependency; install with: python -m pip install -r requirements.txt",
              file=sys.stderr)
        return 2
    try:
        inspect(args.file)
    except (OSError, pefile.PEFormatError, ValueError, struct.error) as error:
        print(f"pe-inspector: {error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
