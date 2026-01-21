"""
Battlefield 6 Crash Dump Analyzer
Analyzes .mdmp files to diagnose crash causes
"""

import os
import struct
import datetime
from pathlib import Path
from dataclasses import dataclass
from typing import Optional, List

# Windows Exception Codes
EXCEPTION_CODES = {
    0xC0000005: "ACCESS_VIOLATION - Memory access violation (reading/writing invalid memory)",
    0xC0000094: "INTEGER_DIVIDE_BY_ZERO - Division by zero",
    0xC0000096: "PRIVILEGED_INSTRUCTION - Attempted privileged instruction",
    0xC00000FD: "STACK_OVERFLOW - Stack overflow (infinite recursion or deep call stack)",
    0xC0000135: "DLL_NOT_FOUND - Required DLL not found",
    0xC0000142: "DLL_INIT_FAILED - DLL initialization failed",
    0xC0000409: "STACK_BUFFER_OVERRUN - Stack buffer overflow detected",
    0x80000003: "BREAKPOINT - Debugger breakpoint hit",
    0x80000004: "SINGLE_STEP - Single step exception",
    0xE06D7363: "CPP_EXCEPTION - C++ exception thrown",
    0x40010006: "CTRL_C - Ctrl+C pressed",
    0xC000001D: "ILLEGAL_INSTRUCTION - Invalid CPU instruction",
    0xC0000025: "NONCONTINUABLE_EXCEPTION - Cannot continue after exception",
}

# Common crash causes for games
GAME_CRASH_HINTS = {
    "ACCESS_VIOLATION": [
        "Corrupted game files - Verify game integrity through EA App/Steam",
        "Outdated GPU drivers - Update to latest graphics drivers",
        "Overclocked hardware instability - Try stock clocks",
        "Insufficient VRAM - Lower texture quality settings",
        "Antivirus interference - Add game folder to exclusions",
        "DirectX issues - Reinstall DirectX",
    ],
    "STACK_OVERFLOW": [
        "Game bug - Check for patches/updates",
        "Mod conflicts - Disable mods temporarily",
        "Corrupted save data - Try new save or clear cache",
    ],
    "DLL_NOT_FOUND": [
        "Missing Visual C++ Redistributables - Install all VC++ versions",
        "Missing DirectX components - Run DirectX installer",
        "Corrupted installation - Reinstall the game",
    ],
    "DLL_INIT_FAILED": [
        "Conflicting software (overlays, recording software)",
        "Antivirus blocking DLL loading",
        "Corrupted system files - Run sfc /scannow",
    ],
    "CPP_EXCEPTION": [
        "Game bug - Report to EA and check for updates",
        "Hardware instability - Check temperatures",
        "Driver conflicts - Clean install GPU drivers",
    ],
}

@dataclass
class MinidumpHeader:
    signature: str
    version: int
    stream_count: int
    stream_directory_rva: int
    checksum: int
    timestamp: datetime.datetime

@dataclass 
class CrashInfo:
    filename: str
    timestamp: datetime.datetime
    exception_code: int
    exception_name: str
    exception_address: int
    thread_id: int
    faulting_module: Optional[str]
    hints: List[str]

def read_minidump_header(filepath: Path) -> Optional[MinidumpHeader]:
    """Read and parse the minidump file header."""
    try:
        with open(filepath, 'rb') as f:
            # MINIDUMP_HEADER structure
            signature = f.read(4)
            if signature != b'MDMP':
                return None
            
            version = struct.unpack('<H', f.read(2))[0]
            f.read(2)  # Implementation version
            stream_count = struct.unpack('<I', f.read(4))[0]
            stream_directory_rva = struct.unpack('<I', f.read(4))[0]
            checksum = struct.unpack('<I', f.read(4))[0]
            timestamp = struct.unpack('<I', f.read(4))[0]
            
            dt = datetime.datetime.fromtimestamp(timestamp)
            
            return MinidumpHeader(
                signature=signature.decode('ascii'),
                version=version,
                stream_count=stream_count,
                stream_directory_rva=stream_directory_rva,
                checksum=checksum,
                timestamp=dt
            )
    except Exception as e:
        print(f"Error reading header: {e}")
        return None

def find_exception_stream(filepath: Path, header: MinidumpHeader) -> Optional[dict]:
    """Find and parse the exception stream from the minidump."""
    MINIDUMP_STREAM_TYPE_EXCEPTION = 6
    
    try:
        with open(filepath, 'rb') as f:
            f.seek(header.stream_directory_rva)
            
            for _ in range(header.stream_count):
                stream_type = struct.unpack('<I', f.read(4))[0]
                data_size = struct.unpack('<I', f.read(4))[0]
                rva = struct.unpack('<I', f.read(4))[0]
                
                if stream_type == MINIDUMP_STREAM_TYPE_EXCEPTION:
                    current_pos = f.tell()
                    f.seek(rva)
                    
                    thread_id = struct.unpack('<I', f.read(4))[0]
                    f.read(4)  # alignment
                    
                    # MINIDUMP_EXCEPTION structure
                    exception_code = struct.unpack('<I', f.read(4))[0]
                    exception_flags = struct.unpack('<I', f.read(4))[0]
                    exception_record = struct.unpack('<Q', f.read(8))[0]
                    exception_address = struct.unpack('<Q', f.read(8))[0]
                    
                    f.seek(current_pos)
                    
                    return {
                        'thread_id': thread_id,
                        'exception_code': exception_code,
                        'exception_flags': exception_flags,
                        'exception_address': exception_address
                    }
            
            return None
    except Exception as e:
        print(f"Error finding exception stream: {e}")
        return None

def get_exception_name(code: int) -> str:
    """Get human-readable exception name."""
    return EXCEPTION_CODES.get(code, f"UNKNOWN_EXCEPTION (0x{code:08X})")

def get_crash_hints(exception_name: str) -> List[str]:
    """Get troubleshooting hints based on exception type."""
    for key, hints in GAME_CRASH_HINTS.items():
        if key in exception_name:
            return hints
    return ["Check for game updates", "Verify game files", "Update drivers"]

def analyze_dump(filepath: Path) -> Optional[CrashInfo]:
    """Analyze a single minidump file."""
    header = read_minidump_header(filepath)
    if not header:
        return None
    
    exception_data = find_exception_stream(filepath, header)
    if not exception_data:
        return CrashInfo(
            filename=filepath.name,
            timestamp=header.timestamp,
            exception_code=0,
            exception_name="NO_EXCEPTION_DATA",
            exception_address=0,
            thread_id=0,
            faulting_module=None,
            hints=["Dump file may be incomplete or corrupted"]
        )
    
    exception_name = get_exception_name(exception_data['exception_code'])
    hints = get_crash_hints(exception_name)
    
    return CrashInfo(
        filename=filepath.name,
        timestamp=header.timestamp,
        exception_code=exception_data['exception_code'],
        exception_name=exception_name,
        exception_address=exception_data['exception_address'],
        thread_id=exception_data['thread_id'],
        faulting_module=None,
        hints=hints
    )

def analyze_crash_folder(folder_path: str) -> List[CrashInfo]:
    """Analyze all .mdmp files in a folder."""
    path = Path(folder_path)
    
    if not path.exists():
        print(f"Error: Folder does not exist: {folder_path}")
        return []
    
    dump_files = list(path.glob("*.mdmp"))
    
    if not dump_files:
        print(f"No .mdmp files found in: {folder_path}")
        return []
    
    print(f"Found {len(dump_files)} crash dump(s) to analyze...\n")
    
    results = []
    for dump_file in sorted(dump_files, key=lambda x: x.stat().st_mtime, reverse=True):
        info = analyze_dump(dump_file)
        if info:
            results.append(info)
    
    return results

def print_analysis_report(crashes: List[CrashInfo]):
    """Print a formatted analysis report."""
    if not crashes:
        return
    
    print("=" * 80)
    print("BATTLEFIELD 6 CRASH ANALYSIS REPORT")
    print("=" * 80)
    
    # Summary
    exception_counts = {}
    for crash in crashes:
        key = crash.exception_name.split(" - ")[0]
        exception_counts[key] = exception_counts.get(key, 0) + 1
    
    print(f"\nTotal crashes analyzed: {len(crashes)}")
    print("\nCrash type breakdown:")
    for exc_type, count in sorted(exception_counts.items(), key=lambda x: -x[1]):
        print(f"  - {exc_type}: {count} occurrence(s)")
    
    # Most common crash
    most_common = max(exception_counts.items(), key=lambda x: x[1])
    print(f"\nMost frequent crash type: {most_common[0]} ({most_common[1]} times)")
    
    # Detailed crash info
    print("\n" + "-" * 80)
    print("DETAILED CRASH INFORMATION (Most Recent First)")
    print("-" * 80)
    
    for i, crash in enumerate(crashes[:10], 1):  # Show last 10
        print(f"\n[Crash #{i}] {crash.filename}")
        print(f"  Timestamp: {crash.timestamp}")
        print(f"  Exception: {crash.exception_name}")
        print(f"  Code: 0x{crash.exception_code:08X}")
        print(f"  Address: 0x{crash.exception_address:016X}")
        print(f"  Thread ID: {crash.thread_id}")
    
    # Recommendations
    print("\n" + "=" * 80)
    print("RECOMMENDED FIXES")
    print("=" * 80)
    
    # Get hints for most common crash
    for crash in crashes:
        key = crash.exception_name.split(" - ")[0]
        if key == most_common[0]:
            print(f"\nFor {most_common[0]} crashes, try these solutions:\n")
            for j, hint in enumerate(crash.hints, 1):
                print(f"  {j}. {hint}")
            break
    
    # General recommendations
    print("\nGeneral troubleshooting steps:")
    print("  1. Update GPU drivers to the latest version")
    print("  2. Verify game files through EA App or Steam")
    print("  3. Disable overlays (Discord, GeForce Experience, etc.)")
    print("  4. Run the game as Administrator")
    print("  5. Check Windows Event Viewer for additional details")
    print("  6. Ensure Windows is fully updated")
    print("  7. Check if your hardware meets minimum requirements")
    print("  8. Monitor GPU/CPU temperatures during gameplay")

def main():
    crash_folder = r"C:\Users\DevGn\Documents\Battlefield 6\CrashDumps"
    
    print("Battlefield 6 Crash Dump Analyzer")
    print("-" * 40)
    print(f"Scanning: {crash_folder}\n")
    
    crashes = analyze_crash_folder(crash_folder)
    
    if crashes:
        print_analysis_report(crashes)
    else:
        print("No crash dumps found or could not analyze any dumps.")
        print("\nIf you're experiencing crashes but no dumps exist:")
        print("  - The game may not be configured to create dumps")
        print("  - Check EA App settings for crash reporting options")
        print("  - Crashes might be logged elsewhere (Windows Event Viewer)")

if __name__ == "__main__":
    main()
