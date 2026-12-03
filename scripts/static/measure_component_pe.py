"""Print reproducible PE measurements for the original and derived local images."""

import hashlib
import json
import re
from collections import Counter
from pathlib import Path

import pefile


ROOT = Path(__file__).resolve().parents[2]
SAMPLES = ROOT / "samples"
IMAGES = (
    "01_Service_and_Driver/EasyAntiCheat_EOS.exe",
    "01_Service_and_Driver/EasyAntiCheat_EOS.exe.bak",
    "01_Service_and_Driver/EasyAntiCheat_EOS.sys",
    "02_Game_Launchers_and_SDK/EOSSDK-Win64-Shipping.dll",
    "02_Game_Launchers_and_SDK/FortniteBootstrapper.exe",
    "02_Game_Launchers_and_SDK/FortniteClient-Win64-Shipping_EAC_EOS.exe",
    "02_Game_Launchers_and_SDK/FortniteLauncher.exe",
    "03_Game_EasyAntiCheat_Folder/EasyAntiCheat_EOS_Setup.exe",
    "Unpacked_EAC/EasyAntiCheat_EOS.deobf.sys",
    "Unpacked_EAC/easyanticheat_x64.unpacked.dll",
)

IMPORT_FAMILIES = {
    "service": ("OpenSCManager", "OpenService", "StartService", "ControlService",
                "QueryServiceStatus", "CreateService", "DeleteService",
                "RegisterServiceCtrlHandler", "SetServiceStatus", "StartServiceCtrlDispatcher"),
    "process": ("CreateProcess", "ShellExecute", "OpenProcess", "GetExitCodeProcess"),
    "module": ("LoadLibrary", "FreeLibrary", "GetProcAddress", "GetModuleHandle"),
    "trust": ("WinVerifyTrust", "CryptQueryObject", "CertGetCertificateChain",
              "CryptVerify", "BCryptVerify", "NCryptVerify"),
    "tpm": ("Tbsi_", "Tbsip_"),
    "network": ("WinHttp", "WSASocket", "connect", "getaddrinfo", "HttpSendRequest"),
}


def symbol_name(name):
    return name.decode("ascii", errors="replace")


def section_at(pe, rva):
    section = pe.get_section_by_rva(rva)
    if section is not None:
        return symbol_name(section.Name.rstrip(b"\0"))
    return None


def imports(pe, attribute):
    return {
        symbol_name(entry.dll).lower(): len(entry.imports)
        for entry in getattr(pe, attribute, [])
    }


def tls_callback_count(pe):
    tls = getattr(pe, "DIRECTORY_ENTRY_TLS", None)
    if tls is None or not tls.struct.AddressOfCallBacks:
        return 0
    rva = tls.struct.AddressOfCallBacks - pe.OPTIONAL_HEADER.ImageBase
    section = pe.get_section_by_rva(rva)
    if section is None:
        return None
    width = 8 if pe.PE_TYPE == pefile.OPTIONAL_HEADER_MAGIC_PE_PLUS else 4
    last = section.VirtualAddress + section.SizeOfRawData
    for index, offset in enumerate(range(rva, last - width + 1, width)):
        raw = pe.get_data(offset, width)
        if len(raw) != width:
            break
        if int.from_bytes(raw, "little") == 0:
            return index
    return None


def x86_import_references(pe):
    """Count selected x86 .text encodings tied to PE import slots."""
    if pe.FILE_HEADER.Machine != 0x14C:
        return {}
    text = next(section for section in pe.sections if section.Name.rstrip(b"\0") == b".text")
    data = text.get_data()
    base = pe.OPTIONAL_HEADER.ImageBase + text.VirtualAddress
    relative_calls = Counter(
        base + match.start() + 5
        + int.from_bytes(data[match.start() + 1:match.start() + 5], "little", signed=True)
        for match in re.finditer(b"\xe8", data) if match.start() + 5 <= len(data)
    )
    counts = {}
    for entry in pe.DIRECTORY_ENTRY_IMPORT:
        for symbol in entry.imports:
            if not symbol.name:
                continue
            name = symbol_name(symbol.name)
            if not name.startswith(IMPORT_FAMILIES["service"] + IMPORT_FAMILIES["tpm"]):
                continue
            pointer = symbol.address.to_bytes(4, "little")
            thunks = [
                base + match.start()
                for match in re.finditer(re.escape(b"\xff\x25" + pointer), data)
            ]
            counts[name] = {
                "absolute_indirect_call_encodings": data.count(b"\xff\x15" + pointer),
                "import_jump_thunks": len(thunks),
                "relative_call_encodings_to_thunks": sum(relative_calls[address] for address in thunks),
            }
    return dict(sorted(counts.items()))


def inspect(relative):
    data = (SAMPLES / relative).read_bytes()
    with pefile.PE(data=data, fast_load=True) as pe:
        pe.parse_data_directories(directories=[0, 1, 2, 3, 6, 9, 10, 13])
        header = pe.OPTIONAL_HEADER
        exports = getattr(pe, "DIRECTORY_ENTRY_EXPORT", None)
        symbols = exports.symbols if exports else []
        named = [symbol for symbol in symbols if symbol.name]
        functions = getattr(pe, "DIRECTORY_ENTRY_EXCEPTION", [])
        starts = {function.struct.BeginAddress for function in functions}
        api_names = sorted({
            symbol_name(symbol.name)
            for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", [])
            for symbol in entry.imports if symbol.name
        })
        return {
            "file": f"samples/{relative}",
            "bytes": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
            "machine": hex(pe.FILE_HEADER.Machine),
            "subsystem": header.Subsystem,
            "coff_timestamp": pe.FILE_HEADER.TimeDateStamp,
            "dll_flag": bool(pe.FILE_HEADER.Characteristics & 0x2000),
            "entry_section": section_at(pe, header.AddressOfEntryPoint),
            "sections": [
                {
                    "name": symbol_name(section.Name.rstrip(b"\0")),
                    "raw_bytes": section.SizeOfRawData,
                    "virtual_bytes": section.Misc_VirtualSize,
                    "permissions": "".join(
                        flag for bit, flag in ((0x40000000, "R"), (0x80000000, "W"), (0x20000000, "X"))
                        if section.Characteristics & bit
                    ),
                }
                for section in pe.sections
            ],
            "directory_bytes": {
                directory.name.removeprefix("IMAGE_DIRECTORY_ENTRY_"): directory.Size
                for directory in header.DATA_DIRECTORY if directory.Size
            },
            "ordinary_imports": imports(pe, "DIRECTORY_ENTRY_IMPORT"),
            "delay_imports": imports(pe, "DIRECTORY_ENTRY_DELAY_IMPORT"),
            "x86_import_reference_candidates": x86_import_references(pe),
            "selected_ordinary_imports": {
                family: [name for name in api_names if name.startswith(prefixes)]
                for family, prefixes in IMPORT_FAMILIES.items()
            },
            "parsed_x64_runtime_function_rows": len(functions),
            "tls_callbacks": tls_callback_count(pe),
            "export_module_name": symbol_name(pe.get_string_at_rva(exports.struct.Name)) if exports else None,
            "named_exports": len(named),
            "forwarded_exports": sum(bool(symbol.forwarder) for symbol in symbols),
            "selected_exports": [
                {
                    "name": symbol_name(symbol.name),
                    "ordinal": symbol.ordinal,
                    "section": section_at(pe, symbol.address),
                    "x64_runtime_function_start": symbol.address in starts,
                }
                for symbol in named
                if len(named) <= 10 or symbol.name.startswith((b"EOS_AntiCheat", b"EOS_Platform_GetAntiCheat"))
            ],
        }


def main():
    print(json.dumps({
        "pefile": pefile.__version__,
        "components": [inspect(relative) for relative in IMAGES],
    }, indent=2))


if __name__ == "__main__":
    main()
