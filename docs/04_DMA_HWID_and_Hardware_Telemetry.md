# 04. DMA, PCIe, IOMMU, Hypervisor, and HWID Telemetry

> **Scope:** Exhaustive analysis of hardware-level anti-cheat vectors in [EasyAntiCheat_EOS.sys](file:///T:/EAC%20Reversal/01_Service_and_Driver/EasyAntiCheat_EOS.sys) and [EasyAntiCheat_EOS.exe](file:///T:/EAC%20Reversal/01_Service_and_Driver/EasyAntiCheat_EOS.exe), covering PCIe DMA (FPGA/PCILeech), IOMMU/VT-d, `kmbox`/USB HID, hypervisor timing/MSR checks, and SMBIOS/Disk/TPM HWID fingerprinting.

---

## 1. Instruction-Level Hardware Footprint in `EasyAntiCheat_EOS.sys`

Scanning `.text` and Section 7 (`devirt_lift.py`) reveals extensive direct hardware/privileged instruction usage across the devirtualized and caged handlers:

| Instruction / Register | `.text` Hits | Section 7 Hits | Primary Anti-Cheat Purpose |
| :--- | :---: | :---: | :--- |
| `CPUID` (`0F A2`) | 27 | 83 | Hypervisor brand (`HVH`/VMX/SVM), topology, and feature-bit verification (also in `easyanticheat_x64.unpacked.dll` export `d` @ `0x1800208b6`). |
| `RDTSC` / `RDTSCP` | 23 | 566 | Timing-delta checks around `CPUID` / `INVD` / VM-exits to detect hypervisors & single-stepping. |
| `RDMSR` / `WRMSR` | 24 | 150 | Reading IA32/AMD MSRs (`IA32_FEATURE_CONTROL`, `IA32_LSTAR`, `VM_CR`, `HV_X64_MSR_*`) to detect unauthorized hypervisors or syscall hooks. |
| `INVD` / `WBINVD` | 23 | 702 | Cache invalidation timing & VM-exit detection. |
| `MOV reg, CR0/CR3/CR4` | 64 | 5 | Checking `CR0.WP`, `CR4.VMXE`, `CR4.SMEP`/`SMAP`, and process `CR3` (DirectoryTableBase) integrity. |
| `MOV reg, DRx` | 12 | 1,259 | Hardware breakpoint (`DR0..DR7`) detection across thread contexts. |
| `SIDT` / `SGDT` | 22 | 127 | IDT/GDT base & limit checks for hypervisor/hooked interrupt handlers. |
| `VMCALL` (`0F 01 C1`) | 0 | 24 | Probing Hyper-V / custom hypervisor interfaces directly from caged handlers. |
| `SwapGS` (`0F 01 F8`) | 0 | 16 | Kernel GS base verification. |
| `OUT 0xCF8 / IN 0xCFC` | **0** | **0** | **Key Finding:** EAC does **not** use legacy x86 I/O port `0xCF8/0xCFC` brute-force in `.text`/Sec7; it uses `HalGetBusDataByOffset`, `Pci.sys` IRP/config-space queries, and ACPI `MCFG` MMIO! |

---

## 2. DMA, IOMMU, and External Input Detection Flow

```mermaid
flowchart TD
    START["30s Hardware & DMA Telemetry Pass"] --> PCI["PCIe Configuration Space & MCFG MMIO Scan"]
    START --> IOMMU["IOMMU / VT-d / AMD-Vi Verification"]
    START --> USB["USB & HID Input Device Audit (UsbC)"]
    START --> HV["Hypervisor & Timing Audit"]

    PCI --> P1["Enumerate PCI Bus/Dev/Func via HalGetBusDataByOffset / Pci.sys"]
    P1 --> P2["Check Bus Master Enable (Command Reg Bit 2) on Non-Storage/GPU Devices"]
    P1 --> P3["Inspect Vendor/Device ID, Subsystem ID, Class Code (0x02/0x05/0xFF)"]
    P1 --> P4["Validate PCIe Config Space Capabilities, DSN, BAR Sizes, Master Abort"]
    P2 & P3 & P4 -->|"Mismatched DSN / Generic Xilinx-Artix7 / Unrecognized FPGA"| FLAG_DMA["Flag: Suspected PCIe DMA Card"]

    IOMMU --> I1["Query DMAR / IVRS ACPI Tables & Kernel DMA Protection"]
    I1 --> I2["Verify Device Isolation / DMA Remapping Status"]
    I2 -->|"Bypassed or Disabled on High-Risk Slot"| FLAG_IOMMU["Telemetry: Weak/No IOMMU Isolation"]

    USB --> U1["Enumerate USB Descriptors & Serials (UsbC)"]
    U1 --> U2["Detect kmbox B+/Net, Arduino/Teensy Spoofed HID, Dual-Mouse"]
    U1 --> U3["Monitor RawInput / HID Report Intervals for Synthetic Aim Curves"]

    HV --> H1["RDTSC + CPUID + INVD Cycle Delta"]
    HV --> H2["Verify \SystemRoot\System32\hvix64.exe / hvax64.exe"]
    H1 & H2 -->|"Unrecognized Hypervisor or Hooked VMExit"| FLAG_HV["Flag: Unauthorized Hypervisor"]
```

---

## 3. Detailed DMA Detection Vectors

1. **PCIe Configuration Space & `MCFG` Inspection:**
   - Queries every PCIe function's 256-byte legacy and 4096-byte extended config space (`ECAM` via ACPI `MCFG` table or `IRP_MN_READ_CONFIG` to `\Driver\pci`).
   - **Bus Master Enable (BME):** Checks Command Register (`0x04`) bit 2 (`Bus Master`). A device with BME enabled that is not a legitimate NVMe, GPU, NIC, or audio controller is scrutinized.
   - **Firmware Fingerprint Consistency:** Cross-checks Vendor ID (`0x00`), Device ID (`0x02`), Revision (`0x08`), Subsystem Vendor/Device ID (`0x2C`), Device Serial Number (`DSN` extended capability `0x0003`), Link Speed/Width (`PCIe Cap`), and BAR sizes against known legitimate hardware (e.g., catching `Xilinx` / `Artix-7` / `75T` / `35T` FPGA boards masquerading as Realtek NICs, Wi-Fi cards, or Capture Cards with incomplete capability lists).
   - **Config Space Timing & Master-Abort:** Probes reserved/unimplemented config registers; cheap FPGA firmwares often return `0x00000000` instead of `0xFFFFFFFF` or exhibit abnormal latency.
2. **IOMMU / VT-d / AMD-Vi & Kernel DMA Protection:**
   - Parses ACPI `DMAR` (Intel VT-d) and `IVRS` (AMD-Vi) tables via `AuxKlibQueryModuleInformation` / `ZwQuerySystemInformation` (`SystemAcpiAuditInformation`) / `hal.dll` structures.
   - Verifies whether DMA remapping is active for external PCIe/Thunderbolt slots (Fortnite/EAC enforces stricter policies and kicks/requires BIOS VT-d/IOMMU in tournaments and flagged accounts).
3. **USB & External Aim-Assist Hardware (`UsbC`):**
   - Enumerates USB device descriptors (`VID`, `PID`, `iSerialNumber`, `iProduct`, `bDeviceClass`) and COM ports (`CH340`, `CP2102`, `FTDI`) commonly used by `kmbox B+` / `Arduino` / `Makcu` mouse-injection hardware.
   - Correlates hardware mouse HID reports against synthetic cursor deltas.

---

## 4. HWID Fingerprinting & Anti-Spoofer Checks

EAC combines Ring-3 (`EasyAntiCheat_EOS.exe` + `easyanticheat_x64.eac`) and Ring-0 (`EasyAntiCheat_EOS.sys` modules `SmBf`, `SmMm`, `SmMs`, `CM*`, `Devi`) to build a multi-layer hardware fingerprint:

| Vector | Collection Method | Anti-Spoofer Check |
| :--- | :--- | :--- |
| **TPM 2.0 (Endorsement Key)** | `tbs.dll` (`Tbsip_Submit_Command`) -> `HKLM\SYSTEM\CurrentControlSet\Services\Tpm\PlatformQuoteKeys` | **Hardest to spoof:** Hardware-backed EK/AIK quote signed by TPM chip; stored under `Services\EasyAntiCheat_EOS\Attestation`. |
| **SMBIOS / DMI Tables** | `SmBf` / `SmMm` / `SmMs` reads physical memory / `Wmip` / `ExpFirmwareTable` (`RSMB`) | Compares cached boot SMBIOS vs live table to catch runtime SMBIOS pointer/table spoofers. |
| **NVMe / SATA / Disk Serials** | Direct `IRP_MJ_DEVICE_CONTROL` (`IOCTL_STORAGE_QUERY_PROPERTY`, `SMART_RCV_DRIVE_DATA`) to `\Driver\stornvme` / `\Driver\disk` | Bypasses hooked `disk.sys` / `partmgr.sys` dispatch routines by validating `DriverObject->MajorFunction` pointers against signed `.text` bounds. |
| **NIC / MAC / ARP** | `WfpC` / `WfpS` + `ndis.sys` OIDs (`OID_802_3_PERMANENT_ADDRESS`) | Reads permanent burned-in MAC address alongside current MAC and router ARP/gateway MAC. |
| **GPU / Monitor EDID / Registry** | `Dcdd` + `CM11..CM32` registry keys (`Enum\PCI`, `Control\Video`) | Detects `CmRegisterCallback` / registry-only HWID spoofers by comparing kernel hardware PDOs against registry values. |
