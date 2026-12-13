# Melding Software Scripts

Free, open-source tools for Windows and macOS — built to simplify everyday computing, system maintenance, troubleshooting, and automation.

[![Website](https://img.shields.io/badge/Website-Melding%20Software-a7192a?style=flat-square)](https://meldingsoftware.com)
[![Windows](https://img.shields.io/badge/Windows-PowerShell-0078D4?style=flat-square)](#windows-scripts)
[![macOS](https://img.shields.io/badge/macOS-Shell-555555?style=flat-square)](#macos-scripts)
[![License](https://img.shields.io/badge/License-MIT-a7192a?style=flat-square)](#license)

## Contents

- [Windows Scripts](#windows-scripts)
- [macOS Scripts](#macos-scripts)
- [Important Notes](#important-notes)
- [License](#license)

---

## Windows Scripts

PowerShell utilities for system optimization, troubleshooting, security inspection, backup, software setup, and everyday tasks.

[Browse Windows Scripts](https://github.com/MeldingSoftware/Scripts/tree/main/Windows)

### Available Tools

- BitLocker Recovery Key
- DeBloater
- Fun Commands
- Group Policy Editor
- Installed Apps
- Largest Files
- [Main Threat](Windows/Main%20Threat.zip) — combines Maintenance and Threat Inspection, then opens both reports after restart.
- Maintenance
- Media Player
- Melder
- Mouse Jiggler
- Network Fix
- OneDrive Backup
- Print Spooler Fix
- Repair Tool
- Start My Day
- System Info
- Threat Inspection
- Update Fix
- Wi-Fi Info
- Windows Security Fix

### Getting Started

1. Download the ZIP file for your preferred tool from the [Melding Software website](https://meldingsoftware.com) or the Windows scripts directory.
2. Extract the ZIP file.
3. Run the included PowerShell script using the provided launcher, where available.

Some tools require administrator permissions depending on the operations they perform.

---

## macOS Scripts

Shell utilities for system maintenance, troubleshooting, repairs, security inspection, application management, and Terminal automation.

[Browse macOS Scripts](https://github.com/MeldingSoftware/Scripts/tree/main/Mac)

### Available Tools

- [Data Transfer](Mac/Data_Transfer.sh)
- DeBloater
- [File Unlocker](Mac/File_Unlocker.sh) — inspect open processes, clear a Finder lock or restore owner write access on an eligible file or folder.
- Fun Commands
- Hardware Diagnostics
- Installed Apps
- Largest Files
- [macOS Installer](Mac/macOS_Installer.sh) — creates a bootable USB installer. The chosen volume is erased. Use `--dry-run` to preview local choices without writing to the USB.
- [Main Threat](Mac/Main_Threat.sh) — runs Maintenance followed by Threat Inspection and opens both reports. Install the complete Mac bundle to include both dependencies.
- Maintenance
- Melder
- [Network Fix](Mac/Network_Fix.sh) — check connectivity, clear DNS caches, refresh an interface or restart Wi-Fi. Each repair requires confirmation.
- Print Spooler Fix
- [Recovery Assistant](Mac/Recovery_Assistant.sh) — standalone Terminal toolkit with embedded Data Transfer. [USB and online instructions](https://meldingsoftware.com/mac/recovery-assistant.html).
- Repair Tool
- System Info
- Threat Inspection
- [Unmelder](Mac/Unmelder.sh)
- Update Fix
- Wi-Fi Info

### Getting Started

Review the [installer source](https://github.com/MeldingSoftware/Scripts/blob/main/Mac/install.sh) before running the following command in Terminal:

```bash
curl -fsSL https://raw.githubusercontent.com/MeldingSoftware/Scripts/main/Mac/install.sh | bash
```

Reopen Terminal, then enter the following command whenever you want to open the Melding Software menu:

```bash
MeldingSoftware
```

---

## Important Notes

- These scripts are provided as-is. Review the source before running any script, particularly those that modify settings, clean files, repair system components, or install or remove applications.
- Antivirus software may flag PowerShell or shell scripts because they automate system tasks. A detection does not necessarily indicate malicious activity, but it should still be reviewed.

## License

Melding Software is free and open source, distributed under the **MIT License**.

---

**Melding Software** · [Website](https://meldingsoftware.com) · [Website Repository](https://github.com/MeldingSoftware/Website)
