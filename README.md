# 🔬 Digital Forensics Investigation — File System Analysis

![Tool](https://img.shields.io/badge/Tool-Autopsy%204.x-blue)
![OS](https://img.shields.io/badge/OS-Kali%20Linux-red)
![Status](https://img.shields.io/badge/Status-Complete-success)
![Author](https://img.shields.io/badge/Author-Mounir%20Said-blueviolet)

A structured digital forensics investigation performed on a disk image using **Autopsy** within a controlled Kali Linux environment. Demonstrates evidence acquisition, file system analysis, artifact recovery, and formal forensic reporting.

---

## 📌 Objective

- Recover deleted files and hidden artifacts from a disk image
- Analyze file system metadata and user activity traces
- Maintain proper chain-of-custody throughout investigation
- Validate forensic integrity using cryptographic hash verification
- Produce a professional forensic investigation report

---

## 🧰 Tools & Technologies

| Tool | Purpose |
|------|---------|
| **Autopsy 4.x** | Primary forensic analysis platform |
| **Kali Linux** | Forensic investigation environment |
| **md5sum / sha256sum** | Hash verification & integrity validation |
| **Python 3** | Custom artifact extraction scripts |
| **strings / file** | Binary artifact inspection |

---

## 📁 Repository Structure

```
digital-forensics/
├── README.md
├── scripts/
│   ├── hash_verify.py           # Hash verification tool (MD5 + SHA256)
│   ├── artifact_extractor.py    # Extract and categorize file artifacts
│   └── timeline_builder.py      # Build forensic timeline from metadata
├── reports/
│   └── forensic_investigation_report.md
└── checklists/
    └── investigation_checklist.md
```

---

## 🔍 Investigation Methodology

Following the **NIST SP 800-86** digital forensics process:

```
1. IDENTIFICATION    → Identify evidence sources, document scope
        ↓
2. COLLECTION        → Acquire disk image, verify hash integrity
        ↓
3. EXAMINATION       → Mount image read-only, extract artifacts
        ↓
4. ANALYSIS          → Correlate artifacts, reconstruct timeline
        ↓
5. REPORTING         → Document findings with evidence references
```

---

## ⚙️ Setup & Usage

### Step 1 — Verify Image Integrity
```bash
# Generate hash of acquired image
python3 scripts/hash_verify.py --file evidence.dd --algorithm sha256

# Expected output:
# [✓] SHA256: a3f2b1... | File: evidence.dd | Status: VERIFIED
```

### Step 2 — Mount Image Read-Only (never write to evidence)
```bash
sudo mount -o ro,loop evidence.dd /mnt/forensics/
```

### Step 3 — Extract Artifacts
```bash
python3 scripts/artifact_extractor.py --image /mnt/forensics/ --output artifacts/
```

### Step 4 — Build Timeline
```bash
python3 scripts/timeline_builder.py --artifacts artifacts/ --output timeline.csv
```

---

## 📊 Key Artifacts Recovered (Sample)

| Artifact | Location | Significance |
|----------|----------|--------------|
| Deleted PDF files | `$Recycle.Bin` | Documents removed before imaging |
| Browser history | `AppData/Local/Chrome` | User activity trace |
| USB connection logs | Registry `USBSTOR` | External device usage |
| Prefetch files | `C:/Windows/Prefetch` | Recently executed programs |
| Shadow copies | VSS | Previous file versions |

---

## 👤 Author

**Mounir Said** — Aspiring SOC Analyst / DFIR Specialist  
[LinkedIn](https://www.linkedin.com/in/said-mounir) | [GitHub](https://github.com/mounir-said)
