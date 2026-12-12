# Credential Theft Detection & Prevention System (Project 29)

A host-based **Credential Theft Detection & Prevention System** engineered in **16-bit x86 Assembly (MASM / TASM / jsDOS)** with a companion **Python Full-Screen Console Simulator** and **IEEE Std 830-1998 Software Requirements Specification (SRS)** documentation.

---

## 1. Overview & Security Architecture

Credential-harvesting attacks target sensitive memory buffers (such as LSASS in Windows or protected credential segments in real-mode memory) using unauthorized memory dumps, signature scraping sweeps, and adjacent buffer overflows.

This project implements a software **Reference Monitor** (`ACCESS_GATE` and `CHECK_CANARIES`) that enforces privilege separation, constant-length string verification, boundary canary integrity checks, and automated vault lockdown upon detecting tampering or brute-force attempts.

---

## 2. Core Features & Functionality

* **Privilege-Gated Access Control (`PRIV_LEVEL`):** Separates unprivileged user execution (`0 = User Mode`) from trusted authentication routines (`1 = Kernel/Auth Mode`). Direct memory reads at `PRIV_LEVEL = 0` are intercepted and blocked by `ACCESS_GATE`.
* **Memory Boundary Canaries (`CANARY_START` & `CANARY_END`):** Wraps the protected credential buffer (`STORED_PASS`) with leading (`0AAh, 055h`) and trailing (`055h, 0AAh`) canary guard bytes to detect buffer overflows or out-of-bounds writes.
* **Constant-Length Credential Verification (`REPE CMPSB`):** Validates exact password length (`PASS_LEN = 11`) before comparing input bytes via `DS:SI` and `ES:DI`, elevating privilege temporarily and immediately dropping back to `0`.
* **Automated Brute-Force & Tamper Lockdown (`VAULT_LOCKED`):** Tracks consecutive failed login attempts (`FAIL_COUNT`) and locks the credential vault after 3 failed attempts or any canary corruption until an administrator executes a reset.
* **Interactive 6-Case Security Test Suite:**
  1. `[1] Normal Login (Authorized Auth Service)` — Verifies valid credential (`Secur3#2026`) or logs failed attempts.
  2. `[2] Attack Sim: Unauthorized Memory Dump (Priv=0)` — Simulates an unprivileged credential read; blocked by `ACCESS_GATE`.
  3. `[3] Attack Sim: Credential Memory Scraping Scan` — Simulates an address sweep across `[CANARY_START .. CANARY_END+1]`; blocked and logged.
  4. `[4] Attack Sim: Buffer Overflow / Canary Tamper` — Corrupts `CANARY_END` (`0FFh`), triggering immediate critical lockdown.
  5. `[5] Admin Reset: Restore Canaries & Unlock Vault` — Restores boundary canaries, unlocks the vault, and clears security counters.
  6. `[6] Exit` — Clears the console and terminates cleanly via `INT 21h / AH=4Ch`.

---

## 3. Repository Structure

```text
Credential-Theft-Detection-Prevention-System/
├── README.md                                                     # Setup guide, feature documentation & signature
└── Project-29-CredGuard/
    ├── cred_guard.asm                                            # Complete 16-bit x86 Assembly source code
    ├── cred_guard_gui.py                                         # Full-screen Python DOS console simulator
    └── SRS_AI_Credential_Theft_Detection_Prevention_System.docx  # Detailed project documentation (IEEE 830 SRS)
```

---

## 4. Installation & Setup Guide

### Prerequisites
* **For x86 Assembly (`cred_guard.asm`):** Visual Studio Code with the **MASM/TASM** extension, **or** standalone **DOSBox** with **Turbo Assembler (`TASM`)** and **Turbo Link (`TLINK`)**.
* **For Python Console GUI (`cred_guard_gui.py`):** Python **3.10+** (uses built-in `tkinter`; no external `pip` packages required).

### Option A: Running the 16-Bit x86 Assembly Program (`cred_guard.asm`)
1. Clone or download this repository:
   ```bash
   git clone [https://github.com/zainkhan42914-del/Credential-Theft-Detection-Prevention-System.git](https://github.com/zainkhan42914-del/Credential-Theft-Detection-Prevention-System.git)
   cd Credential-Theft-Detection-Prevention-System/Project-29-CredGuard
   ```
2. Open `cred_guard.asm` in **Visual Studio Code**.
3. Right-click inside the editor and select **Run ASM** (or compile manually in DOSBox):
   ```bat
   TASM cred_guard.asm
   TLINK cred_guard.obj
   cred_guard.exe
   ```
4. Press keys `1` through `6` to test normal login (`Secur3#2026`) and simulated credential-theft attacks.

### Option B: Running the Full-Screen Python Console (`cred_guard_gui.py`)
1. Run the Python simulator from your terminal or VS Code (`Ctrl + F5`):
   ```bash
   python Project-29-CredGuard/cred_guard_gui.py
   ```
2. Press `1`–`6` to run test cases, `Tab` to toggle the live `.DATA` register/canary monitor, and `F11` or `Esc` to toggle full-screen mode.

---

## 5. Project Documentation

Complete system architecture, UML diagrams, data flow specifications, and functional requirements are included in:
* `Project-29-CredGuard/SRS_AI_Credential_Theft_Detection_Prevention_System.docx`

---

## 6. Author & Digital Signature

* **Author Name:** Zain Islam
* **Registration ID:** CSEC231102098
* **Program:** Bachelor of Science in Cyber Security
* **Institution:** Khawaja Fareed University of Engineering & Information Technology (KFUEIT)
* **Project:** Semester Project — Project 29 (Credential Theft Detection & Prevention System)

> **Author Declaration & Signature:**  
> *I hereby certify that this source code, system architecture, and accompanying documentation were developed and tested by **Zain Islam (CSEC231102098)**.*  
> **Signed:** `Zain Islam`  |  **Date:** December 2026
