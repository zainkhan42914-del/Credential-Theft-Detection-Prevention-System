# Credential Theft Detection & Prevention System (Project 29)

A 16-bit x86 Assembly (**MASM / TASM / jsDOS**) security reference monitor that detects and blocks unauthorized credential memory dumps, memory scraping scans, and buffer overflow canary tampering.

---

## 1. Features & Functionality

* **Privilege-Gated Access Control (`PRIV_LEVEL`):** Separates unprivileged user execution (`0`) from trusted authentication routines (`1`), blocking direct credential reads via `ACCESS_GATE`.
* **Memory Boundary Canaries (`CANARY_START` & `CANARY_END`):** Surrounds `STORED_PASS` (`Secur3#2026`) with guard bytes (`0AAh, 055h` and `055h, 0AAh`) to detect buffer overflows or adjacent memory tampering.
* **Constant-Length Credential Verification (`REPE CMPSB`):** Validates exact password length (`PASS_LEN = 11`) and compares bytes via `DS:SI` and `ES:DI`, immediately dropping privilege back to `0` after verification.
* **Automated Brute-Force & Tamper Lockdown (`VAULT_LOCKED`):** Locks the credential vault after 3 consecutive failed logins or upon canary corruption until an administrator runs a reset.
* **Interactive 6-Case Test Suite:**
  * `[1]` **Normal Login:** Verifies valid credentials (`Secur3#2026`) and enforces least-privilege drop.
  * `[2]` **Unauthorized Memory Dump (`Priv=0`):** Simulates a rogue process reading the credential vault; blocked by `ACCESS_GATE`.
  * `[3]` **Credential Memory Scraping Scan:** Simulates an address sweep across `[CANARY_START .. CANARY_END+1]`; blocked and logged.
  * `[4]` **Buffer Overflow / Canary Tamper:** Corrupts `CANARY_END` (`0FFh`), triggering immediate critical lockdown.
  * `[5]` **Admin Reset:** Restores boundary canaries, unlocks the vault, and resets security counters.
  * `[6]` **Exit:** Clears the console and terminates cleanly via `INT 21h / AH=4Ch`.

---

## 2. Installation & Setup Guide

### Prerequisites
* **Visual Studio Code** with the **MASM/TASM** extension installed, **or**
* **DOSBox** with **Turbo Assembler (`TASM`)** and **Turbo Link (`TLINK`)**.

### How to Run in Visual Studio Code
1. Clone or download this repository:
   ```bash
   git clone [https://github.com/zainkhan42914-del/Credential-Theft-Detection-Prevention-System.git](https://github.com/zainkhan42914-del/Credential-Theft-Detection-Prevention-System.git)
   ```
2. Open `cred_guard.asm` in **Visual Studio Code**.
3. Right-click inside the editor and select **Run ASM** to assemble, link, and launch the console.
4. Press keys `1` through `6` to run normal authentication (`Secur3#2026`) and simulated credential-theft attacks.

### How to Run in Standalone DOSBox
```bat
TASM cred_guard.asm
TLINK cred_guard.obj
cred_guard.exe
```

---

## 3. Project Documentation

Detailed system architecture, UML diagrams, data flow specifications, and security requirements are included in the attached project documentation (`SRS_AI_Credential_Theft_Detection_Prevention_System.docx`).

---

## 4. Author & Signature

* **Name:** Zain Islam
* **Registration No:** CSEC231102098
* **Program:** Bachelor of Science in Cyber Security
* **University:** Khawaja Fareed University of Engineering & Information Technology (KFUEIT)

> **Signed:** `Zain Islam`  
> **Date:** December 2026