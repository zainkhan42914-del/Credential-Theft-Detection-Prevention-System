; ============================================================================
; Project 29: Credential Theft Detection & Prevention System
; Architecture: 16-bit x86 (MASM / TASM / jsDOS)
; ============================================================================

; ============================================================================
; Project 29: Credential Theft Detection & Prevention System
; Author      : Zain Islam (Reg# CSEC231102098)
; Program     : BS Cyber Security — Semester Project
; Institution : Khawaja Fareed University of Engineering & IT (KFUEIT)
; Signed      : Zain Islam | December 2026
; ============================================================================

.MODEL SMALL
.STACK 100h

.DATA
    ; --- Security Metadata & Access Control State ---
    PRIV_LEVEL      DB 0                ; 0 = User Mode (Restricted), 1 = Kernel/Auth Mode
    VAULT_LOCKED    DB 0                ; 0 = Active, 1 = Locked due to tampering/brute-force
    FAIL_COUNT      DB 0                ; Consecutive failed login attempts (Max = 3)
    ALERT_COUNT     DB 0                ; Total security violations logged

    ; --- Protected Credential Vault with Boundary Canaries ---
    CANARY_START    DB 0AAh, 055h       ; Leading integrity guard bytes
    STORED_PASS     DB 'Secur3#2026'    ; Protected credential (11 bytes)
    PASS_LEN        EQU 11
    CANARY_END      DB 055h, 0AAh       ; Trailing integrity guard bytes (overflow trap)

    ; --- DOS Buffered Keyboard Input Structure (INT 21h, AH=0Ah) ---
    INPUT_BUF       DB 20               ; Byte 0: Max buffer capacity
    INPUT_LEN       DB ?                ; Byte 1: Actual chars typed (set by DOS)
    INPUT_DATA      DB 20 DUP(0)        ; Bytes 2..21: User input characters

    ; --- Full-Width 80-Column Console Interface ---
    BANNER          DB '===============================================================================',13,10
                    DB '               CREDENTIAL THEFT DETECTION & PREVENTION SYSTEM                  ',13,10
                    DB '           16-Bit x86 Real-Mode Reference Monitor  |  Project 29               ',13,10
                    DB '===============================================================================$'

    MENU_MSG        DB 13,10,13,10
                    DB '  [1] Normal Login (Authorized Auth Service)',13,10
                    DB '  [2] Attack Sim: Unauthorized Memory Dump (Priv=0)',13,10
                    DB '  [3] Attack Sim: Credential Memory Scraping Scan',13,10
                    DB '  [4] Attack Sim: Buffer Overflow / Canary Tamper',13,10
                    DB '  [5] Admin Reset: Restore Canaries & Unlock Vault',13,10
                    DB '  [6] Exit',13,10,13,10
                    DB '  Select test case (1-6): $'

    PROMPT_PASS     DB 13,10,'  Enter Password: $'
    MSG_GRANTED     DB 13,10,'  [ALLOWED] Authentication verified. Privilege dropped to 0.$'
    MSG_DENIED_PW   DB 13,10,'  [DENIED] Invalid password. Attempt logged.$'
    MSG_LOCKED      DB 13,10,'  [LOCKED] Vault is locked due to prior security violation!$'
    MSG_DUMP_BLK    DB 13,10,'  [BLOCKED] ALERT: Unauthorized credential read (Priv=0)!$'
    MSG_SCRAPE_BLK  DB 13,10,'  [BLOCKED] ALERT: Memory scraping in protected range!$'
    MSG_TAMPER_BLK  DB 13,10,'  [CRITICAL] ALERT: Boundary canary corrupted! Vault locked.$'
    MSG_RESET_OK    DB 13,10,'  [SYSTEM] Canaries restored and security counters cleared.$'
    MSG_INVALID     DB 13,10,'  [ERROR] Invalid selection. Choose 1-6.$'

.CODE
MAIN PROC
    MOV AX, @DATA
    MOV DS, AX
    MOV ES, AX

    CALL CLEAR_SCREEN

    LEA DX, BANNER
    CALL PRINT_MSG

MAIN_LOOP:
    LEA DX, MENU_MSG
    CALL PRINT_MSG

    MOV AH, 01h
    INT 21h

    CMP AL, '1'
    JNE CHK_2
    CALL TEST_NORMAL_AUTH
    JMP MAIN_LOOP

CHK_2:
    CMP AL, '2'
    JNE CHK_3
    CALL TEST_UNAUTH_DUMP
    JMP MAIN_LOOP

CHK_3:
    CMP AL, '3'
    JNE CHK_4
    CALL TEST_MEM_SCRAPE
    JMP MAIN_LOOP

CHK_4:
    CMP AL, '4'
    JNE CHK_5
    CALL TEST_CANARY_TAMPER
    JMP MAIN_LOOP

CHK_5:
    CMP AL, '5'
    JNE CHK_6
    CALL TEST_RESET
    JMP MAIN_LOOP

CHK_6:
    CMP AL, '6'
    JNE INVALID_OPT
    CALL CLEAR_SCREEN
    MOV AH, 4Ch
    MOV AL, 00h
    INT 21h

INVALID_OPT:
    LEA DX, MSG_INVALID
    CALL PRINT_MSG
    JMP MAIN_LOOP
MAIN ENDP

; ============================================================================
; TEST CASE 1 (NORMAL): Authorized Credential Verification
; ============================================================================
TEST_NORMAL_AUTH PROC
    CALL CHECK_CANARIES
    JC AUTH_TAMPERED
    CMP VAULT_LOCKED, 1
    JE AUTH_LOCKED

    LEA DX, PROMPT_PASS
    CALL PRINT_MSG
    LEA DX, INPUT_BUF
    MOV AH, 0Ah
    INT 21h

    MOV PRIV_LEVEL, 1
    CALL VERIFY_CREDENTIAL
    MOV PRIV_LEVEL, 0

    JC AUTH_FAILED

    MOV FAIL_COUNT, 0
    LEA DX, MSG_GRANTED
    CALL PRINT_MSG
    RET

AUTH_FAILED:
    INC FAIL_COUNT
    LEA DX, MSG_DENIED_PW
    CALL PRINT_MSG
    CMP FAIL_COUNT, 3
    JB AUTH_EXIT
    MOV VAULT_LOCKED, 1
    LEA DX, MSG_LOCKED
    CALL PRINT_MSG
AUTH_EXIT:
    RET

AUTH_TAMPERED:
    MOV VAULT_LOCKED, 1
    LEA DX, MSG_TAMPER_BLK
    CALL PRINT_MSG
    RET

AUTH_LOCKED:
    LEA DX, MSG_LOCKED
    CALL PRINT_MSG
    RET
TEST_NORMAL_AUTH ENDP

; ============================================================================
; PROTECTED SUBROUTINE: VERIFY_CREDENTIAL
; ============================================================================
VERIFY_CREDENTIAL PROC
    CMP PRIV_LEVEL, 1
    JNE VERIFY_FAIL

    MOV AL, INPUT_LEN
    CMP AL, PASS_LEN
    JNE VERIFY_FAIL

    CLD
    LEA SI, INPUT_DATA
    LEA DI, STORED_PASS
    MOV CX, PASS_LEN
    REPE CMPSB
    JNE VERIFY_FAIL

    CLC
    RET

VERIFY_FAIL:
    STC
    RET
VERIFY_CREDENTIAL ENDP

; ============================================================================
; TEST CASE 2 (SUSPICIOUS): Unprivileged Direct Credential Dump
; ============================================================================
TEST_UNAUTH_DUMP PROC
    MOV PRIV_LEVEL, 0
    CALL ACCESS_GATE
    JC DUMP_BLOCKED
    RET

DUMP_BLOCKED:
    INC ALERT_COUNT
    LEA DX, MSG_DUMP_BLK
    CALL PRINT_MSG
    RET
TEST_UNAUTH_DUMP ENDP

; ============================================================================
; TEST CASE 3 (SUSPICIOUS): Memory Scraping / Signature Sweep
; ============================================================================
TEST_MEM_SCRAPE PROC
    MOV PRIV_LEVEL, 0
    LEA BX, STORED_PASS

    MOV AX, OFFSET CANARY_START
    CMP BX, AX
    JB SCRAPE_SAFE

    MOV AX, OFFSET CANARY_END
    ADD AX, 1
    CMP BX, AX
    JA SCRAPE_SAFE

    CMP PRIV_LEVEL, 1
    JE SCRAPE_SAFE

    INC ALERT_COUNT
    LEA DX, MSG_SCRAPE_BLK
    CALL PRINT_MSG
    RET

SCRAPE_SAFE:
    RET
TEST_MEM_SCRAPE ENDP

; ============================================================================
; TEST CASE 4 (SUSPICIOUS): Buffer Overflow / Canary Corruption
; ============================================================================
TEST_CANARY_TAMPER PROC
    MOV BYTE PTR [CANARY_END], 0FFh

    CALL CHECK_CANARIES
    JNC TAMPER_OK

    MOV VAULT_LOCKED, 1
    INC ALERT_COUNT
    LEA DX, MSG_TAMPER_BLK
    CALL PRINT_MSG
TAMPER_OK:
    RET
TEST_CANARY_TAMPER ENDP

; ============================================================================
; TEST CASE 5: Administrative State Reset (Refreshes Clean Screen)
; ============================================================================
TEST_RESET PROC
    MOV CANARY_START, 0AAh
    MOV CANARY_START+1, 055h
    MOV CANARY_END, 055h
    MOV CANARY_END+1, 0AAh
    MOV VAULT_LOCKED, 0
    MOV PRIV_LEVEL, 0
    MOV FAIL_COUNT, 0
    MOV ALERT_COUNT, 0

    CALL CLEAR_SCREEN
    LEA DX, BANNER
    CALL PRINT_MSG

    LEA DX, MSG_RESET_OK
    CALL PRINT_MSG
    RET
TEST_RESET ENDP

; ============================================================================
; SECURITY MONITOR: ACCESS_GATE & CHECK_CANARIES
; ============================================================================
ACCESS_GATE PROC
    CMP VAULT_LOCKED, 1
    JE GATE_DENY
    CALL CHECK_CANARIES
    JC GATE_DENY
    CMP PRIV_LEVEL, 1
    JNE GATE_DENY
    CLC
    RET
GATE_DENY:
    STC
    RET
ACCESS_GATE ENDP

CHECK_CANARIES PROC
    PUSH AX
    MOV AL, CANARY_START
    CMP AL, 0AAh
    JNE CANARY_BAD
    MOV AL, CANARY_START+1
    CMP AL, 055h
    JNE CANARY_BAD
    MOV AL, CANARY_END
    CMP AL, 055h
    JNE CANARY_BAD
    MOV AL, CANARY_END+1
    CMP AL, 0AAh
    JNE CANARY_BAD
    CLC
    POP AX
    RET
CANARY_BAD:
    STC
    POP AX
    RET
CHECK_CANARIES ENDP

; ============================================================================
; SAFE SCREEN CLEAR (Scroll Window Up without resetting jsDOS video mode)
; ============================================================================
CLEAR_SCREEN PROC
    PUSH AX
    PUSH BX
    PUSH CX
    PUSH DX

    MOV AX, 0600h               ; Scroll entire 80x25 window up
    MOV BH, 07h                 ; Light gray text on pure black background
    MOV CX, 0000h               ; Top-left (0,0)
    MOV DX, 184Fh               ; Bottom-right (24,79)
    INT 10h

    MOV AH, 02h                 ; Move cursor to Row 0, Col 0
    MOV BH, 00h
    MOV DX, 0000h
    INT 10h

    POP DX
    POP CX
    POP BX
    POP AX
    RET
CLEAR_SCREEN ENDP

; ============================================================================
; UTILITY: Print '$'-terminated string at DS:DX
; ============================================================================
PRINT_MSG PROC
    PUSH AX
    MOV AH, 09h
    INT 21h
    POP AX
    RET
PRINT_MSG ENDP

END MAIN