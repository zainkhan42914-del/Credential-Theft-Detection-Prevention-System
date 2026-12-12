import tkinter as tk


class CredGuardDOSConsole:
    """
    Project 29: Credential Theft Detection & Prevention System
    Full-Screen Black DOSBox / Turbo Assembler Console GUI for VS Code
    """

    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.root.title("DOSBox - CRED_GUARD.EXE (Project 29)")
        self.root.configure(bg="#000000")
        self.is_fullscreen = True
        self.root.attributes("-fullscreen", True)

        # --- Exact 16-Bit x86 .DATA Segment State ---
        self.priv_level = 0                 # 0 = User Mode, 1 = Kernel/Auth Mode
        self.vault_locked = 0               # 0 = Active, 1 = Locked
        self.fail_count = 0                 # Max = 3
        self.alert_count = 0                # Total security violations
        self.canary_start = [0xAA, 0x55]    # Leading boundary canary
        self.stored_pass = "Secur3#2026"    # Protected credential (11 bytes)
        self.pass_len = 11
        self.canary_end = [0x55, 0xAA]      # Trailing boundary canary

        # Input & UI State
        self.awaiting_password = False
        self.password_buffer = ""
        self.cursor_visible = True
        self.hud_visible = False

        # --- Pure Black Terminal Display ---
        self.text = tk.Text(
            self.root,
            bg="#000000",
            fg="#D4D4D4",
            insertbackground="#000000",
            font=("Consolas", 14),
            borderwidth=0,
            highlightthickness=0,
            padx=28,
            pady=22,
            wrap="word",
            state="disabled",
            cursor="none",
        )
        self.text.pack(fill="both", expand=True)

        # Terminal Color Tags
        self.text.tag_configure("default", foreground="#D4D4D4")
        self.text.tag_configure("banner", foreground="#FFFFFF", font=("Consolas", 14, "bold"))
        self.text.tag_configure("allowed", foreground="#4ADE80")
        self.text.tag_configure("blocked", foreground="#F87171")
        self.text.tag_configure("critical", foreground="#FF4D4D", font=("Consolas", 14, "bold"))
        self.text.tag_configure("system", foreground="#38BDF8")
        self.text.tag_configure("cursor", foreground="#FFFFFF")

        self.text.mark_set("prompt_end", "1.0")
        self.text.mark_gravity("prompt_end", tk.LEFT)

        # --- Optional Live .DATA Register/Memory HUD (Toggle with TAB) ---
        self.hud_frame = tk.Frame(
            self.root,
            bg="#0A0A0A",
            highlightbackground="#333333",
            highlightthickness=1,
            padx=14,
            pady=10,
        )
        self.hud_label = tk.Label(
            self.hud_frame,
            text="",
            bg="#0A0A0A",
            fg="#A3E635",
            font=("Consolas", 10),
            justify="left",
        )
        self.hud_label.pack()

        # --- Keyboard Bindings ---
        self.root.bind("<F11>", self.toggle_fullscreen)
        self.root.bind("<Escape>", self.exit_fullscreen)
        self.root.bind("<Tab>", self.toggle_hud)
        self.root.bind("<Return>", self.on_enter)
        self.root.bind("<BackSpace>", self.on_backspace)
        self.root.bind("<Key>", self.on_key_press)

        self.update_hud()
        self.boot_sequence()
        self.blink_cursor()

    def write(self, msg: str, tag: str = "default") -> None:
        self.text.configure(state="normal")
        self.text.delete("prompt_end", "end-1c")
        self.text.insert("prompt_end", msg, tag)
        self.text.mark_set("prompt_end", "end-1c")
        self.text.insert("prompt_end", "_" if self.cursor_visible else " ", "cursor")
        self.text.see("end")
        self.text.configure(state="disabled")
        self.update_hud()

    def blink_cursor(self) -> None:
        self.cursor_visible = not self.cursor_visible
        self.text.configure(state="normal")
        self.text.delete("prompt_end", "end-1c")
        self.text.insert("prompt_end", "_" if self.cursor_visible else " ", "cursor")
        self.text.configure(state="disabled")
        self.root.after(500, self.blink_cursor)

    def boot_sequence(self) -> None:
        boot_lines = (
            "D:\\>cd d:\\\n"
            "D:\\>TASM D:\\test.asm\n"
            "Turbo Assembler  Version 4.1  Copyright (c) 1988, 1996 Borland International\n\n"
            "Assembling file:   D:\\test.asm  to  test.OBJ\n"
            "Error messages:    None\n"
            "Warning messages:  None\n"
            "Passes:            1\n"
            "Remaining memory:  434k\n\n"
            "D:\\>IF NOT ERRORLEVEL 1 TLINK D:\\test\n"
            "Turbo Link  Version 7.1.30.1. Copyright (c) 1987, 1996 Borland International\n"
            "D:\\>IF NOT ERRORLEVEL 1 D:\\test\n\n"
        )
        self.write(boot_lines, "default")
        banner = (
            "==================================================\n"
            "  CREDENTIAL THEFT DETECTION & PREVENTION SYSTEM  \n"
            "==================================================\n"
        )
        self.write(banner, "banner")
        self.print_menu()

    def print_menu(self) -> None:
        menu = (
            "\n\n[1] Normal Login (Authorized Auth Service)\n"
            "[2] Attack Sim: Unauthorized Memory Dump (Priv=0)\n"
            "[3] Attack Sim: Credential Memory Scraping Scan\n"
            "[4] Attack Sim: Buffer Overflow / Canary Tamper\n"
            "[5] Admin Reset: Restore Canaries & Unlock Vault\n"
            "[6] Exit\n"
            "Select test case (1-6): "
        )
        self.write(menu, "default")

    # --- Security Monitor Subroutines (ACCESS_GATE & CHECK_CANARIES) ---
    def check_canaries(self) -> bool:
        return (
            self.canary_start[0] == 0xAA
            and self.canary_start[1] == 0x55
            and self.canary_end[0] == 0x55
            and self.canary_end[1] == 0xAA
        )

    def access_gate(self) -> bool:
        if self.vault_locked == 1:
            return False
        if not self.check_canaries():
            return False
        if self.priv_level != 1:
            return False
        return True

    # --- Test Cases 1 to 5 ---
    def start_test_normal_auth(self) -> None:
        if not self.check_canaries():
            self.vault_locked = 1
            self.write("\n[CRITICAL] ALERT: Boundary canary corrupted! Vault locked.", "critical")
            self.print_menu()
            return

        if self.vault_locked == 1:
            self.write("\n[LOCKED] Vault is locked due to prior security violation!", "blocked")
            self.print_menu()
            return

        self.awaiting_password = True
        self.password_buffer = ""
        self.write("\nEnter Password: ", "default")

    def finish_test_normal_auth(self) -> None:
        self.awaiting_password = False
        # Elevate privilege through trusted authentication gate, then drop immediately
        self.priv_level = 1
        verified = (
            self.priv_level == 1
            and len(self.password_buffer) == self.pass_len
            and self.password_buffer == self.stored_pass
        )
        self.priv_level = 0

        if verified:
            self.fail_count = 0
            self.write("\n[ALLOWED] Authentication verified. Privilege dropped to 0.", "allowed")
        else:
            self.fail_count += 1
            self.write("\n[DENIED] Invalid password. Attempt logged.", "blocked")
            if self.fail_count >= 3:
                self.vault_locked = 1
                self.write("\n[LOCKED] Vault is locked due to prior security violation!", "blocked")

        self.print_menu()

    def test_unauth_dump(self) -> None:
        self.priv_level = 0
        if not self.access_gate():
            self.alert_count += 1
            self.write("\n[BLOCKED] ALERT: Unauthorized credential read (Priv=0)!", "blocked")
        self.print_menu()

    def test_mem_scrape(self) -> None:
        self.priv_level = 0
        # Bounds check: BX points inside [CANARY_START .. CANARY_END+1] with PRIV_LEVEL = 0
        if self.priv_level != 1:
            self.alert_count += 1
            self.write("\n[BLOCKED] ALERT: Memory scraping in protected range!", "blocked")
        self.print_menu()

    def test_canary_tamper(self) -> None:
        # Simulate out-of-bounds write corrupting trailing canary byte
        self.canary_end[0] = 0xFF
        if not self.check_canaries():
            self.vault_locked = 1
            self.alert_count += 1
            self.write("\n[CRITICAL] ALERT: Boundary canary corrupted! Vault locked.", "critical")
        self.print_menu()

    def test_reset(self) -> None:
        self.canary_start = [0xAA, 0x55]
        self.canary_end = [0x55, 0xAA]
        self.vault_locked = 0
        self.priv_level = 0
        self.fail_count = 0
        self.alert_count = 0
        self.write("\n[SYSTEM] Canaries restored and security counters cleared.", "system")
        self.print_menu()

    # --- Event Handlers ---
    def on_key_press(self, event: tk.Event) -> None:
        if not event.char or not event.char.isprintable():
            return

        if self.awaiting_password:
            if len(self.password_buffer) < 20:  # DOS AH=0Ah buffer limit
                self.password_buffer += event.char
                self.write(event.char, "default")
            return

        choice = event.char
        self.write(choice, "default")

        if choice == "1":
            self.start_test_normal_auth()
        elif choice == "2":
            self.test_unauth_dump()
        elif choice == "3":
            self.test_mem_scrape()
        elif choice == "4":
            self.test_canary_tamper()
        elif choice == "5":
            self.test_reset()
        elif choice == "6":
            self.root.destroy()
        else:
            self.write("\n[ERROR] Invalid selection. Choose 1-6.", "blocked")
            self.print_menu()

    def on_enter(self, event: tk.Event) -> str:
        if self.awaiting_password:
            self.finish_test_normal_auth()
        return "break"

    def on_backspace(self, event: tk.Event) -> str:
        if self.awaiting_password and len(self.password_buffer) > 0:
            self.password_buffer = self.password_buffer[:-1]
            self.text.configure(state="normal")
            self.text.delete("prompt_end", "end-1c")
            self.text.delete("prompt_end - 1 chars", "prompt_end")
            self.text.mark_set("prompt_end", "end-1c")
            self.text.insert("prompt_end", "_" if self.cursor_visible else " ", "cursor")
            self.text.configure(state="disabled")
        return "break"

    def toggle_fullscreen(self, event: tk.Event = None) -> str:
        self.is_fullscreen = not self.is_fullscreen
        self.root.attributes("-fullscreen", self.is_fullscreen)
        return "break"

    def exit_fullscreen(self, event: tk.Event = None) -> str:
        self.is_fullscreen = False
        self.root.attributes("-fullscreen", False)
        return "break"

    def toggle_hud(self, event: tk.Event = None) -> str:
        self.hud_visible = not self.hud_visible
        if self.hud_visible:
            self.hud_frame.place(relx=0.985, rely=0.025, anchor="ne")
        else:
            self.hud_frame.place_forget()
        return "break"

    def update_hud(self) -> None:
        c_start = f"{self.canary_start[0]:02X}h, {self.canary_start[1]:02X}h"
        c_end = f"{self.canary_end[0]:02X}h, {self.canary_end[1]:02X}h"
        hud_text = (
            "--- .DATA SEGMENT & FLAGS (TAB to hide) ---\n"
            f"PRIV_LEVEL   : {self.priv_level}   | VAULT_LOCKED : {self.vault_locked}\n"
            f"FAIL_COUNT   : {self.fail_count}/3 | ALERT_COUNT  : {self.alert_count}\n"
            f"CANARY_START : [{c_start}]\n"
            f"STORED_PASS  : '{self.stored_pass}' (len={self.pass_len})\n"
            f"CANARY_END   : [{c_end}]"
        )
        self.hud_label.configure(text=hud_text)


if __name__ == "__main__":
    app_root = tk.Tk()
    CredGuardDOSConsole(app_root)
    app_root.mainloop()