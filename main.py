import tkinter as tk
from tkinter import messagebox, simpledialog
import secrets
import string
import json
import os
from datetime import datetime
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
import base64

VAULT_FILE = "vault.json"
SALT_FILE  = ".vault_salt"

BG       = "#1e1e2e"
SURFACE  = "#2a2a3e"
ACCENT   = "#7c6af7"
ACCENT2  = "#a78bfa"
TEXT     = "#e2e0ff"
SUBTEXT  = "#9090b0"
SUCCESS  = "#4ade80"
DANGER   = "#f87171"
ENTRY_BG = "#13131f"

fernet = None  # set after master password is verified

# ── Encryption helpers ───────────────────────────────────────────
def get_or_create_salt():
    if os.path.exists(SALT_FILE):
        with open(SALT_FILE, "rb") as f:
            return f.read()
    salt = secrets.token_bytes(16)
    with open(SALT_FILE, "wb") as f:
        f.write(salt)
    return salt

def derive_key(master_password: str, salt: bytes) -> Fernet:
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=480000,
    )
    key = base64.urlsafe_b64encode(kdf.derive(master_password.encode()))
    return Fernet(key)

def load_vault(f: Fernet):
    if not os.path.exists(VAULT_FILE):
        return []
    with open(VAULT_FILE, "rb") as file:
        data = file.read()
    if not data.strip():
        return []
    try:
        decrypted = f.decrypt(data)
        return json.loads(decrypted)
    except Exception:
        return None  # wrong master password

def save_vault(data: list, f: Fernet):
    encrypted = f.encrypt(json.dumps(data).encode())
    with open(VAULT_FILE, "wb") as file:
        file.write(encrypted)

# ── Master password prompt ───────────────────────────────────────
def ask_master_password():
    """
    Show a blocking Tk dialog before the main window appears.
    Returns (fernet, is_new_vault).
    """
    salt = get_or_create_salt()
    is_new = not os.path.exists(VAULT_FILE)

    win = tk.Toplevel()
    win.title("Vault Login")
    win.configure(bg=BG)
    win.resizable(False, False)
    win.grab_set()

    # Centre on screen
    win.update_idletasks()
    win.geometry("340x220")
    x = (win.winfo_screenwidth()  - 340) // 2
    y = (win.winfo_screenheight() - 220) // 2
    win.geometry(f"340x220+{x}+{y}")

    tk.Label(win, text="🔐  Vault Login", bg=BG, fg=TEXT,
             font=("Segoe UI", 13, "bold")).pack(pady=(20, 4))

    msg = "Create a master password for your vault:" if is_new else "Enter your master password to unlock the vault:"
    tk.Label(win, text=msg, bg=BG, fg=SUBTEXT,
             font=("Segoe UI", 9), wraplength=300).pack(pady=(0, 10))

    pwd_var = tk.StringVar()
    entry = tk.Entry(win, textvariable=pwd_var, show="•", bg=ENTRY_BG, fg=ACCENT2,
                     insertbackground=TEXT, relief="flat",
                     font=("Segoe UI", 11), justify="center", width=28)
    entry.pack(ipady=6, padx=24)
    entry.focus_set()

    result = {"fernet": None, "ok": False}

    def attempt():
        pwd = pwd_var.get().strip()
        if not pwd:
            messagebox.showerror("Error", "Password cannot be empty.", parent=win)
            return
        f = derive_key(pwd, salt)
        if is_new:
            save_vault([], f)
            result["fernet"] = f
            result["ok"] = True
            win.destroy()
        else:
            loaded = load_vault(f)
            if loaded is None:
                messagebox.showerror("Wrong password",
                                     "Incorrect master password. Try again.", parent=win)
                pwd_var.set("")
            else:
                result["fernet"] = f
                result["ok"] = True
                win.destroy()

    tk.Button(win, text="Unlock", command=attempt,
              bg=ACCENT, fg="white", relief="flat", cursor="hand2",
              font=("Segoe UI", 10, "bold"), pady=6, width=20).pack(pady=14)

    entry.bind("<Return>", lambda e: attempt())
    win.protocol("WM_DELETE_WINDOW", lambda: os._exit(0))
    win.wait_window()
    return result["fernet"]

# ── Password generation ──────────────────────────────────────────
def generate_password():
    length = length_var.get()
    characters = ""
    if var_lower.get():   characters += string.ascii_lowercase
    if var_upper.get():   characters += string.ascii_uppercase
    if var_digits.get():  characters += string.digits
    if var_symbols.get(): characters += string.punctuation

    if not characters:
        messagebox.showerror("Error", "Select at least one character type.")
        return

    pwd = "".join(secrets.choice(characters) for _ in range(length))
    password_var.set(pwd)
    update_strength(pwd)

def update_strength(pwd):
    if not pwd:
        strength_label.config(text="Strength: —", fg=SUBTEXT)
        return
    score = 0
    if any(c.islower() for c in pwd): score += 1
    if any(c.isupper() for c in pwd): score += 1
    if any(c.isdigit() for c in pwd): score += 1
    if any(c in string.punctuation for c in pwd): score += 1
    if len(pwd) >= 16: score += 1

    labels = ["Very Weak", "Weak", "Fair", "Strong", "Very Strong"]
    colors = [DANGER, "#fb923c", "#facc15", ACCENT2, SUCCESS]
    idx = min(score, 4)
    strength_label.config(text=f"Strength: {labels[idx]}", fg=colors[idx])

def copy_to_clipboard():
    pwd = password_var.get()
    if not pwd:
        messagebox.showwarning("Nothing to copy", "Generate a password first.")
        return
    root.clipboard_clear()
    root.clipboard_append(pwd)
    copy_btn.config(text="✔ Copied!", fg=SUCCESS)
    root.after(1500, lambda: copy_btn.config(text="Copy to Clipboard", fg=TEXT))

# ── Vault UI ─────────────────────────────────────────────────────
def save_to_vault():
    pwd = password_var.get()
    if not pwd:
        messagebox.showwarning("No password", "Generate a password first.")
        return
    site = simpledialog.askstring("Save Password", "Enter site / account name:", parent=root)
    if not site:
        return
    vault = load_vault(fernet)
    vault.append({
        "site": site,
        "password": pwd,
        "saved": datetime.now().strftime("%Y-%m-%d %H:%M")
    })
    save_vault(vault, fernet)
    refresh_vault()
    messagebox.showinfo("Saved", f"Password saved for '{site}'.")

def delete_entry(idx):
    vault = load_vault(fernet)
    if 0 <= idx < len(vault):
        vault.pop(idx)
        save_vault(vault, fernet)
        refresh_vault()

def copy_vault_pwd(pwd):
    root.clipboard_clear()
    root.clipboard_append(pwd)
    messagebox.showinfo("Copied", "Password copied to clipboard.")

def refresh_vault():
    for widget in vault_list_frame.winfo_children():
        widget.destroy()

    vault = load_vault(fernet)
    if not vault:
        tk.Label(vault_list_frame, text="No passwords saved yet.",
                 bg=BG, fg=SUBTEXT, font=("Segoe UI", 9, "italic")).pack(pady=10)
        return

    for i, entry in enumerate(vault):
        row = tk.Frame(vault_list_frame, bg=SURFACE, pady=6, padx=8)
        row.pack(fill="x", pady=3)

        left = tk.Frame(row, bg=SURFACE)
        left.pack(side="left", fill="x", expand=True)

        tk.Label(left, text=entry["site"], bg=SURFACE, fg=TEXT,
                 font=("Segoe UI", 10, "bold")).pack(anchor="w")
        masked = "•" * min(len(entry["password"]), 20)
        tk.Label(left, text=f"{masked}   {entry['saved']}",
                 bg=SURFACE, fg=SUBTEXT, font=("Segoe UI", 8)).pack(anchor="w")

        right = tk.Frame(row, bg=SURFACE)
        right.pack(side="right")

        tk.Button(right, text="Copy", bg=ACCENT, fg="white",
                  relief="flat", cursor="hand2", padx=6,
                  command=lambda p=entry["password"]: copy_vault_pwd(p)).pack(side="left", padx=2)
        tk.Button(right, text="✕", bg=DANGER, fg="white",
                  relief="flat", cursor="hand2", padx=6,
                  command=lambda i=i: delete_entry(i)).pack(side="left")

# ── Root window (hidden until login) ────────────────────────────
root = tk.Tk()
root.withdraw()

fernet = ask_master_password()
if fernet is None:
    os._exit(0)

root.deiconify()
root.title("Password Manager")
root.configure(bg=BG)
root.resizable(False, False)
root.geometry("460x640")

# Header
header = tk.Frame(root, bg=ACCENT, pady=14)
header.pack(fill="x")
tk.Label(header, text="🔐  Password Manager", bg=ACCENT, fg="white",
         font=("Segoe UI", 14, "bold")).pack()

# Generator card
card = tk.Frame(root, bg=SURFACE, padx=18, pady=14)
card.pack(fill="x", padx=14, pady=(14, 6))
card.columnconfigure(0, weight=1)

tk.Label(card, text="Password Length", bg=SURFACE, fg=SUBTEXT,
         font=("Segoe UI", 9)).grid(row=0, column=0, sticky="w")
length_var = tk.IntVar(value=16)
tk.Label(card, textvariable=length_var, bg=SURFACE, fg=ACCENT2,
         font=("Segoe UI", 9, "bold"), width=3).grid(row=0, column=1, sticky="e")

tk.Scale(card, from_=8, to=30, orient="horizontal", variable=length_var,
         bg=SURFACE, fg=TEXT, troughcolor=ENTRY_BG, highlightthickness=0,
         showvalue=False).grid(row=1, column=0, columnspan=2, sticky="ew", pady=(0, 8))

var_lower   = tk.BooleanVar(value=True)
var_upper   = tk.BooleanVar(value=True)
var_digits  = tk.BooleanVar(value=True)
var_symbols = tk.BooleanVar(value=False)

chk_frame = tk.Frame(card, bg=SURFACE)
chk_frame.grid(row=2, column=0, columnspan=2, sticky="w", pady=(0, 10))
for col, (text, var) in enumerate([("Lowercase", var_lower), ("Uppercase", var_upper),
                                    ("Digits", var_digits), ("Symbols", var_symbols)]):
    tk.Checkbutton(chk_frame, text=text, variable=var, bg=SURFACE, fg=TEXT,
                   selectcolor=ACCENT, activebackground=SURFACE,
                   font=("Segoe UI", 9)).grid(row=col // 2, column=col % 2,
                                              sticky="w", padx=(0, 20))

tk.Button(card, text="⚡  Generate Password", command=generate_password,
          bg=ACCENT, fg="white", relief="flat", cursor="hand2",
          font=("Segoe UI", 10, "bold"), pady=8).grid(
    row=3, column=0, columnspan=2, sticky="ew", pady=(4, 8))

password_var = tk.StringVar()
tk.Entry(card, textvariable=password_var, bg=ENTRY_BG, fg=ACCENT2,
         insertbackground=TEXT, relief="flat",
         font=("Consolas", 11), justify="center").grid(
    row=4, column=0, columnspan=2, sticky="ew", ipady=7, pady=(0, 6))

strength_label = tk.Label(card, text="Strength: —", bg=SURFACE, fg=SUBTEXT,
                           font=("Segoe UI", 9))
strength_label.grid(row=5, column=0, sticky="w")

btn_frame = tk.Frame(card, bg=SURFACE)
btn_frame.grid(row=6, column=0, columnspan=2, sticky="ew", pady=(8, 0))
btn_frame.columnconfigure(0, weight=1)
btn_frame.columnconfigure(1, weight=1)

copy_btn = tk.Button(btn_frame, text="Copy to Clipboard", command=copy_to_clipboard,
                     bg=SURFACE, fg=TEXT, relief="flat", cursor="hand2",
                     font=("Segoe UI", 9), pady=6,
                     highlightbackground=ACCENT, highlightthickness=1)
copy_btn.grid(row=0, column=0, sticky="ew", padx=(0, 4))

tk.Button(btn_frame, text="💾  Save to Vault", command=save_to_vault,
          bg=SUCCESS, fg="#0a0a0a", relief="flat", cursor="hand2",
          font=("Segoe UI", 9, "bold"), pady=6).grid(row=0, column=1, sticky="ew")

# Vault section
tk.Label(root, text="SAVED PASSWORDS", bg=BG, fg=SUBTEXT,
         font=("Segoe UI", 8, "bold")).pack(anchor="w", padx=14, pady=(10, 2))

vault_frame = tk.Frame(root, bg=BG)
vault_frame.pack(fill="both", expand=True, padx=14, pady=(0, 14))

canvas = tk.Canvas(vault_frame, bg=BG, highlightthickness=0)
scrollbar = tk.Scrollbar(vault_frame, orient="vertical", command=canvas.yview)
canvas.configure(yscrollcommand=scrollbar.set)
scrollbar.pack(side="right", fill="y")
canvas.pack(side="left", fill="both", expand=True)

vault_list_frame = tk.Frame(canvas, bg=BG)
canvas_window = canvas.create_window((0, 0), window=vault_list_frame, anchor="nw")

vault_list_frame.bind("<Configure>", lambda e: canvas.configure(scrollregion=canvas.bbox("all")))
canvas.bind("<Configure>", lambda e: canvas.itemconfig(canvas_window, width=e.width))

refresh_vault()
root.mainloop()