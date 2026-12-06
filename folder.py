import base64
import hashlib
import os
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox
from cryptography.fernet import Fernet, InvalidToken


def derive_key(password: str, salt: bytes) -> bytes:
    key = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        iterations=300_000,
        dklen=32,
    )
    return base64.urlsafe_b64encode(key)


def lock_folder(folder_path: Path, password: str) -> str:
    meta_file = folder_path / ".vault.salt"
    if meta_file.exists():
        return "Bu papka eýýäm gulplanan!"

    salt = os.urandom(16)
    fernet = Fernet(derive_key(password, salt))

    count = 0
    for file in folder_path.rglob("*"):
        if file.is_file() and file.name != ".vault.salt" and not file.name.endswith(".enc"):
            data = file.read_bytes()
            encrypted = fernet.encrypt(data)
            enc_file = file.with_name(file.name + ".enc")
            enc_file.write_bytes(encrypted)
            file.unlink()
            count += 1

    meta_file.write_bytes(salt)
    return f"Üstünlikli! {count} sany faýl şifrlendi we gulplandy."


def unlock_folder(folder_path: Path, password: str) -> str:
    meta_file = folder_path / ".vault.salt"
    if not meta_file.exists():
        return "Bu papkada gulplama maglumaty (.vault.salt) tapylmady."

    salt = meta_file.read_bytes()
    fernet = Fernet(derive_key(password, salt))

    enc_files = list(folder_path.rglob("*.enc"))
    if not enc_files:
        return "Açylmaly şifrlendirilen faýl tapylmady."

    try:
        fernet.decrypt(enc_files[0].read_bytes())
    except InvalidToken:
        return "Ýalňyş kod! Faýllar açylmady."

    restored = 0
    for enc_file in enc_files:
        decrypted = fernet.decrypt(enc_file.read_bytes())
        orig_file = enc_file.with_name(enc_file.stem)
        orig_file.write_bytes(decrypted)
        enc_file.unlink()
        restored += 1

    meta_file.unlink()
    return f"Kod dogry! {restored} sany faýl açyldy."


class FolderLockerApp:
    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.root.title("Papka Gulplaýjy")
        self.root.geometry("440x250")
        self.root.resizable(False, False)

        # Papka saýlamak bölümi
        tk.Label(root, text="Papka ýoly:", font=("Arial", 10, "bold")).pack(
            anchor="w", padx=20, pady=(15, 2)
        )
        path_frame = tk.Frame(root)
        path_frame.pack(fill="x", padx=20)

        self.folder_var = tk.StringVar()
        self.path_entry = tk.Entry(path_frame, textvariable=self.folder_var, width=38)
        self.path_entry.pack(side="left", fill="x", expand=True)

        tk.Button(path_frame, text="Saýla...", command=self.browse_folder).pack(
            side="right", padx=(8, 0)
        )

        # Kod (parol) bölümi
        tk.Label(root, text="Kod (Parol):", font=("Arial", 10, "bold")).pack(
            anchor="w", padx=20, pady=(12, 2)
        )
        self.pass_var = tk.StringVar()
        self.pass_entry = tk.Entry(root, textvariable=self.pass_var, show="*", width=45)
        self.pass_entry.pack(padx=20, fill="x")

        # Hereket düwmeleri
        btn_frame = tk.Frame(root)
        btn_frame.pack(pady=20)

        tk.Button(
            btn_frame,
            text="🔒 Gulplamak",
            bg="#d9534f",
            fg="white",
            width=15,
            font=("Arial", 10, "bold"),
            command=self.handle_lock,
        ).pack(side="left", padx=10)

        tk.Button(
            btn_frame,
            text="🔓 Açmak",
            bg="#5cb85c",
            fg="white",
            width=15,
            font=("Arial", 10, "bold"),
            command=self.handle_unlock,
        ).pack(side="left", padx=10)

        # Ýagdaý habary
        self.status_label = tk.Label(root, text="", fg="#555555", font=("Arial", 9))
        self.status_label.pack(pady=(0, 10))

    def browse_folder(self) -> None:
        selected = filedialog.askdirectory()
        if selected:
            self.folder_var.set(selected)

    def _validate_inputs(self) -> tuple[Path, str] | None:
        folder_str = self.folder_var.get().strip()
        password = self.pass_var.get()

        if not folder_str:
            messagebox.showwarning("Duýduryş", "Ilki bilen papkany saýlaň.")
            return None

        folder = Path(folder_str)
        if not folder.exists() or not folder.is_dir():
            messagebox.showerror("Ýalňyşlyk", "Görkezilen papka tapylmady.")
            return None

        if not password:
            messagebox.showwarning("Duýduryş", "Kody (paroly) giriziň.")
            return None

        return folder, password

    def handle_lock(self) -> None:
        validated = self._validate_inputs()
        if not validated:
            return
        folder, password = validated

        confirm = messagebox.askyesno(
            "Tassyklama",
            f"'{folder.name}' papkasyndaky ähli faýllar şifrlener.\nDowam etmelimi?",
        )
        if not confirm:
            return

        result = lock_folder(folder, password)
        self.status_label.config(text=result)
        self.pass_var.set("")
        messagebox.showinfo("Netije", result)

    def handle_unlock(self) -> None:
        validated = self._validate_inputs()
        if not validated:
            return
        folder, password = validated

        result = unlock_folder(folder, password)
        self.status_label.config(text=result)
        self.pass_var.set("")
        if "Ýalňyş kod" in result:
            messagebox.showerror("Ýalňyşlyk", result)
        else:
            messagebox.showinfo("Netije", result)


if __name__ == "__main__":
    root = tk.Tk()
    app = FolderLockerApp(root)
    root.mainloop()