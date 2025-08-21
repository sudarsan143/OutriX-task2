import os
import getpass
import tkinter as tk
from tkinter import filedialog, messagebox
from cryptography.hazmat.primitives import padding, hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend

# Your core encryption/decryption functions from the original CLI tool
def derive_key(password: bytes, salt: bytes):
    """
    Derives a cryptographic key from a user password and a salt using PBKDF2HMAC.
    """
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,  # AES-256 key size
        salt=salt,
        iterations=100000,
        backend=default_backend()
    )
    return kdf.derive(password)

def encrypt_file(file_path: str, password: str):
    """
    Encrypts a file using AES-256 with a password-derived key.
    """
    try:
        salt = os.urandom(16)
        key = derive_key(password.encode('utf-8'), salt)
        iv = os.urandom(16)  # AES requires a 16-byte IV

        cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
        encryptor = cipher.encryptor()

        with open(file_path, 'rb') as f_in:
            plaintext = f_in.read()
        
        # Pad the plaintext to be a multiple of the block size
        padder = padding.PKCS7(algorithms.AES.block_size).padder()
        padded_data = padder.update(plaintext) + padder.finalize()

        ciphertext = encryptor.update(padded_data) + encryptor.finalize()

        # Write the salt, IV, and ciphertext to the output file
        with open(file_path + '.enc', 'wb') as f_out:
            f_out.write(salt)
            f_out.write(iv)
            f_out.write(ciphertext)
        
        return True, f"File '{os.path.basename(file_path)}' successfully encrypted to '{os.path.basename(file_path)}.enc'."
    except Exception as e:
        return False, f"Encryption failed. Error: {e}"

def decrypt_file(file_path: str, password: str):
    """
    Decrypts an AES-256 encrypted file.
    """
    try:
        with open(file_path, 'rb') as f_in:
            salt = f_in.read(16)
            iv = f_in.read(16)
            ciphertext = f_in.read()
    except FileNotFoundError:
        return False, f"Error: File '{os.path.basename(file_path)}' not found."

    try:
        key = derive_key(password.encode('utf-8'), salt)
        cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
        decryptor = cipher.decryptor()

        decrypted_padded_data = decryptor.update(ciphertext) + decryptor.finalize()
        unpadder = padding.PKCS7(algorithms.AES.block_size).unpadder()
        plaintext = unpadder.update(decrypted_padded_data) + unpadder.finalize()

        decrypted_file_path = file_path.replace('.enc', '')
        with open(decrypted_file_path, 'wb') as f_out:
            f_out.write(plaintext)
        
        return True, f"File '{os.path.basename(file_path)}' successfully decrypted to '{os.path.basename(decrypted_file_path)}'."
    
    except Exception as e:
        return False, "Decryption failed. The key or file may be incorrect."

class CryptoApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Symmetric File Encryption Tool")
        self.geometry("450x200")
        self.file_path = ""

        self.create_widgets()

    def create_widgets(self):
        # Frame for controls
        control_frame = tk.Frame(self, padx=10, pady=10)
        control_frame.pack(fill=tk.BOTH, expand=True)

        # File Path Entry and Browse Button
        tk.Label(control_frame, text="File Path:").grid(row=0, column=0, sticky="W", pady=5)
        self.file_path_entry = tk.Entry(control_frame, width=40)
        self.file_path_entry.grid(row=0, column=1, padx=5, pady=5)
        tk.Button(control_frame, text="Browse", command=self.browse_file).grid(row=0, column=2, padx=5, pady=5)

        # Password Entry
        tk.Label(control_frame, text="Key:").grid(row=1, column=0, sticky="W", pady=5)
        self.password_entry = tk.Entry(control_frame, show="*", width=40)
        self.password_entry.grid(row=1, column=1, padx=5, pady=5)

        # Buttons for Encrypt and Decrypt
        button_frame = tk.Frame(self, pady=10)
        button_frame.pack()
        tk.Button(button_frame, text="Encrypt File", command=self.handle_encrypt).pack(side=tk.LEFT, padx=10)
        tk.Button(button_frame, text="Decrypt File", command=self.handle_decrypt).pack(side=tk.LEFT, padx=10)

    def browse_file(self):
        """Opens a file dialog for the user to select a file."""
        self.file_path = filedialog.askopenfilename()
        if self.file_path:
            self.file_path_entry.delete(0, tk.END)
            self.file_path_entry.insert(0, self.file_path)

    def handle_encrypt(self):
        """Calls the encrypt function and shows the result in a message box."""
        file_path = self.file_path_entry.get()
        password = self.password_entry.get()

        if not file_path or not password:
            messagebox.showerror("Error", "Please select a file and enter a key.")
            return

        success, message = encrypt_file(file_path, password)
        if success:
            messagebox.showinfo("Success", message)
        else:
            messagebox.showerror("Error", message)

    def handle_decrypt(self):
        """Calls the decrypt function and shows the result in a message box."""
        file_path = self.file_path_entry.get()
        password = self.password_entry.get()

        if not file_path or not password:
            messagebox.showerror("Error", "Please select a file and enter a key.")
            return

        success, message = decrypt_file(file_path, password)
        if success:
            messagebox.showinfo("Success", message)
        else:
            messagebox.showerror("Error", message)

if __name__ == "__main__":
    app = CryptoApp()
    app.mainloop()