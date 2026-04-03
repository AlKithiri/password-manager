# Password Manager

A lightweight desktop password generator and vault built with Python and Tkinter. Generate cryptographically secure passwords, check their strength, and save them to an encrypted local vault — protected by a master password.

## Screenshot

![Master Password Screen](image.png)

![Main App](image-1.png)

## Features

- Adjustable password length (8–30 characters)
- Toggle character types: Lowercase, Uppercase, Digits, Symbols
- Uses Python's `secrets` module for cryptographically secure generation
- Live password strength indicator
- One-click copy to clipboard
- Encrypted password vault — saved passwords are unreadable without your master password
- Vault persists between sessions via a local `vault.json` file
- No internet connection required

## Getting Started

### Prerequisites

- Python 3.6+
- Tkinter (included with most Python installations)

### Run the App

```bash
git clone https://github.com/AlKithiri/password-manager.git
cd password-manager
pip install -r requirements.txt
python main.py
```

On first run you will be prompted to create a master password. This password encrypts your vault — **do not forget it**, as there is no recovery option.

## How the Vault Works

Passwords are encrypted using **Fernet symmetric encryption** (from Python's `cryptography` library) before being written to `vault.json`. The encryption key is derived from your master password using **PBKDF2-HMAC-SHA256** with 480,000 iterations and a random salt stored in `.vault_salt`.

This means:
- `vault.json` contains only ciphertext — opening the file reveals nothing readable
- The correct master password is required every time you launch the app
- Without the master password, the vault cannot be decrypted

> **Important:** Keep both `vault.json` and `.vault_salt` in the same folder as `main.py`. If `.vault_salt` is lost, the vault cannot be decrypted even with the correct master password.

## Security Notes

| What | How |
|------|-----|
| Password generation | Python `secrets` module (cryptographically secure RNG) |
| Vault encryption | Fernet (AES-128-CBC + HMAC-SHA256) |
| Key derivation | PBKDF2-HMAC-SHA256, 480,000 iterations |
| Salt | 16 random bytes, stored in `.vault_salt` |

## Future Improvements

- Add a search/filter bar for the vault
- Allow editing saved entries
- Master password change functionality

## License

MIT