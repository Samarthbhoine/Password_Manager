"""
  Description:
    A secure command-line Password Manager that stores,
    retrieves, updates, and deletes passwords using
    strong AES encryption (via the cryptography library).

  INSTALL REQUIRED LIBRARY FIRST:
    pip install cryptography pyperclip

"""

import os
import json
import hashlib
import secrets
import string
import getpass
from base64 import urlsafe_b64encode
from datetime import datetime

# Third-party
try:
    from cryptography.fernet import Fernet
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
    from cryptography.hazmat.primitives import hashes
    import base64
except ImportError:
    print("\n  ✗ Missing library! Run:  pip install cryptography")
    exit(1)

try:
    import pyperclip
    CLIPBOARD_AVAILABLE = True
except ImportError:
    CLIPBOARD_AVAILABLE = False

#  CONSTANTS
VAULT_FILE   = "vault.enc"       # Encrypted vault file
CONFIG_FILE  = "vault_config.json"  # Stores salt + master hash
ITERATIONS   = 390_000           # PBKDF2 iterations (NIST recommended)


#  KEY DERIVATION  (Password → Fernet Key)
def derive_key(master_password: str, salt: bytes) -> bytes:
    """Derive a 32-byte Fernet-compatible key from the master password."""
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=ITERATIONS,
    )
    return base64.urlsafe_b64encode(kdf.derive(master_password.encode()))


#  MASTER PASSWORD SETUP & VERIFICATION
def hash_master(password: str, salt: bytes) -> str:
    """Return a hex SHA-256 hash of the master password + salt."""
    return hashlib.sha256(salt + password.encode()).hexdigest()


def setup_master_password() -> tuple:
    """First-time setup: create master password and generate salt."""
    print("\n  ── First-time Setup ──────────────────────────")
    while True:
        pwd  = getpass.getpass("  Create Master Password : ")
        pwd2 = getpass.getpass("  Confirm Master Password: ")
        if pwd != pwd2:
            print("  ✗ Passwords do not match. Try again.\n")
        elif len(pwd) < 6:
            print("  ✗ Password must be at least 6 characters.\n")
        else:
            break

    salt       = os.urandom(16)
    pwd_hash   = hash_master(pwd, salt)
    config     = {
        "salt":       salt.hex(),
        "master_hash": pwd_hash,
        "created_at": datetime.now().isoformat()
    }
    with open(CONFIG_FILE, "w") as f:
        json.dump(config, f, indent=2)

    print("  ✔ Master password set successfully!\n")
    return pwd, salt


def load_config() -> dict:
    """Load vault configuration (salt + master hash)."""
    with open(CONFIG_FILE, "r") as f:
        return json.load(f)


def verify_master_password(attempt: str, config: dict) -> bool:
    """Verify a master password attempt against stored hash."""
    salt     = bytes.fromhex(config["salt"])
    expected = config["master_hash"]
    return hash_master(attempt, salt) == expected


#  VAULT  (Encrypted Storage)
def load_vault(fernet: Fernet) -> dict:
    """Decrypt and load the password vault."""
    if not os.path.exists(VAULT_FILE):
        return {}
    with open(VAULT_FILE, "rb") as f:
        encrypted = f.read()
    decrypted = fernet.decrypt(encrypted)
    return json.loads(decrypted.decode())


def save_vault(vault: dict, fernet: Fernet):
    """Encrypt and save the password vault."""
    data      = json.dumps(vault, indent=2).encode()
    encrypted = fernet.encrypt(data)
    with open(VAULT_FILE, "wb") as f:
        f.write(encrypted)


#  PASSWORD GENERATOR
def generate_password(length: int = 16) -> str:
    """Generate a strong random password."""
    alphabet = string.ascii_letters + string.digits + "!@#$%^&*()_+-=[]{}|"
    while True:
        pwd = "".join(secrets.choice(alphabet) for _ in range(length))
        # Ensure at least one of each type
        if (any(c.isupper() for c in pwd) and
            any(c.islower() for c in pwd) and
            any(c.isdigit() for c in pwd) and
            any(c in "!@#$%^&*()_+-=[]{}|" for c in pwd)):
            return pwd


#  DISPLAY HELPERS
def mask_password(pwd: str) -> str:
    """Show only the first and last character, mask the rest."""
    if len(pwd) <= 2:
        return "*" * len(pwd)
    return pwd[0] + "*" * (len(pwd) - 2) + pwd[-1]


def print_entry(site: str, entry: dict, show_password: bool = False):
    """Print a single vault entry in a formatted box."""
    pwd_display = entry["password"] if show_password else mask_password(entry["password"])
    print(f"""
  ┌─────────────────────────────────────────┐
  │  Site/App  : {site:<28}│
  │  Username  : {entry.get('username','N/A'):<28}│
  │  Password  : {pwd_display:<28}│
  │  Notes     : {entry.get('notes','—'):<28}│
  │  Saved on  : {entry.get('created_at','—'):<28}│
  └─────────────────────────────────────────┘""")


def divider():
    print("  " + "─" * 48)


#  CORE OPERATIONS
def add_password(vault: dict, fernet: Fernet):
    """Add a new password entry."""
    print("\n  ── Add New Password ──────────────────────────")
    site = input("  Site / App name : ").strip()
    if not site:
        print("  ✗ Site name cannot be empty.")
        return
    if site.lower() in [k.lower() for k in vault]:
        print(f"  ✗ Entry for '{site}' already exists. Use Update instead.")
        return

    username = input("  Username / Email: ").strip()

    gen = input("  Auto-generate password? [y/N]: ").strip().lower()
    if gen == "y":
        length = input("  Password length [default 16]: ").strip()
        length = int(length) if length.isdigit() else 16
        password = generate_password(length)
        print(f"  ✔ Generated: {password}")
    else:
        password = getpass.getpass("  Password        : ")
        if not password:
            print("  ✗ Password cannot be empty.")
            return

    notes = input("  Notes (optional): ").strip()

    vault[site] = {
        "username":   username,
        "password":   password,
        "notes":      notes,
        "created_at": datetime.now().strftime("%Y-%m-%d %H:%M")
    }
    save_vault(vault, fernet)
    print(f"  ✔ Password for '{site}' saved successfully!")

    # Offer clipboard copy
    if CLIPBOARD_AVAILABLE:
        copy = input("  Copy password to clipboard? [y/N]: ").strip().lower()
        if copy == "y":
            pyperclip.copy(password)
            print("  ✔ Copied to clipboard!")


def view_all(vault: dict):
    """List all saved sites."""
    print("\n  ── Saved Entries ─────────────────────────────")
    if not vault:
        print("  No passwords saved yet.")
        return
    for i, site in enumerate(vault, 1):
        print(f"  {i:>3}. {site}")
    divider()


def get_password(vault: dict):
    """Retrieve and show a password entry."""
    print("\n  ── Retrieve Password ─────────────────────────")
    site = input("  Enter site/app name: ").strip()
    entry = vault.get(site)
    if not entry:
        # Try case-insensitive match
        match = next((k for k in vault if k.lower() == site.lower()), None)
        if match:
            entry = vault[match]
            site  = match
        else:
            print(f"  ✗ No entry found for '{site}'.")
            return

    reveal = input("  Show full password? [y/N]: ").strip().lower()
    print_entry(site, entry, show_password=(reveal == "y"))

    if CLIPBOARD_AVAILABLE and reveal == "y":
        copy = input("  Copy password to clipboard? [y/N]: ").strip().lower()
        if copy == "y":
            pyperclip.copy(entry["password"])
            print("  ✔ Copied to clipboard!")


def update_password(vault: dict, fernet: Fernet):
    """Update an existing password entry."""
    print("\n  ── Update Password ───────────────────────────")
    site = input("  Enter site/app name to update: ").strip()
    if site not in vault:
        print(f"  ✗ No entry found for '{site}'.")
        return

    print("  Leave blank to keep existing value.")
    new_user = input(f"  New username [{vault[site]['username']}]: ").strip()
    if new_user:
        vault[site]["username"] = new_user

    gen = input("  Auto-generate new password? [y/N]: ").strip().lower()
    if gen == "y":
        length = input("  Password length [default 16]: ").strip()
        length = int(length) if length.isdigit() else 16
        new_pwd = generate_password(length)
        print(f"  ✔ Generated: {new_pwd}")
        vault[site]["password"] = new_pwd
    else:
        new_pwd = getpass.getpass("  New password (blank to skip): ")
        if new_pwd:
            vault[site]["password"] = new_pwd

    new_notes = input(f"  New notes [{vault[site].get('notes','')}]: ").strip()
    if new_notes:
        vault[site]["notes"] = new_notes

    vault[site]["updated_at"] = datetime.now().strftime("%Y-%m-%d %H:%M")
    save_vault(vault, fernet)
    print(f"  ✔ Entry for '{site}' updated!")


def delete_password(vault: dict, fernet: Fernet):
    """Delete a password entry."""
    print("\n  ── Delete Password ───────────────────────────")
    site = input("  Enter site/app name to delete: ").strip()
    if site not in vault:
        print(f"  ✗ No entry found for '{site}'.")
        return

    confirm = input(f"  Are you sure you want to delete '{site}'? [yes/N]: ").strip().lower()
    if confirm == "yes":
        del vault[site]
        save_vault(vault, fernet)
        print(f"  ✔ Entry for '{site}' deleted.")
    else:
        print("  Deletion cancelled.")


def search_passwords(vault: dict):
    """Search entries by keyword."""
    print("\n  ── Search ────────────────────────────────────")
    keyword = input("  Enter search keyword: ").strip().lower()
    results = {k: v for k, v in vault.items()
               if keyword in k.lower() or keyword in v.get("username", "").lower()}
    if not results:
        print(f"  No entries matching '{keyword}'.")
    else:
        print(f"  Found {len(results)} result(s):")
        for site, entry in results.items():
            print_entry(site, entry, show_password=False)


def change_master_password(vault: dict, fernet: Fernet) -> tuple:
    """Change the master password and re-encrypt the vault."""
    print("\n  ── Change Master Password ────────────────────")
    old_pwd = getpass.getpass("  Enter current master password: ")
    config  = load_config()
    if not verify_master_password(old_pwd, config):
        print("  ✗ Incorrect current password.")
        return vault, fernet

    while True:
        new_pwd  = getpass.getpass("  New master password: ")
        new_pwd2 = getpass.getpass("  Confirm new password: ")
        if new_pwd != new_pwd2:
            print("  ✗ Passwords do not match.\n")
        elif len(new_pwd) < 6:
            print("  ✗ Must be at least 6 characters.\n")
        else:
            break

    new_salt     = os.urandom(16)
    new_hash     = hash_master(new_pwd, new_salt)
    new_config   = {
        "salt":        new_salt.hex(),
        "master_hash": new_hash,
        "created_at":  config.get("created_at"),
        "updated_at":  datetime.now().isoformat()
    }
    with open(CONFIG_FILE, "w") as f:
        json.dump(new_config, f, indent=2)

    new_key    = derive_key(new_pwd, new_salt)
    new_fernet = Fernet(new_key)
    save_vault(vault, new_fernet)

    print("  ✔ Master password changed and vault re-encrypted!")
    return vault, new_fernet


# ─────────────────────────────────────────────
#  MAIN MENU
# ─────────────────────────────────────────────
MENU = """
  ╔══════════════════════════════════════════╗
  ║         🔐 PASSWORD MANAGER             ║
  ╠══════════════════════════════════════════╣
  ║  1. Add Password                         ║
  ║  2. View All Sites                       ║
  ║  3. Get / Reveal Password                ║
  ║  4. Update Password                      ║
  ║  5. Delete Password                      ║
  ║  6. Search                               ║
  ║  7. Change Master Password               ║
  ║  0. Exit                                 ║
  ╚══════════════════════════════════════════╝
  Choice: """


def main():
    print("\n  ╔══════════════════════════════════════════╗")
    print("  ║   🔐 PASSWORD MANAGER — Codtech IT       ║")
    print("  ╚══════════════════════════════════════════╝")

    # ── Master Password Auth ───────────────────────────────────
    if not os.path.exists(CONFIG_FILE):
        master_pwd, salt = setup_master_password()
    else:
        config     = load_config()
        salt       = bytes.fromhex(config["salt"])

        attempts = 3
        master_pwd = None
        for i in range(attempts):
            pwd = getpass.getpass(f"\n  Master Password ({attempts - i} attempt(s) left): ")
            if verify_master_password(pwd, config):
                master_pwd = pwd
                print("  ✔ Access granted!\n")
                break
            else:
                print("  ✗ Incorrect password.")
        if not master_pwd:
            print("  Too many failed attempts. Exiting.")
            return

    # ── Derive encryption key ──────────────────────────────────
    key    = derive_key(master_pwd, salt)
    fernet = Fernet(key)

    # ── Load vault ─────────────────────────────────────────────
    try:
        vault = load_vault(fernet)
    except Exception:
        print("  ✗ Failed to decrypt vault. Wrong master password or corrupted file.")
        return

    # ── Main loop ──────────────────────────────────────────────
    while True:
        choice = input(MENU).strip()

        if   choice == "1": add_password(vault, fernet)
        elif choice == "2": view_all(vault)
        elif choice == "3": get_password(vault)
        elif choice == "4": update_password(vault, fernet)
        elif choice == "5": delete_password(vault, fernet)
        elif choice == "6": search_passwords(vault)
        elif choice == "7": vault, fernet = change_master_password(vault, fernet)
        elif choice == "0":
            print("\n  Goodbye! Stay safe. 🔐\n")
            break
        else:
            print("  ✗ Invalid choice. Please enter 0–7.")


if __name__ == "__main__":
    main()
