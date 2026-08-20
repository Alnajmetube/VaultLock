#!/usr/bin/env python3
"""
MEMORY VAULT — Local Encrypted Password Manager
=================================================

A local, offline password manager built around a clean four-layer design:

    CLI (Rich)  ->  VaultSession  ->  VaultRepository  ->  CryptoEngine

Security model
--------------
- Master password is only ever used ONCE per session, at unlock time, to
  derive a 256-bit key via PBKDF2-HMAC-SHA256 (600,000 iterations).
- That derived key lives in memory for the duration of the UNLOCKED
  session and is used directly for every AES-256-GCM encrypt/decrypt
  operation. Nothing ever asks for the master password a second time
  mid-session.
- The key is held in a mutable, explicitly-zeroable buffer. `lock`
  wipes it from memory immediately instead of just discarding a
  reference and waiting on the garbage collector.
- Every stored secret is authenticated with AES-GCM using an
  Associated-Authenticated-Data (AAD) tag bound to its database row id,
  so ciphertext cannot be silently swapped between records.
- Master password verification uses an encrypted "verifier" blob
  (never a raw hash) so there is nothing directly crackable stored at
  rest.
- Nothing is decrypted until it is actually needed: listing accounts
  never touches ciphertext, and unlocking the vault never decrypts the
  whole database into memory.
"""

from __future__ import annotations

import hashlib
import os
import secrets
import shlex
import sqlite3
import string
import sys
import threading
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator, Optional

import pyperclip
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from rich import box
from rich.align import Align
from rich.console import Console
from rich.panel import Panel
from rich.prompt import Confirm, IntPrompt, Prompt
from rich.table import Table
from rich.text import Text


# ============================================================
# Configuration
# ============================================================

APP_NAME = "VaultLock"
APP_VERSION = "3.0.0"

DB_FILE = Path("memory_vault.db")

PBKDF2_ITERATIONS = 600_000
SALT_SIZE = 16
KEY_SIZE = 32

# A long passphrase is far stronger than a short "complex" password.
# We enforce length, not character-class rules.
MIN_MASTER_PASSWORD_LENGTH = 6
RECOMMENDED_MASTER_PASSWORD_LENGTH = 20
MAX_MASTER_PASSWORD_LENGTH = 1024

MAX_ACCOUNT_NAME_LENGTH = 200
MAX_ACCOUNT_TYPE_LENGTH = 50
MAX_PASSWORD_LENGTH = 4096

CLIPBOARD_CLEAR_SECONDS = 20
MAX_LOGIN_ATTEMPTS = 5

VAULT_MAGIC = b"MEMORY_VAULT_OK_V3"

# Debug mode surfaces real exception text instead of a generic message.
# Off by default: a password manager should never leak internals to
# the screen. Enable explicitly for development: VAULT_DEBUG=1
DEBUG = os.environ.get("VAULT_DEBUG") == "1"

SUPPORTED_TYPES = [
    "Email",
    "Social Media",
    "Website",
    "Game",
    "Server",
    "API",
    "Database",
    "Other",
]

console = Console()


# ============================================================
# Errors
# ============================================================

class VaultError(Exception):
    """A safe, user-facing error message. Anything else is treated as
    an internal error and never shown verbatim to the user."""


class VaultLockedError(VaultError):
    def __init__(self) -> None:
        super().__init__("The vault is locked.")


class RecordNotFoundError(VaultError):
    def __init__(self) -> None:
        super().__init__("Account not found.")


class AuthenticationError(VaultError):
    def __init__(self) -> None:
        super().__init__("Authentication failed.")


def safe_error_message(exc: Exception) -> str:
    """Never leak raw exception internals to the terminal unless the
    caller has explicitly opted into debug mode."""
    if isinstance(exc, VaultError):
        return str(exc)
    if DEBUG:
        return f"{type(exc).__name__}: {exc}"
    return "Operation failed. Please try again."


# ============================================================
# Utility
# ============================================================

def clear_screen() -> None:
    os.system("cls" if os.name == "nt" else "clear")


def pause(message: str = "Press Enter to continue...") -> None:
    try:
        input(f"\n{message}")
    except (KeyboardInterrupt, EOFError):
        pass


def secure_sleep(seconds: float) -> None:
    time.sleep(max(0.0, seconds))


def format_timestamp(timestamp: int) -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(timestamp))


# ============================================================
# Layer 1: Crypto engine
# ============================================================
# Pure cryptography. Knows nothing about SQLite, sessions, or the CLI.

class CryptoEngine:

    @staticmethod
    def derive_key(master_password: str, salt: bytes) -> bytes:
        return hashlib.pbkdf2_hmac(
            "sha256",
            master_password.encode("utf-8"),
            salt,
            PBKDF2_ITERATIONS,
            dklen=KEY_SIZE,
        )

    @staticmethod
    def encrypt(key: bytes, plaintext: bytes, aad: Optional[bytes] = None) -> bytes:
        nonce = secrets.token_bytes(12)
        ciphertext = AESGCM(key).encrypt(nonce, plaintext, aad)
        return nonce + ciphertext

    @staticmethod
    def decrypt(key: bytes, blob: bytes, aad: Optional[bytes] = None) -> bytes:
        if len(blob) < 13:
            raise AuthenticationError()
        nonce, ciphertext = blob[:12], blob[12:]
        try:
            return AESGCM(key).decrypt(nonce, ciphertext, aad)
        except InvalidTag as exc:
            raise AuthenticationError() from exc

    @staticmethod
    def record_aad(record_id: int) -> bytes:
        """AAD binds a ciphertext to the specific database row it
        belongs to, so a swapped/replayed blob will fail to decrypt."""
        return f"password:{record_id}".encode()

    @classmethod
    def encrypt_password(cls, key: bytes, record_id: int, password: str) -> bytes:
        return cls.encrypt(key, password.encode("utf-8"), cls.record_aad(record_id))

    @classmethod
    def decrypt_password(cls, key: bytes, record_id: int, blob: bytes) -> str:
        return cls.decrypt(key, blob, cls.record_aad(record_id)).decode("utf-8")


class SecureBytes:
    """A byte buffer that can be explicitly wiped from memory instead
    of waiting on garbage collection. Not a substitute for OS-level
    memory locking, but it makes the intent and the lifecycle explicit."""

    def __init__(self, data: bytes):
        self._buf: Optional[bytearray] = bytearray(data)

    def get(self) -> bytes:
        if self._buf is None:
            raise VaultLockedError()
        return bytes(self._buf)

    def clear(self) -> None:
        if self._buf is not None:
            for i in range(len(self._buf)):
                self._buf[i] = 0
            self._buf = None

    def __len__(self) -> int:
        return len(self._buf) if self._buf else 0


# ============================================================
# Layer 2: Repository (SQLite only, no crypto knowledge)
# ============================================================

class VaultRepository:

    def __init__(self, db_path: Path):
        self.db_path = db_path

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.db_path, timeout=10)
        try:
            conn.execute("PRAGMA foreign_keys = ON")
            conn.execute("PRAGMA journal_mode = WAL")
            conn.execute("PRAGMA secure_delete = ON")
            yield conn
        finally:
            conn.close()

    def init_schema(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS vault (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    salt BLOB NOT NULL,
                    verifier BLOB NOT NULL,
                    created_at INTEGER NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS passwords (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    account_type TEXT NOT NULL,
                    account_name TEXT NOT NULL,
                    encrypted_password BLOB NOT NULL,
                    created_at INTEGER NOT NULL,
                    updated_at INTEGER NOT NULL
                )
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_passwords_account_name "
                "ON passwords(account_name)"
            )
            conn.commit()

    def vault_exists(self) -> bool:
        with self._connect() as conn:
            row = conn.execute("SELECT 1 FROM vault WHERE id = 1").fetchone()
            return row is not None

    def read_vault_header(self) -> Optional[tuple[bytes, bytes]]:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT salt, verifier FROM vault WHERE id = 1"
            ).fetchone()
            return (row[0], row[1]) if row else None

    def write_vault_header(self, salt: bytes, verifier: bytes) -> None:
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO vault (id, salt, verifier, created_at) "
                "VALUES (1, ?, ?, ?)",
                (salt, verifier, int(time.time())),
            )
            conn.commit()

    def insert_password_placeholder(
        self, account_type: str, account_name: str
    ) -> int:
        now = int(time.time())
        with self._connect() as conn:
            cursor = conn.execute(
                """
                INSERT INTO passwords
                    (account_type, account_name, encrypted_password,
                     created_at, updated_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (account_type, account_name, b"", now, now),
            )
            record_id = cursor.lastrowid
            conn.commit()
            return record_id

    def set_encrypted_password(self, record_id: int, encrypted: bytes) -> None:
        with self._connect() as conn:
            conn.execute(
                "UPDATE passwords SET encrypted_password = ? WHERE id = ?",
                (encrypted, record_id),
            )
            conn.commit()

    def delete_record(self, record_id: int) -> None:
        with self._connect() as conn:
            conn.execute("DELETE FROM passwords WHERE id = ?", (record_id,))
            conn.commit()

    def list_records(self, search: str = "") -> list[tuple]:
        search = search.strip()
        query = (
            "SELECT id, account_type, account_name, created_at, updated_at "
            "FROM passwords"
        )
        params: tuple = ()
        if search:
            query += " WHERE account_name LIKE ? OR account_type LIKE ?"
            params = (f"%{search}%", f"%{search}%")
        query += " ORDER BY id DESC"
        with self._connect() as conn:
            return conn.execute(query, params).fetchall()

    def get_record(self, record_id: int) -> Optional[tuple]:
        with self._connect() as conn:
            return conn.execute(
                """
                SELECT id, account_type, account_name, encrypted_password,
                       created_at, updated_at
                FROM passwords WHERE id = ?
                """,
                (record_id,),
            ).fetchone()

    def update_metadata(
        self,
        record_id: int,
        account_type: str,
        account_name: str,
        encrypted_password: Optional[bytes],
    ) -> None:
        """If encrypted_password is None, the ciphertext is left
        untouched — used when the caller kept the existing secret."""
        now = int(time.time())
        with self._connect() as conn:
            if encrypted_password is None:
                conn.execute(
                    """
                    UPDATE passwords
                    SET account_type = ?, account_name = ?, updated_at = ?
                    WHERE id = ?
                    """,
                    (account_type, account_name, now, record_id),
                )
            else:
                conn.execute(
                    """
                    UPDATE passwords
                    SET account_type = ?, account_name = ?,
                        encrypted_password = ?, updated_at = ?
                    WHERE id = ?
                    """,
                    (account_type, account_name, encrypted_password, now, record_id),
                )
            conn.commit()

    def count_records(self) -> int:
        with self._connect() as conn:
            return int(conn.execute("SELECT COUNT(*) FROM passwords").fetchone()[0])


# ============================================================
# Layer 3: Vault session (business logic, key lifecycle)
# ============================================================

class VaultSession:
    """
    Owns the derived encryption key for the lifetime of an unlocked
    session. The master password itself is never stored here — only
    the key that PBKDF2 produced from it once, at unlock time.
    """

    def __init__(self, repo: VaultRepository, key: bytes):
        self._repo = repo
        self._key = SecureBytes(key)
        self.unlocked = True

    # -- lifecycle -------------------------------------------------

    def lock(self) -> None:
        """Wipe the session key from memory immediately."""
        self._key.clear()
        self.unlocked = False

    def _require_key(self) -> bytes:
        if not self.unlocked:
            raise VaultLockedError()
        return self._key.get()

    # -- factory methods ---------------------------------------------

    @classmethod
    def create_new_vault(cls, repo: VaultRepository, master_password: str) -> "VaultSession":
        salt = secrets.token_bytes(SALT_SIZE)
        key = CryptoEngine.derive_key(master_password, salt)
        verifier = CryptoEngine.encrypt(key, VAULT_MAGIC, b"vault-verifier-v3")
        repo.write_vault_header(salt, verifier)
        return cls(repo, key)

    @classmethod
    def unlock(cls, repo: VaultRepository, master_password: str) -> Optional["VaultSession"]:
        header = repo.read_vault_header()
        if header is None:
            return None
        salt, verifier = header
        key = CryptoEngine.derive_key(master_password, salt)
        try:
            decrypted = CryptoEngine.decrypt(key, verifier, b"vault-verifier-v3")
        except VaultError:
            return None
        if not secrets.compare_digest(decrypted, VAULT_MAGIC):
            return None
        return cls(repo, key)

    # -- read operations ---------------------------------------------

    def list_records(self, search: str = "") -> list[tuple]:
        self._require_key()  # listing needs an unlocked session, but never decrypts
        return self._repo.list_records(search)

    def get_metadata(self, record_id: int) -> tuple:
        self._require_key()
        row = self._repo.get_record(record_id)
        if not row:
            raise RecordNotFoundError()
        return row

    def reveal_password(self, record_id: int) -> str:
        key = self._require_key()
        row = self._repo.get_record(record_id)
        if not row:
            raise RecordNotFoundError()
        return CryptoEngine.decrypt_password(key, record_id, row[3])

    def count_records(self) -> int:
        self._require_key()
        return self._repo.count_records()

    # -- write operations ---------------------------------------------

    def add_record(self, account_type: str, account_name: str, password: str) -> int:
        key = self._require_key()
        account_type = account_type.strip()
        account_name = account_name.strip()

        if not account_type:
            raise VaultError("Account type is required.")
        if not account_name:
            raise VaultError("Account name is required.")
        if not password:
            raise VaultError("Password is required.")
        if len(account_type) > MAX_ACCOUNT_TYPE_LENGTH:
            raise VaultError("Account type is too long.")
        if len(account_name) > MAX_ACCOUNT_NAME_LENGTH:
            raise VaultError("Account name is too long.")
        if len(password) > MAX_PASSWORD_LENGTH:
            raise VaultError("Password is too long.")

        # Row id is the encryption identity's source of truth: create
        # the row first (empty ciphertext), then encrypt bound to that
        # id, then fill it in. Two small writes, but the id used for
        # the AAD is always the vault's real, authoritative id.
        record_id = self._repo.insert_password_placeholder(account_type, account_name)
        encrypted = CryptoEngine.encrypt_password(key, record_id, password)
        self._repo.set_encrypted_password(record_id, encrypted)
        return record_id

    def update_record(
        self,
        record_id: int,
        account_type: str,
        account_name: str,
        new_password: Optional[str],
    ) -> None:
        """If new_password is None, the existing secret is kept as-is:
        it is NOT decrypted and re-encrypted. Only metadata changes."""
        key = self._require_key()

        if not self._repo.get_record(record_id):
            raise RecordNotFoundError()

        account_type = account_type.strip()
        account_name = account_name.strip()
        if not account_type:
            raise VaultError("Account type is required.")
        if not account_name:
            raise VaultError("Account name is required.")

        encrypted: Optional[bytes] = None
        if new_password is not None:
            if not new_password:
                raise VaultError("Password is required.")
            if len(new_password) > MAX_PASSWORD_LENGTH:
                raise VaultError("Password is too long.")
            encrypted = CryptoEngine.encrypt_password(key, record_id, new_password)

        self._repo.update_metadata(record_id, account_type, account_name, encrypted)

    def delete_record(self, record_id: int) -> bool:
        self._require_key()
        if not self._repo.get_record(record_id):
            return False
        self._repo.delete_record(record_id)
        return True


# ============================================================
# Password generator
# ============================================================

def generate_password(length: int = 24, use_symbols: bool = True) -> str:
    length = max(8, min(length, 256))
    alphabet = string.ascii_letters + string.digits
    symbols = "!@#$%^&*()-_=+[]{}?"
    if use_symbols:
        alphabet += symbols

    while True:
        password = "".join(secrets.choice(alphabet) for _ in range(length))
        if not use_symbols:
            return password
        if (
            any(c.isupper() for c in password)
            and any(c.islower() for c in password)
            and any(c.isdigit() for c in password)
            and any(c in symbols for c in password)
        ):
            return password


# ============================================================
# Clipboard, with feedback
# ============================================================

def clear_clipboard_later(copied_value: str, seconds: int) -> None:

    def worker() -> None:
        time.sleep(seconds)
        try:
            if pyperclip.paste() == copied_value:
                pyperclip.copy("")
                console.print(
                    "\n[dim]Clipboard cleared automatically.[/dim]"
                )
            else:
                console.print(
                    "\n[dim]Clipboard changed externally; "
                    "auto-clear skipped.[/dim]"
                )
        except Exception:
            pass

    threading.Thread(target=worker, daemon=True).start()


def copy_to_clipboard(value: str) -> None:
    pyperclip.copy(value)
    clear_clipboard_later(value, CLIPBOARD_CLEAR_SECONDS)


# ============================================================
# UI: static screens
# ============================================================

def print_banner() -> None:
    clear_screen()
    banner = Text()
    banner.append(
        "╔══════════════════════════════════════════════╗\n", style="bold cyan"
    )
    banner.append(
        "║              MEMORY VAULT                   ║\n", style="bold white"
    )
    banner.append(
        "║          SECURE PASSWORD STORAGE            ║\n", style="bold cyan"
    )
    banner.append(
        "╚══════════════════════════════════════════════╝", style="bold cyan"
    )
    console.print(Align.center(banner))
    console.print()
    console.print(
        Align.center(Text(f"v{APP_VERSION}  //  LOCAL ENCRYPTED VAULT", style="dim"))
    )
    console.print()


def print_status(unlocked: bool) -> None:
    status = (
        "[bold green]UNLOCKED[/bold green]" if unlocked else "[bold red]LOCKED[/bold red]"
    )
    # Deliberately does not print the database's filesystem path:
    # it's information the user gains nothing from seeing on every
    # screen, and it's one less thing to leak in a screenshot.
    console.print(
        Panel(
            f"Vault status: {status}\n"
            f"Storage: local, encrypted\n"
            f"Encryption: AES-256-GCM",
            title="SYSTEM",
            border_style="cyan",
            box=box.ROUNDED,
        )
    )


def print_help() -> None:
    table = Table(title="COMMANDS", box=box.SIMPLE_HEAVY, border_style="cyan")
    table.add_column("Command", style="bold cyan", no_wrap=True)
    table.add_column("Description", style="white")

    commands = [
        ("ls", "List all stored accounts."),
        ("search <term>", "Search by account or type."),
        ("add", "Create a new password entry."),
        ("view <id>", "Inspect one account."),
        ("copy <id>", "Copy password to clipboard."),
        ("edit <id>", "Edit an existing account."),
        ("delete <id>", "Delete an account."),
        ("gen [length]", "Generate a secure password."),
        ("stats", "Show vault statistics."),
        ("clear", "Clear the terminal."),
        ("help", "Show this help page."),
        ("lock", "Lock the vault (stays running; re-prompts for the master password)."),
        ("exit", "Close the application."),
    ]
    for command, description in commands:
        table.add_row(command, description)
    console.print(table)


def show_records(rows: list[tuple], search: str = "") -> None:
    title = f"RESULTS // {search}" if search else "VAULT // ACCOUNTS"
    table = Table(title=title, box=box.ROUNDED, border_style="cyan")
    table.add_column("ID", style="bold yellow", justify="right", no_wrap=True)
    table.add_column("TYPE", style="cyan")
    table.add_column("ACCOUNT", style="white")
    table.add_column("UPDATED", style="dim")
    table.add_column("PASSWORD", style="green")

    for row in rows:
        table.add_row(str(row[0]), row[1], row[2], format_timestamp(row[4]), "••••••••••")

    if rows:
        console.print(table)
        console.print(f"\n[dim]{len(rows)} account(s)[/dim]")
    else:
        console.print(Panel("No records found.", border_style="yellow"))


# ============================================================
# Authentication flows
# ============================================================

def validate_master_password(password: str) -> Optional[str]:
    """Returns an error message, or None if valid."""
    if not password:
        return "Master password cannot be empty."
    if len(password) > MAX_MASTER_PASSWORD_LENGTH:
        return "Master password is too long."
    if len(password) < MIN_MASTER_PASSWORD_LENGTH:
        return (
            f"Use at least {MIN_MASTER_PASSWORD_LENGTH} characters. "
            f"A short passphrase (e.g. four random words) is stronger "
            f"and easier to remember than a short complex password."
        )
    return None


def create_vault_flow(repo: VaultRepository) -> VaultSession:
    console.print(
        Panel(
            "[bold cyan]INITIAL VAULT SETUP[/bold cyan]\n\n"
            "Your master password is the only credential that can "
            "unlock the vault.\n\n"
            "[yellow]There is no password recovery mechanism.[/yellow]\n\n"
            f"[dim]Tip: a passphrase of "
            f"{RECOMMENDED_MASTER_PASSWORD_LENGTH}+ characters — several "
            f"unrelated words — is both stronger and easier to type "
            f"than a short string of symbols.[/dim]",
            border_style="cyan",
            box=box.ROUNDED,
        )
    )

    while True:
        password = Prompt.ask("Create master password", password=True)
        error = validate_master_password(password)
        if error:
            console.print(f"[red]{error}[/red]")
            continue

        confirm = Prompt.ask("Confirm master password", password=True)
        if not secrets.compare_digest(password, confirm):
            console.print("[red]Passwords do not match.[/red]")
            continue

        with console.status("[cyan]Initializing encrypted vault...", spinner="dots"):
            session = VaultSession.create_new_vault(repo, password)

        console.print(
            Panel(
                "[bold green]VAULT CREATED[/bold green]\n\nThe vault is ready.",
                border_style="green",
                box=box.ROUNDED,
            )
        )
        return session


def unlock_flow(repo: VaultRepository) -> Optional[VaultSession]:
    failures = 0
    console.print(
        Panel(
            "[bold cyan]VAULT LOCKED[/bold cyan]\n\nAuthentication required.",
            border_style="cyan",
            box=box.ROUNDED,
        )
    )

    while failures < MAX_LOGIN_ATTEMPTS:
        password = Prompt.ask("Master password", password=True)

        with console.status("[cyan]Deriving cryptographic key...", spinner="dots"):
            session = VaultSession.unlock(repo, password)

        if session is not None:
            console.print("[bold green]ACCESS GRANTED[/bold green]")
            return session

        failures += 1
        console.print(f"[bold red]ACCESS DENIED[/bold red] ({failures}/{MAX_LOGIN_ATTEMPTS})")

        if failures < MAX_LOGIN_ATTEMPTS:
            delay = min(2 ** failures, 8)
            console.print(f"[yellow]Retry delay: {delay}s[/yellow]")
            secure_sleep(delay)

    console.print(
        Panel(
            "[bold red]AUTHENTICATION LOCKOUT[/bold red]\n\nToo many failed attempts.",
            border_style="red",
            box=box.ROUNDED,
        )
    )
    return None


# ============================================================
# Interactive command handlers
# ============================================================

def choose_account_type(current: Optional[str] = None) -> str:
    console.print()
    for index, account_type in enumerate(SUPPORTED_TYPES, start=1):
        console.print(f"  [cyan]{index:02}[/cyan]  {account_type}")

    default = "1"
    if current in SUPPORTED_TYPES:
        default = str(SUPPORTED_TYPES.index(current) + 1)

    while True:
        choice = Prompt.ask("Type", default=default)
        try:
            number = int(choice)
            if 1 <= number <= len(SUPPORTED_TYPES):
                return SUPPORTED_TYPES[number - 1]
        except ValueError:
            pass
        console.print("[red]Invalid type.[/red]")


def interactive_add(session: VaultSession) -> None:
    console.print(Panel("[bold cyan]NEW CREDENTIAL[/bold cyan]", border_style="cyan"))

    account_type = choose_account_type()
    account_name = Prompt.ask("Account / username / email").strip()
    if not account_name:
        console.print("[red]Account name is required.[/red]")
        return

    console.print()
    mode = Prompt.ask("Password source", choices=["manual", "generate"], default="manual")

    if mode == "generate":
        length = IntPrompt.ask("Password length", default=24)
        password = generate_password(length)
        console.print(Panel(password, title="GENERATED PASSWORD", border_style="green"))
        console.print(
            "[dim]Shown once so you can verify it before saving.[/dim]"
        )
    else:
        password = Prompt.ask("Password", password=True)

    try:
        record_id = session.add_record(account_type, account_name, password)
    except VaultError as exc:
        console.print(f"[red]{exc}[/red]")
        return

    console.print(
        Panel(
            f"[bold green]Credential stored successfully.[/bold green]\n\n"
            f"ID: [yellow]{record_id}[/yellow]\nAccount: {account_name}",
            border_style="green",
            box=box.ROUNDED,
        )
    )


def _render_record_panel(row: tuple, password_display: str) -> Table:
    table = Table(box=box.ROUNDED, border_style="cyan", show_header=False)
    table.add_column("Field", style="bold cyan", width=16)
    table.add_column("Value", style="white")
    table.add_row("ID", str(row[0]))
    table.add_row("Type", row[1])
    table.add_row("Account", row[2])
    table.add_row("Password", password_display)
    table.add_row("Created", format_timestamp(row[4]))
    table.add_row("Updated", format_timestamp(row[5]))
    return table


def interactive_view(session: VaultSession, record_id: int) -> None:
    try:
        row = session.get_metadata(record_id)
    except VaultError as exc:
        console.print(f"[red]{exc}[/red]")
        return

    console.print()
    console.print(_render_record_panel(row, "[green]HIDDEN[/green]"))

    while True:
        action = Prompt.ask("Action", choices=["reveal", "copy", "back"], default="back")

        if action == "back":
            return

        if action == "copy":
            try:
                password = session.reveal_password(record_id)
            except VaultError as exc:
                console.print(f"[red]{exc}[/red]")
                continue
            except Exception as exc:  # noqa: BLE001 - convert to safe message
                console.print(f"[red]{safe_error_message(exc)}[/red]")
                continue

            copy_to_clipboard(password)
            console.print(
                f"[bold green]Copied to clipboard.[/bold green] "
                f"Auto-clear in {CLIPBOARD_CLEAR_SECONDS}s."
            )
            continue

        if action == "reveal":
            if not Confirm.ask("Reveal this secret on screen?", default=False):
                continue
            try:
                password = session.reveal_password(record_id)
            except VaultError as exc:
                console.print(f"[red]{exc}[/red]")
                continue
            except Exception as exc:  # noqa: BLE001
                console.print(f"[red]{safe_error_message(exc)}[/red]")
                continue

            # Reveal inline, without wiping the whole terminal: the
            # vault is already unlocked and no extra authentication
            # step happens here, so we keep the user's context intact
            # instead of doing a jarring full-screen clear.
            console.print(_render_record_panel(row, f"[bold green]{password}[/bold green]"))
            console.print("[dim]Secret shown above. It will scroll off as you continue.[/dim]")
            pause("Press Enter to hide it again...")
            console.print(_render_record_panel(row, "[green]HIDDEN[/green]"))


def interactive_copy(session: VaultSession, record_id: int) -> None:
    try:
        row = session.get_metadata(record_id)
        password = session.reveal_password(record_id)
    except VaultError as exc:
        console.print(f"[red]{exc}[/red]")
        return
    except Exception as exc:  # noqa: BLE001
        console.print(f"[red]{safe_error_message(exc)}[/red]")
        return

    copy_to_clipboard(password)
    console.print(
        Panel(
            f"[bold green]SECRET COPIED[/bold green]\n\n"
            f"Account: {row[2]}\n"
            f"Clipboard timeout: {CLIPBOARD_CLEAR_SECONDS} seconds",
            border_style="green",
            box=box.ROUNDED,
        )
    )


def interactive_edit(session: VaultSession, record_id: int) -> None:
    try:
        row = session.get_metadata(record_id)
    except VaultError as exc:
        console.print(f"[red]{exc}[/red]")
        return

    account_type, account_name = row[1], row[2]

    console.print(
        Panel(f"[bold cyan]EDIT CREDENTIAL #{record_id}[/bold cyan]", border_style="cyan")
    )

    new_type = choose_account_type(account_type)
    new_name = Prompt.ask("Account", default=account_name).strip()

    password_mode = Prompt.ask(
        "Password", choices=["keep", "replace", "generate"], default="keep"
    )

    new_password: Optional[str]
    if password_mode == "keep":
        # No decrypt, no re-encrypt: the existing ciphertext is left
        # exactly as it is. Only metadata columns change.
        new_password = None
    elif password_mode == "generate":
        length = IntPrompt.ask("Password length", default=24)
        new_password = generate_password(length)
        console.print(Panel(new_password, title="GENERATED PASSWORD", border_style="green"))
    else:
        new_password = Prompt.ask("New password", password=True)

    try:
        session.update_record(record_id, new_type, new_name, new_password)
    except VaultError as exc:
        console.print(f"[red]{exc}[/red]")
        return
    except Exception as exc:  # noqa: BLE001
        console.print(f"[red]{safe_error_message(exc)}[/red]")
        return

    console.print("[bold green]Credential updated.[/bold green]")


def interactive_delete(session: VaultSession, record_id: int) -> None:
    try:
        row = session.get_metadata(record_id)
    except VaultError as exc:
        console.print(f"[red]{exc}[/red]")
        return

    console.print(
        Panel(
            f"Account: [bold]{row[2]}[/bold]\nID: [yellow]{record_id}[/yellow]",
            title="DELETE",
            border_style="red",
        )
    )

    if not Confirm.ask("Permanently delete this credential?", default=False):
        console.print("[yellow]Deletion cancelled.[/yellow]")
        return

    if session.delete_record(record_id):
        console.print("[bold green]Credential deleted.[/bold green]")
    else:
        console.print("[red]Nothing was deleted.[/red]")


def show_stats(session: VaultSession) -> None:
    total = session.count_records()
    rows = session.list_records()

    type_counts: dict[str, int] = {}
    for row in rows:
        type_counts[row[1]] = type_counts.get(row[1], 0) + 1

    overview = Table(title="VAULT OVERVIEW", box=box.ROUNDED, border_style="cyan")
    overview.add_column("Metric", style="cyan")
    overview.add_column("Value", style="bold white", justify="right")
    overview.add_row("Total credentials", str(total))
    console.print(overview)

    if type_counts:
        console.print()
        type_table = Table(title="BY TYPE", box=box.SIMPLE, border_style="dim")
        type_table.add_column("Type", style="cyan")
        type_table.add_column("Count", justify="right", style="white")
        for account_type, count in sorted(type_counts.items(), key=lambda i: (-i[1], i[0])):
            type_table.add_row(account_type, str(count))
        console.print(type_table)

    console.print()
    security_table = Table(title="SECURITY CONFIGURATION", box=box.SIMPLE, border_style="dim")
    security_table.add_column("Setting", style="cyan")
    security_table.add_column("Value", style="white")
    security_table.add_row("Key derivation", f"PBKDF2-HMAC-SHA256, {PBKDF2_ITERATIONS:,} iterations")
    security_table.add_row("Encryption", "AES-256-GCM")
    security_table.add_row("Storage", "Local only, encrypted at rest")
    console.print(security_table)


# ============================================================
# Layer 4: Shell / CLI
# ============================================================

class VaultShell:
    """Owns command parsing/dispatch only. All state lives in the
    VaultSession it's handed; it never touches the database or crypto
    directly."""

    def __init__(self, session: VaultSession):
        self.session = session
        self.running = True
        self.lock_requested = False
        self.exit_requested = False

    def prompt(self) -> str:
        try:
            return Prompt.ask(
                "[bold cyan]root@memory-vault[/bold cyan][dim]:~$[/dim]"
            ).strip()
        except (KeyboardInterrupt, EOFError):
            return "exit"

    def execute(self, command_line: str) -> None:
        if not command_line:
            return

        try:
            parts = shlex.split(command_line)
        except ValueError as exc:
            console.print(f"[red]Command parsing error: {exc}[/red]")
            return

        command, args = parts[0].lower(), parts[1:]

        try:
            self._dispatch(command, args)
        except ValueError:
            console.print("[red]Invalid numeric argument.[/red]")
        except KeyboardInterrupt:
            console.print("\n[yellow]Operation cancelled.[/yellow]")
        except VaultError as exc:
            console.print(f"[red]{exc}[/red]")
        except Exception as exc:  # noqa: BLE001 - last line of defense
            console.print(
                Panel(
                    f"[bold red]Operation failed[/bold red]\n\n{safe_error_message(exc)}",
                    border_style="red",
                )
            )

    def _dispatch(self, command: str, args: list[str]) -> None:
        if command in {"help", "?"}:
            print_help()

        elif command in {"ls", "list"}:
            show_records(self.session.list_records())

        elif command == "search":
            search = " ".join(args).strip()
            if not search:
                console.print("[yellow]Usage: search <term>[/yellow]")
                return
            show_records(self.session.list_records(search), search)

        elif command == "add":
            interactive_add(self.session)

        elif command == "view":
            if not args:
                console.print("[yellow]Usage: view <id>[/yellow]")
                return
            interactive_view(self.session, int(args[0]))

        elif command == "copy":
            if not args:
                console.print("[yellow]Usage: copy <id>[/yellow]")
                return
            interactive_copy(self.session, int(args[0]))

        elif command == "edit":
            if not args:
                console.print("[yellow]Usage: edit <id>[/yellow]")
                return
            interactive_edit(self.session, int(args[0]))

        elif command == "delete":
            if not args:
                console.print("[yellow]Usage: delete <id>[/yellow]")
                return
            interactive_delete(self.session, int(args[0]))

        elif command in {"gen", "generate"}:
            length = 24
            if args:
                length = int(args[0])
            password = generate_password(length)
            console.print(Panel(password, title="GENERATED SECRET", border_style="green", box=box.DOUBLE))
            if Confirm.ask("Copy generated password to clipboard?", default=False):
                copy_to_clipboard(password)
                console.print(
                    f"[green]Copied. Clipboard will clear in {CLIPBOARD_CLEAR_SECONDS}s.[/green]"
                )

        elif command == "stats":
            show_stats(self.session)

        elif command == "clear":
            print_banner()

        elif command == "lock":
            self.lock_requested = True
            self.running = False
            console.print("[yellow]Vault locked.[/yellow]")

        elif command in {"exit", "quit"}:
            self.exit_requested = True
            self.running = False

        else:
            console.print(f"[yellow]Unknown command:[/yellow] {command}")
            console.print("[dim]Type 'help' to show available commands.[/dim]")

    def run(self) -> None:
        print_banner()
        print_status(True)
        console.print()
        console.print("[dim]Type 'help' for commands.[/dim]")
        console.print()

        while self.running:
            self.execute(self.prompt())


# ============================================================
# Main flow
# ============================================================

def startup() -> None:
    repo = VaultRepository(DB_FILE)
    repo.init_schema()

    try:
        while True:
            print_banner()

            if not repo.vault_exists():
                session = create_vault_flow(repo)
            else:
                session = unlock_flow(repo)
                if session is None:
                    return

            shell = VaultShell(session)
            shell.run()

            # Always wipe the key from memory the moment the shell
            # stops running, whether that's from 'lock' or 'exit'.
            session.lock()

            if shell.exit_requested or not shell.lock_requested:
                return

            # 'lock' keeps the app running and re-prompts for the
            # master password instead of exiting the process.
            console.print("[dim]Returning to the lock screen...[/dim]")
            secure_sleep(0.5)

    except (KeyboardInterrupt, EOFError):
        console.print("\n[yellow]Application terminated.[/yellow]")
    finally:
        console.print("\n[dim]Memory Vault closed.[/dim]")


if __name__ == "__main__":
    startup()