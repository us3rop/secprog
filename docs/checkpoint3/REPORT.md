# Secure File Manager

ICS0022 Secure Programming · Checkpoint 3 draft · 26 November 2026

## Introduction

A student who copies a project folder to a backup drive may also copy private notes or documents. Linux permissions help while those files remain on the original machine. Once someone has a copy of the drive, the files need protection independent of the original account. Secure File Manager (`sfm`) addresses that problem with a local, password-protected vault.

The project protects file contents, names and metadata from someone who can copy or modify a locked vault. On a running system, it also restricts file operations to the owning Linux account. A successful workflow starts with an owned source file, imports it, and restores the same bytes after authentication. An unsuccessful unlock must disclose no entry names and produce no output file.

## Implementation

Python 3.11+ provides direct access to Linux file descriptors, terminal settings and file locks. That made it practical to keep the ownership checks close to the operations they protect. PyCryptodome provides AES-GCM, scrypt and HKDF through one pinned runtime dependency. A small Linux-specific memory module uses the kernel's page-locking and process dump controls. Python also imposes limits on control of temporary memory, discussed below.

**Vault and authentication.** At creation, the program generates a 256-bit master key. Scrypt derives a wrapping key from the password and a random salt using N=131072, r=8 and p=1. AES-GCM protects the master key. A separate key derived with HKDF-SHA256 protects the payload. Both GCM tags cover the version and KDF settings as associated data. The CLI verifies both tags before returning any entry. New vaults store encrypted metadata and binary contents together. A read-only command can open a checkpoint 2 vault, and its first successful write upgrades it.

**File access.** The effective Linux UID identifies the user. Every command that accesses an existing vault acquires its directory lock, checks ownership of the vault and its file, and authenticates the password. `add` also checks the source. `get` checks the destination directory and, for replacement, the existing file. Input files must be regular, singly linked, owned by the user and protected from group or other-user writes. Directory traversal opens one component at a time with symlink following disabled. Logical names remain data inside the encrypted payload. The application invokes no shell.

**Memory and updates.** The terminal writes password input directly into locked pages with echo disabled. The application also holds its master key and working key buffers in locked pages, excludes those mappings from core dumps and clears them before release. Version 2 decrypts into mutable buffers and wipes file contents when the session exits, including exception paths. A file update writes and syncs a private temporary file, publishes it atomically, then syncs the directory under the vault lock.

**Deletion and auditing.** `rm` clears the entry's in-memory contents, removes its record, rotates the master key and publishes the remaining entries. After a successful replacement, the process overwrites and syncs the previous encrypted inode through an already-open descriptor. Auditing records the start and outcome of commands, authentication events and rejected arguments. The JSON Lines writer accepts only fixed command and event labels. The other fields are a UTC timestamp and numeric UID. User-facing errors use fixed messages.

## Security Analysis

| Threat | Enforced control | Remaining exposure |
| --- | --- | --- |
| Copied or altered vault | Scrypt slows password guesses. AES-GCM detects changes before export. The parser checks fixed KDF settings before derivation. | Offline guesses remain possible. An older, valid copy can be restored. |
| Another local user supplies a path or knows the password | Descriptor-based ownership checks, private vault and audit files, rejection of symlinks and unsafe writable directories. | Processes running under the owner's UID share the account boundary. Root and a compromised kernel are outside scope. |
| Malicious names or command arguments | Bounded names, paths and records. Reject traversal, control characters, duplicate JSON keys and malformed sizes. Shell punctuation passed as a quoted argument remains literal. | The caller's shell interprets an unquoted command before `sfm` starts. |
| Memory disclosure | Password and key pages are locked and wiped. The CLI disables core dumps. Plaintext file buffers are mutable, bounded and wiped. | Bulk data can be paged to swap. Python, the cryptographic library and the legacy JSON decoder may make temporary copies beyond the application's control. |
| Data remains after deletion | The new vault omits the entry. The previous inode is overwritten after the new vault is durable. A failed pre-publication write preserves the old vault. | Backups, snapshots, journals and SSD remapping may preserve copies. A crash between publication and overwrite can interrupt cleanup. Imports and exports are separate plaintext files. |
| Sensitive information reaches logs or error output | The logger permits four fields. It never accepts argument values, names, paths, exception text, passwords, keys or contents. Audit files are private and checked before use. | The log reveals activity timing and command types. The owner can edit it. |

Linux documents the scope of locked memory pages in [mlock(2)](https://man7.org/linux/man-pages/man2/mlock.2.html). Filesystem and hardware limitations on overwriting an individual file are described in the [GNU Coreutils manual](https://www.gnu.org/software/coreutils/manual/html_node/shred-invocation.html).

**Verification.** All 69 tests passed on Linux with Python 3.12.14 and PyCryptodome 3.23.0 using the production scrypt settings. Tests cover binary and empty-file round trips, rejected or corrupted authentication tags, legacy-vault migration, malformed input, ownership decisions and concurrent writes. The deletion test holds open the previous vault file, deletes one entry, reads zeroes across the complete old length and reopens the surviving entry. A separate test injects a publication failure and checks that the prior vault is still readable.

The audit test exercises all ten commands and failure paths with distinctive test values. It checks every record's schema and confirms those values are absent from the log. Tests also reject an unsafe log destination before vault creation. Tests use a real foreign-owned Linux file for read denial and simulated ownership metadata for other UID combinations. A terminal test checks that password input is hidden and that a wrong password creates no export. A separate installation check exercised all ten commands from a built wheel. Reproduce the suite with the [README instructions](../../README.md).

## Conclusion

The file manager implements the complete command set and enforces both account ownership and password authentication across vault operations. Tests distinguish success from partial failure at the point that matters to a user. A rejected unlock creates no plaintext destination, and a failed replacement preserves the previous vault. Successful deletion removes an entry from the live vault and overwrites the retired inode. The remaining limits are strongest for data outside that live vault, particularly backups, previously exported files and memory managed by the operating system or libraries.
