# sfm · Secure File Manager

A Linux command-line vault for files up to 8 MiB each. One Linux account owns a vault. A master password unlocks its contents and filenames. The encrypted vault is limited to 32 MiB.

## Install and test

From the repository root, use Python 3.11 or later with pip and venv support. On Debian or Ubuntu, the venv package is `python3-venv`. The CLI expects a terminal, a mounted `/proc`, an owner-controlled home directory for its audit log, and permission to lock several memory pages. Scrypt uses approximately 128 MiB for each derivation.

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -e '.[dev]'
sfm --help
python -m pytest -q
```

## Try a round trip

Use a fresh directory in your home. Type the master passphrase when prompted. New passphrases should contain 12–1024 characters. Terminal input is hidden.

```bash
demo=$(mktemp -d "$HOME/sfm-demo.XXXXXX")
cd "$demo"
printf 'Hello from sfm!\n' > sample.txt
sfm --vault ./demo.vault init
sfm --vault ./demo.vault add sample.txt --as notes.txt
sfm --vault ./demo.vault ls
sfm --vault ./demo.vault get notes.txt restored.txt
cmp sample.txt restored.txt && echo 'Files match'
sfm --vault ./demo.vault rm notes.txt
sfm --vault ./demo.vault verify
```

The source and exported file are plaintext. Removing a vault entry affects only the vault. A lost master password cannot be recovered.

## Commands

Place `--vault PATH` before the command. The default is `~/.sfm-vault`. Both `sfm` and `python -m sfm` use the same interface.

| Command | Result |
| --- | --- |
| `init` | Create a new vault in an existing owner-controlled directory |
| `add SRC [--as NAME]` | Import an owned regular file with a unique logical name |
| `get NAME DEST [--force]` | Export to a private file. Replacement requires an existing owned regular file or a new destination |
| `ls [PREFIX]` | List names matching the optional prefix |
| `info NAME` | Show size and UTC timestamps |
| `mv OLD NEW` | Rename an entry without replacing another |
| `rm NAME` | Delete the entry, rotate the key and overwrite the previous vault inode |
| `verify` | Check authentication and the complete record structure |
| `passwd` | Set and confirm a new master password |
| `rekey` | Generate a fresh master key and rewrite the vault |

Logical names are printable, at most 255 characters, and cannot contain a slash, backslash, or the dot names `.` and `..`. Quote shell arguments that contain spaces or punctuation. Host paths may be relative or absolute. Use direct paths to the files you own. The program rejects `..` components, symlinks, special files, multiply linked input files and unsafe writable ancestors. Existing vault and audit directories must be private. Export targets must be outside the active vault and audit directory.

## Audit, backups and compatibility

Audit records are written to `~/.sfm-audit/events.jsonl`. Each JSON line contains UTC time, Linux UID, command and event. Exit codes are 0 for success, 1 for an operation failure, and 2 for invalid arguments. If the CLI reports **completion unconfirmed**, inspect the vault with `ls` or `verify` before retrying. A change may already have been published.

Back up the closed vault to another owner-only directory. Version 0.3 reads checkpoint 2 vaults. Read-only commands retain their original format. The first successful write upgrades the vault to version 2. Use version 0.3 for that vault afterward. Old backups can still be opened with their original passwords.

[Draft report (PDF)](docs/checkpoint3/REPORT.pdf) · [Editable report (Markdown)](docs/checkpoint3/REPORT.md) · [Vault format and architecture](docs/checkpoint2/DESIGN.md) · [Checkpoint 2 progress note](docs/checkpoint2/PROGRESS.md)
