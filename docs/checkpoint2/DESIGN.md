# Vault architecture and format

The terminal supplies arguments and passwords. The process trusts the kernel's file descriptors and ownership metadata. It authenticates vault bytes read from disk before parsing file metadata or releasing contents.

```mermaid
flowchart TD
    Terminal["Terminal"] --> CLI["CLI and argument validation"]
    CLI --> Audit["Private JSONL audit"]
    CLI --> Vault["Authenticated vault session"]
    Vault --> Memory["Locked passwords and keys"]
    Vault --> Crypto["scrypt, HKDF and AES-GCM"]
    Vault --> Storage["Directory lock and descriptor checks"]
    Storage --> Disk["Private vault.json"]
    Storage --> Files["Owned source or plaintext export"]
```

## On disk

The JSON envelope contains `header`, `wrapped_key` and `payload`. The header fixes the version, a 16-byte random salt and the scrypt profile (N=131072, r=8, p=1). Its canonical JSON encoding is associated data for both AES-256-GCM operations. Each encrypted object contains a random 12-byte nonce, ciphertext and a 16-byte tag, all base64-encoded.

Scrypt derives a 32-byte wrapping key from the password. This key unwraps the random 32-byte master key. HKDF-SHA256 derives the payload key from the master key, salt and ASCII context `sfm-payload-v1` or `sfm-payload-v2`. A save uses a fresh salt and nonces. The public header cannot request a different scrypt cost.

| Authenticated payload | Encoding |
| --- | --- |
| Version 1, read compatibility | JSON mapping names to base64 contents, sizes and timestamps |
| Version 2, all new writes | Four-byte big-endian metadata length, metadata JSON, then raw contents in sorted name order |

The reader checks unique JSON keys, UTC timestamp syntax, names, sizes, record count (10,000), metadata length (12 MiB), per-file size (8 MiB), envelope length (32 MiB) and exact aggregate content length. Version 2 keeps bulk contents out of JSON strings. The format discloses the approximate aggregate size.

## Transaction and key lifetime

1. Open the vault directory without following links, check owner and mode, then take its exclusive lock.
2. Read the bounded envelope. Authenticate the wrapped key and payload and validate the records.
3. For a mutation, write encrypted bytes to a private temporary file, sync it, publish the new name and sync the directory.
4. For each replaced revision, keep a descriptor to the old file. After publication, confirm it has no links, overwrite its original length with zero bytes and sync it before closing. A failure after publication gives an uncertain completion outcome.
5. On every session exit, clear file buffers and the entry table. Wipe locked key and password pages before releasing their mappings.

Only the vault owner can operate on its entries. The ownership boundary, the scope of overwrite-based deletion and the remaining memory limitations are described in the [draft report](../checkpoint3/REPORT.md).
