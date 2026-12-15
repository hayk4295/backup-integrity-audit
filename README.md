# Backup Integrity Audit

Generate a SHA-256 manifest of a real local backup tree, then check for missing, changed, or unexpected files. The read-only verification distinguishes file content from size and timestamps. Python 3.10+; no dependencies.

## Reproduce the example

Use a fresh checkout and run from this directory:

```text
python -c "from pathlib import Path; p=Path('demo-backup'); p.mkdir(); (p/'sales.txt').write_text('first backup', encoding='utf-8')"
python audit.py snapshot demo-backup known-good.json
python audit.py verify demo-backup known-good.json
python -c "from pathlib import Path; Path('demo-backup/sales.txt').write_text('altered copy', encoding='utf-8')"
python audit.py verify demo-backup known-good.json
```

The last comparison exits **1** and lists `sales.txt` as changed, even though both contents have the same length. Exit **0** means success; **2** means an invalid manifest or scan error. A snapshot never replaces an existing manifest.

## Use it on your own files

Create the manifest while the backup is idle and known good. Keep it **outside** the audited tree and protect it separately. The auditor checks regular-file names, content and byte counts. It doesn't verify timestamps, permissions, empty directories, or backup restorability. Symbolic links and special files are rejected; use a trusted, quiescent directory (not one concurrently edited by other users). A checksum list is not a signature and can't detect coordinated modifications to both the backup and the manifest.

## Exercise

Create another file under the demo tree. Verify again and check it appears under `unexpected`. Remove the original file and observe `missing` on the next run.

```text
python -m unittest discover -v
```
