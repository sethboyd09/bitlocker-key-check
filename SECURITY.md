# Security

BitLocker Key Check reads local Windows drive information and event history.
It does not change BitLocker settings, add or remove keys, turn encryption on
or off, unlock drives, or contact an account service to verify a backup. It
implements no cryptography. Live inspection uses Windows' own commands and
the Windows shell; full key inspection requires administrator access.

Recovery passwords are kept in process memory. Reports and exported snapshots
are built from explicit fields that exclude passwords. Known password values
and strings in the standard BitLocker recovery-password format are redacted
from rendered output, including untrusted metadata and paths. Provider errors
and malformed snapshot contents are never echoed. PC names, drive letters,
Key IDs, account types, dates and local paths remain in reports; review those
before sharing.

Only an explicit `-SaveKeysTo` request writes recovery passwords. The file is
plaintext UTF-8, and anyone who obtains it can unlock the listed drives. The
script checks for existing destinations before any output write, then uses
exclusive new-file creation to prevent overwriting an existing file in a race.
It does not alter destination permissions, encrypt the copy, or upload it.
Choose a private location whose access you control. A write failure can leave
a partial plaintext file; check and remove that file before retrying. The tool
does not promise secure memory erasure or protection against other processes
with administrator privileges.

`-ExportSnapshot` writes a password-free snapshot to a new file. It records
what could be read at collection time. A snapshot can be edited, so its
administrator flag and findings are not proof of the live PC's state. Test
snapshots may contain synthetic passwords for testing `-SaveKeysTo`; never
share a real snapshot you manually added passwords to.

A saved event establishes that Windows recorded a backup at that time. It
does not prove that the account remains accessible, the key is still there,
or recovery will succeed. Missing history does not prove there was no backup.
Unscoped events cannot establish a particular drive's backup. Keep a reachable
copy and compare its Key ID independently.

Snapshot JSON and event history are buffered in memory. There is no hard limit
on input size or runtime. Use snapshots and files you control; this checker
does not provide resource isolation for hostile input. It does not evaluate
enterprise BitLocker policy or inspect drives Windows did not expose.

Report vulnerabilities privately to the maintainer using GitHub's **Security**
tab and **Report a vulnerability** where available. Use synthetic snapshots
and remove real recovery passwords, key-copy files, PC names and private paths
from reports. Never attach a key-copy file to a public issue.
