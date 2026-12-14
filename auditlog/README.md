# Tamper-proof audit log

The biggest added value of this program is that not just that it hashes the records
with sha-512 and signs the hash with ed25519 or ML-DSA, but that it periodically
writes the time and hashes & signes the written data!

This way nobody can modify any data, AND nobody can delete records from the end:
they can't reproduce the signatures of the timestamps,
so the missing timestamps WILL reveal the tampering!

The signing algorithm is selected with `-sig` (`ed25519`, `mldsa44`, `mldsa65`,
or `mldsa87`) and recorded in the log's public key record. Logs without an
algorithm field are ed25519-signed.
