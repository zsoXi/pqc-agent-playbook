#!/usr/bin/env bash
# Reference post-quantum hybrid database backup script using age v1.4+ (mlkem768x25519).
# See PLAYBOOK.md Section 3.4.
#
# Mode suitability:
#   - Mode A / Mode A+: Recommended practical hybrid backup (mlkem768x25519).
#   - Mode B / Zero-Lattice at Rest: Prefer pure symmetric 256-bit AEAD
#     (XChaCha20-Poly1305 / AES-256-GCM) with an offline or HSM-managed KEK
#     instead of asymmetric/lattice recipients.
#
# Generate a post-quantum hybrid identity offline:
#   age-keygen -pq -o /secure/offline/backup-identity.txt
#   (age v1.4+ generates mlkem768x25519 keys by default.)
#
# Required environment variables (credentials MUST come from PGPASSFILE or
# .pgpass with mode 0600, NEVER via CLI arguments visible in `ps`):
#   PGHOST             - PostgreSQL hostname (must match server certificate SAN)
#   PGPORT             - PostgreSQL port (default: 5432)
#   PGDATABASE         - Database name
#   PGUSER             - Database role
#   PGSSLROOTCERT      - Path to pinned internal CA certificate
#   PGPASSFILE         - Path to 0600 pgpass file (optional if ~/.pgpass is used)
#   AGE_PQ_RECIPIENT   - Public mlkem768x25519 age recipient (age1pq1...)
#   BACKUP_OUT         - Final destination path for the encrypted dump

set -euo pipefail

: "${PGHOST:?Set PGHOST}"
: "${PGDATABASE:?Set PGDATABASE}"
: "${PGUSER:?Set PGUSER}"
: "${PGSSLROOTCERT:?Set PGSSLROOTCERT to pinned internal CA certificate}"
: "${AGE_PQ_RECIPIENT:?Set AGE_PQ_RECIPIENT to an age1pq1... mlkem768x25519 recipient}"
: "${BACKUP_OUT:?Set BACKUP_OUT path}"

export PGPORT="${PGPORT:-5432}"
export PGSSLMODE="verify-full"
export PGCHANNELBINDING="require"
export PGREQUIREAUTH="scram-sha-256"

if [[ "${AGE_PQ_RECIPIENT}" != age1pq1* ]]; then
  echo "ERROR: AGE_PQ_RECIPIENT must be a post-quantum hybrid recipient (age1pq1...)." >&2
  exit 1
fi

if [[ ! -r "${PGSSLROOTCERT}" ]]; then
  echo "ERROR: PGSSLROOTCERT is not readable: ${PGSSLROOTCERT}" >&2
  exit 1
fi

umask 077

out_dir="$(dirname -- "${BACKUP_OUT}")"
tmp_out="$(mktemp "${out_dir}/.backup-staging.XXXXXX")"
cleanup() {
  rm -f -- "${tmp_out}"
}
trap cleanup EXIT

# Stream dump directly into post-quantum hybrid encryption via atomic staging file.
# Credentials are never passed on the command line (avoiding exposure via `ps`).
pg_dump --format=custom \
  | age --encrypt --recipient "${AGE_PQ_RECIPIENT}" --output "${tmp_out}"

mv -f -- "${tmp_out}" "${BACKUP_OUT}"
trap - EXIT

sha256sum -- "${BACKUP_OUT}" > "${BACKUP_OUT}.sha256"
echo "Encrypted backup written atomically to ${BACKUP_OUT} (digest in ${BACKUP_OUT}.sha256)."
