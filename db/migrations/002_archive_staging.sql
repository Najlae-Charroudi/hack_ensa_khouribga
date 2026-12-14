-- Octets exacts des lots acceptés, déjà nettoyés et chiffrés.
-- Insertion et custody/events doivent appartenir à la même transaction.
CREATE TABLE IF NOT EXISTS archive_staging (
    batch_id        uuid PRIMARY KEY REFERENCES custody(batch_id),
    archive_bytes   bytea NOT NULL,
    archive_sha256  text NOT NULL CHECK (archive_sha256 ~ '^[0-9a-f]{64}$'),
    manifest_bytes  bytea NOT NULL,
    manifest_sha256 text NOT NULL CHECK (manifest_sha256 ~ '^[0-9a-f]{64}$'),
    created_at      timestamptz NOT NULL DEFAULT now()
);
