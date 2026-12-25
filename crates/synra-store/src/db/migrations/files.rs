//! Durable ownership is separate from the revocable binding of an installation.
use super::Migration;

pub(super) const V20: Migration = Migration {
    version: 20,
    name: "plugin-file-spaces",
    statements: &[
        "CREATE TABLE file_spaces (
            space TEXT PRIMARY KEY NOT NULL,
            plugin_id TEXT NOT NULL,
            publisher_id TEXT,
            fingerprint TEXT,
            CHECK ((publisher_id IS NULL) = (fingerprint IS NULL)),
            UNIQUE(plugin_id, publisher_id, fingerprint)
        )",
        "CREATE TABLE file_bindings (
            plugin_id TEXT PRIMARY KEY NOT NULL REFERENCES plugins(plugin_id) ON DELETE CASCADE,
            space TEXT NOT NULL UNIQUE REFERENCES file_spaces(space)
        )",
        "CREATE VIEW authorized_file_spaces AS
         SELECT b.space, p.authority_revision, p.plugin_id
         FROM file_bindings b
         JOIN plugins p USING (plugin_id)
         JOIN file_spaces s ON s.space = b.space AND s.plugin_id = p.plugin_id
         JOIN plugin_versions v ON v.plugin_id = p.plugin_id AND v.active = 1
         WHERE p.enabled = 1 AND p.trusted = 1
           AND v.fingerprint IS s.fingerprint AND v.publisher_id IS s.publisher_id
           AND NOT EXISTS (SELECT 1 FROM publishers k
                           WHERE k.fingerprint = s.fingerprint AND k.trust = 'revoked')",
        "CREATE TABLE plugin_files (
            space TEXT NOT NULL REFERENCES file_spaces(space),
            file_id TEXT NOT NULL,
            task_id TEXT NOT NULL,
            name TEXT NOT NULL,
            bytes INTEGER NOT NULL CHECK (bytes >= 0),
            source TEXT,
            created_ms INTEGER NOT NULL,
            state TEXT NOT NULL CHECK (state IN ('staging', 'ready', 'deleting')),
            PRIMARY KEY(space, file_id),
            UNIQUE(space, task_id)
        )",
        "CREATE INDEX plugin_files_visible ON plugin_files(space, state, file_id DESC)",
        "CREATE INDEX plugin_files_cleanup ON plugin_files(space, file_id) WHERE state != 'ready'",
    ],
};
