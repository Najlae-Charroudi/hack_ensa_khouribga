-- Index pseudonymisé durable pour retrouver les archives après la rétention
-- automatique de 24 h sur la table hot events. Pas de données brutes.
CREATE TABLE IF NOT EXISTS archive_event_index (
    received_at    timestamptz NOT NULL,
    log_id         uuid        NOT NULL,
    batch_id       uuid        NOT NULL REFERENCES custody(batch_id),
    event_ts       timestamptz NOT NULL,
    source_type    text        NOT NULL,
    source_node    text,
    src_ip_pseudo  text,
    dst_ip_pseudo  text,
    subject_pseudo text,
    actor_pseudo   text,
    action         text,
    status         integer,
    event_type     text,
    content_masked text,
    leaf_index     integer     NOT NULL,
    leaf_hash      text        NOT NULL,
    PRIMARY KEY (batch_id, leaf_index)
);
CREATE INDEX IF NOT EXISTS archive_event_log_id ON archive_event_index (log_id);
CREATE INDEX IF NOT EXISTS archive_event_src_ip ON archive_event_index (src_ip_pseudo, received_at DESC);
CREATE INDEX IF NOT EXISTS archive_event_dst_ip ON archive_event_index (dst_ip_pseudo, received_at DESC);
CREATE INDEX IF NOT EXISTS archive_event_subject ON archive_event_index (subject_pseudo, received_at DESC);
CREATE INDEX IF NOT EXISTS archive_event_leaf_hash ON archive_event_index (leaf_hash);
