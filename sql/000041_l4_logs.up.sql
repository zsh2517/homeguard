-- Connection events are independent of website access and audit policies.
-- Retain the historical node ID even if the node is later retired.
CREATE TABLE l4_logs (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    occurred_at timestamptz NOT NULL,
    started_at timestamptz NOT NULL,
    node_id bigint NOT NULL CHECK (node_id > 0),
    connection_id uuid NOT NULL,
    seq integer NOT NULL CHECK (seq BETWEEN 1 AND 32),
    event text NOT NULL CHECK (event IN ('connect','detected','fallback','close')),
    stage text NOT NULL CHECK (stage IN ('proxy','tcp','tls','inner','web')),
    protocol text NOT NULL,
    result text NOT NULL CHECK (result IN ('direct','matched','unmatched','empty','incomplete','invalid','closed','error')),
    reason text NOT NULL,
    listener text NOT NULL,
    peer text NOT NULL,
    source text NOT NULL,
    source_ip inet NOT NULL,
    sni text NOT NULL,
    offered_alpn text[] NOT NULL,
    alpn text NOT NULL,
    rule text NOT NULL,
    upstream text NOT NULL,
    closed_by text NOT NULL,
    upload_bytes bigint NOT NULL CHECK (upload_bytes >= 0),
    download_bytes bigint NOT NULL CHECK (download_bytes >= 0),
    duration_us bigint NOT NULL CHECK (duration_us >= 0),
    CHECK ((event = 'close' AND closed_by IN ('client','upstream','gateway','unknown'))
        OR (event <> 'close' AND closed_by = '')),
    -- The first key also supports an exact UUID search without a node filter.
    UNIQUE (connection_id, node_id, seq)
);
CREATE INDEX l4_logs_node_idx ON l4_logs (node_id, id DESC);
CREATE INDEX l4_logs_time_idx ON l4_logs (occurred_at);
CREATE INDEX l4_logs_ip_idx ON l4_logs USING gist (source_ip inet_ops);

GRANT SELECT, INSERT ON l4_logs TO :"runtime_role";
GRANT USAGE ON SEQUENCE l4_logs_id_seq TO :"runtime_role";
