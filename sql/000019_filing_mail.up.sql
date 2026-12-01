CREATE TABLE system_filing (
    singleton boolean PRIMARY KEY CHECK (singleton),
    icp text NOT NULL DEFAULT '',
    police text NOT NULL DEFAULT '',
    other_links jsonb NOT NULL DEFAULT '[]'
);
INSERT INTO system_filing(singleton) VALUES (true);
GRANT SELECT, UPDATE ON system_filing TO gateway_runtime;

CREATE TABLE system_mail (
    singleton boolean PRIMARY KEY CHECK (singleton),
    mode text NOT NULL DEFAULT 'off' CHECK (mode IN ('off','smtp','service')),
    host text NOT NULL DEFAULT '',
    port integer NOT NULL DEFAULT 587 CHECK (port BETWEEN 1 AND 65535),
    transport text NOT NULL DEFAULT 'starttls' CHECK (transport IN ('starttls','tls','plain')),
    username text NOT NULL DEFAULT '',
    password_cipher bytea,
    from_address text NOT NULL DEFAULT ''
);
INSERT INTO system_mail(singleton) VALUES (true);
GRANT SELECT, UPDATE ON system_mail TO gateway_runtime;
