CREATE TABLE site_origins (
    domain text PRIMARY KEY,
    site_id bigint NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
    origin text NOT NULL,
    position integer NOT NULL CHECK (position >= 0),
    UNIQUE (site_id, position)
);
INSERT INTO site_origins(domain, site_id, origin, position)
    SELECT domain, id, public_url, 0 FROM sites;
GRANT SELECT, INSERT, DELETE ON site_origins TO gateway_runtime;
