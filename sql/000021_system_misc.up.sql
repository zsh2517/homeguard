CREATE TABLE system_misc (
    singleton boolean PRIMARY KEY CHECK (singleton),
    show_site_name_on_error boolean NOT NULL DEFAULT false
);
INSERT INTO system_misc (singleton) VALUES (true);
GRANT SELECT, UPDATE (show_site_name_on_error) ON system_misc TO gateway_runtime;
