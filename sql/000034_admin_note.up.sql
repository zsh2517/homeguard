ALTER TABLE users ADD COLUMN admin_note text NOT NULL DEFAULT '' CHECK (char_length(admin_note) <= 500);
