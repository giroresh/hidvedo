-- The firewall can hold any device to what was chosen for it, not only guests.
ALTER TABLE peer ADD COLUMN enforce BIGINT NOT NULL DEFAULT 0;
