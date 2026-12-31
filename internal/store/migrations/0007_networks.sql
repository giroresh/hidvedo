-- A whole network behind a device may be connected so that only our side starts connections.
ALTER TABLE peer ADD COLUMN one_way BIGINT NOT NULL DEFAULT 0;
