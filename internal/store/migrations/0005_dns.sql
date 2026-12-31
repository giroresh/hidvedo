-- DNS servers for the profiles of devices.
ALTER TABLE wg_interface ADD COLUMN dns TEXT NOT NULL DEFAULT '[]';
