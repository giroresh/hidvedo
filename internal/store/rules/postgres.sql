CREATE OR REPLACE FUNCTION change_log_fixed() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN RAISE EXCEPTION 'the change log can only be added to'; END $$;

CREATE OR REPLACE TRIGGER change_log_fixed BEFORE UPDATE OR DELETE ON change_log
FOR EACH ROW EXECUTE FUNCTION change_log_fixed();
