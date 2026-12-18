-- An installer may name the group (lab or area) its devices join at
-- admission. The controller records the move as its own inventory revision
-- with source group-assignment:installer.
ALTER TABLE enrollment_installers
    ADD COLUMN group_id text CHECK (group_id IS NULL OR group_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$');
