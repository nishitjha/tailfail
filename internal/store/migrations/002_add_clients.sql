CREATE TABLE clients (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    token_hash TEXT NOT NULL UNIQUE
);

ALTER TABLE devices DROP COLUMN token_hash;
ALTER TABLE devices ADD COLUMN client_id INTEGER REFERENCES clients(id);
CREATE UNIQUE INDEX devices_client_id_unique ON devices(client_id);
