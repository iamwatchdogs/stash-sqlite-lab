CREATE TABLE vault (
    singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
    salt BLOB NOT NULL CHECK(length(salt) = 16),
    memory_kib INTEGER NOT NULL,
    iterations INTEGER NOT NULL,
    lanes INTEGER NOT NULL,
    wrapped BLOB NOT NULL CHECK(length(wrapped) = 72)
) STRICT;

CREATE TABLE secrets (
    id INTEGER PRIMARY KEY,
    created INTEGER NOT NULL,
    deleted INTEGER,
    payload BLOB NOT NULL CHECK(length(payload) >= 40)
) STRICT;
