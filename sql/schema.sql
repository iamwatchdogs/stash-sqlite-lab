CREATE TABLE items(
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 kind TEXT NOT NULL CHECK(kind IN ('note','snippet')),
 title TEXT NOT NULL, tags TEXT NOT NULL, description TEXT NOT NULL,
 language TEXT NOT NULL, body TEXT NOT NULL,
 created INTEGER NOT NULL, updated INTEGER NOT NULL CHECK(updated>=created),
 uses INTEGER NOT NULL CHECK(uses>=0), pinned INTEGER NOT NULL CHECK(pinned IN (0,1)),
 deleted INTEGER,
 CHECK(length(trim(title))>0)
) STRICT;
PRAGMA application_id=1398030664;
PRAGMA user_version=1;
