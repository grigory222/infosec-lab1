CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS notes (
    id INTEGER PRIMARY KEY,
    owner_id INTEGER NOT NULL REFERENCES users(id),
    title TEXT NOT NULL CHECK (length(title) BETWEEN 1 AND 160),
    content TEXT NOT NULL CHECK (length(content) BETWEEN 1 AND 4000)
);

CREATE INDEX IF NOT EXISTS idx_notes_owner_id ON notes(owner_id);
