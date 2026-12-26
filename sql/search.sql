-- Rust has already split and lowercased identifiers. Preserve non-ASCII letters.
CREATE VIRTUAL TABLE terms USING fts5(heading, detail, tokenize='ascii');
