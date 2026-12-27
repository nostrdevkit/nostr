PRAGMA user_version = 3; -- Schema version

CREATE TABLE expired_events (
    event_id BLOB PRIMARY KEY NOT NULL CHECK(length(event_id) = 32),
    expires_at INTEGER NOT NULL CHECK(expires_at >= 0),
    FOREIGN KEY (event_id) REFERENCES events(id) ON DELETE CASCADE
) WITHOUT ROWID;

CREATE INDEX idx_expired_events_expires_at ON expired_events(expires_at);

-- Backfill from existing events. Take the first `expiration` tag, matching `Tags::expiration()`.
INSERT INTO expired_events (event_id, expires_at)
SELECT event_id, CAST(raw_expires_at AS INTEGER) AS expires_at
FROM (
    SELECT
        event_id,
        raw_expires_at,
        ROW_NUMBER() OVER (PARTITION BY event_id ORDER BY tag_index) AS row_num
    FROM (
        SELECT
            e.id AS event_id,
            jt.key AS tag_index,
            json_extract(jt.value, '$[1]') AS raw_expires_at
        FROM events AS e, json_each(e.tags) AS jt
        WHERE json_type(jt.value) = 'array'
          AND json_array_length(jt.value) >= 2
          AND json_extract(jt.value, '$[0]') = 'expiration'
    )
    WHERE typeof(raw_expires_at) = 'text'
      AND raw_expires_at <> ''
      AND raw_expires_at NOT GLOB '*[^0-9]*'
      AND CAST(raw_expires_at AS INTEGER) >= 0
)
WHERE row_num = 1;
