import json
import sqlite3

SCHEMA = """
CREATE TABLE IF NOT EXISTS frames (
    frame_id INTEGER PRIMARY KEY,
    ts TEXT NOT NULL,
    description TEXT,
    zone TEXT,
    altitude_m REAL,
    battery_pct REAL
);
CREATE TABLE IF NOT EXISTS detections (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    frame_id INTEGER NOT NULL REFERENCES frames(frame_id),
    ts TEXT NOT NULL,
    label TEXT,
    name TEXT,
    zone TEXT,
    action TEXT,
    attrs TEXT
);
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    frame_id INTEGER,
    ts TEXT NOT NULL,
    rule TEXT,
    severity TEXT,
    zone TEXT,
    message TEXT,
    recommendation TEXT
);
CREATE INDEX IF NOT EXISTS idx_frames_ts ON frames(ts);
CREATE INDEX IF NOT EXISTS idx_det_label ON detections(label);
CREATE INDEX IF NOT EXISTS idx_det_name ON detections(name);
CREATE INDEX IF NOT EXISTS idx_det_ts ON detections(ts);
CREATE INDEX IF NOT EXISTS idx_alerts_ts ON alerts(ts);
"""


def _iso(ts) -> str:
    return ts.isoformat(sep=" ")


class FrameIndex:
    def __init__(self, path: str = ":memory:"):
        self.conn = sqlite3.connect(path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(SCHEMA)

    # ---------- writing ----------
    def add_frame(self, f) -> None:
        self.conn.execute(
            "INSERT OR REPLACE INTO frames VALUES (?,?,?,?,?,?)",
            (f.frame_id, _iso(f.ts), f.description, f.telemetry.zone,
             f.telemetry.altitude_m, f.telemetry.battery_pct))
        for d in f.detections:
            self.conn.execute(
                "INSERT INTO detections (frame_id, ts, label, name, zone, action, attrs) "
                "VALUES (?,?,?,?,?,?,?)",
                (f.frame_id, _iso(f.ts), d.label, d.name, d.zone, d.action,
                 json.dumps(d.attrs)))
        self.conn.commit()

    def add_alert(self, a) -> None:
        self.conn.execute(
            "INSERT INTO alerts (frame_id, ts, rule, severity, zone, message, recommendation) "
            "VALUES (?,?,?,?,?,?,?)",
            (a.frame_id, _iso(a.ts), a.rule, a.severity, a.zone,
             a.message, a.recommendation))
        self.conn.commit()

    # ---------- reading ----------
    def _rows(self, sql: str, params=()) -> list:
        return [dict(r) for r in self.conn.execute(sql, params)]

    def frame_count(self) -> int:
        return self.conn.execute("SELECT COUNT(*) FROM frames").fetchone()[0]

    def get_frame(self, frame_id: int) -> dict:
        frame = self._rows("SELECT * FROM frames WHERE frame_id = ?", (frame_id,))
        dets = self._rows("SELECT label, name, zone, action FROM detections WHERE frame_id = ?",
                          (frame_id,))
        return {**frame[0], "detections": dets} if frame else {}

    def by_object(self, term: str) -> list:
        """'truck' matches by type, 'red' or 'F150' match by name."""
        like = f"%{term}%"
        return self._rows(
            "SELECT d.frame_id, d.ts, d.label, d.name, d.zone, d.action, f.description "
            "FROM detections d JOIN frames f ON f.frame_id = d.frame_id "
            "WHERE d.label LIKE ? OR d.name LIKE ? ORDER BY d.ts", (like, like))

    def by_time(self, start: str, end: str) -> list:
        """start/end as 'HH:MM' (time of day) or a full ISO timestamp."""
        if len(start) == 5:
            return self._rows(
                "SELECT * FROM frames WHERE strftime('%H:%M', ts) BETWEEN ? AND ? ORDER BY ts",
                (start, end))
        return self._rows(
            "SELECT * FROM frames WHERE ts BETWEEN ? AND ? ORDER BY ts", (start, end))

    def search_text(self, query: str) -> list:
        return self._rows(
            "SELECT * FROM frames WHERE description LIKE ? ORDER BY ts", (f"%{query}%",))

    def alerts(self, severity: str = None) -> list:
        if severity:
            return self._rows("SELECT * FROM alerts WHERE severity = ? ORDER BY ts", (severity,))
        return self._rows("SELECT * FROM alerts ORDER BY ts")

    def object_summary(self) -> list:
        return self._rows(
            "SELECT name, label, COUNT(*) AS sightings, MIN(ts) AS first_seen, MAX(ts) AS last_seen "
            "FROM detections GROUP BY name ORDER BY sightings DESC")


def build_index(frames, alerts, path: str = ":memory:") -> FrameIndex:
    idx = FrameIndex(path)
    for f in frames:
        idx.add_frame(f)
    for a in alerts:
        idx.add_alert(a)
    return idx

