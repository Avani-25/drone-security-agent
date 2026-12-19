from dataclasses import dataclass, field
from datetime import datetime, timedelta
from .models import Frame

GAP = timedelta(minutes=30)   # a longer silence means a fresh visit


@dataclass
class Entity:
    key: str
    label: str
    first_seen: datetime
    last_seen: datetime
    zone: str
    zone_since: datetime
    last_action: str = "present"
    sightings: int = 0
    entries: int = 0
    exits: int = 0
    zones_visited: set = field(default_factory=set)

    def dwell_minutes(self) -> float:
        """How long the entity has been continuously in its current zone."""
        return (self.last_seen - self.zone_since).total_seconds() / 60


class EntityTracker:
    def __init__(self):
        self.entities: dict[str, Entity] = {}

    def update(self, frame: Frame) -> list:
        """Update memory with one frame. Returns [(Entity, Detection), ...] for this frame."""
        seen = []
        for det in frame.detections:
            ent = self.entities.get(det.name)
            if ent is None:
                ent = Entity(det.name, det.label, frame.ts, frame.ts, det.zone, frame.ts)
                self.entities[det.name] = ent
            else:
                moved = det.zone != ent.zone
                stale = (frame.ts - ent.last_seen) > GAP
                left = ent.last_action == "exits"
                if moved or stale or left:
                    ent.zone_since = frame.ts      # a new stay starts
                ent.zone = det.zone
                ent.last_seen = frame.ts

            ent.last_action = det.action
            ent.sightings += 1
            ent.zones_visited.add(det.zone)
            if det.action == "enters":
                ent.entries += 1
            if det.action == "exits":
                ent.exits += 1
            seen.append((ent, det))
        return seen

    def get(self, key: str):
        return self.entities.get(key)

    def by_label(self, label: str) -> list:
        return [e for e in self.entities.values() if e.label == label]

    