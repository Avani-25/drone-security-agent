from datetime import datetime
from .models import Frame, Telemetry
from .perception_text import parse_description

DAY = datetime(2026, 12, 18)

# (time, frame description, drone altitude in m, battery %)
RAW = [
    ("00:00", "empty driveway, nothing visible", 30, 96),
    ("00:01", "person loitering at main gate", 30, 96),
    ("00:04", "person loitering at main gate", 30, 95),
    ("00:08", "person loitering near main gate", 30, 95),
    ("00:12", "person leaving main gate", 30, 95),
    ("08:30", "blue Ford F150 entering main gate", 30, 88),
    ("08:32", "blue Ford F150 parked at garage", 30, 88),
    ("10:00", "red car arriving at main gate", 30, 80),
    ("10:10", "red car leaving main gate", 30, 79),
    ("12:00", "blue Ford F150 spotted at garage", 30, 70),
    ("12:40", "blue Ford F150 leaving main gate", 30, 66),
    ("15:10", "blue Ford F150 entering main gate", 30, 50),
    ("15:12", "white van entering parking area", 30, 50),
    ("18:00", "empty driveway, nothing visible", 140, 30),   # altitude anomaly
    ("20:00", "empty driveway, nothing visible", 30, 14),    # low battery
    ("23:50", "person standing near the fence", 30, 95),
    ("23:55", "person standing near the fence", 30, 94),
]


def build_scenario() -> list[Frame]:
    frames = []
    for i, (t, desc, alt, bat) in enumerate(RAW, start=1):
        hour, minute = map(int, t.split(":"))
        ts = DAY.replace(hour=hour, minute=minute)
        dets = parse_description(desc)
        zone = dets[0].zone if dets else "main_gate"
        frames.append(Frame(i, ts, Telemetry(ts, zone, alt, bat), desc, dets))
    return frames

    