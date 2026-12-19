from .utils import cap, pretty, hhmm

VERBS = {
    "enters": "arrived at",
    "exits": "departed from",
    "stationary": "seen stationary at",
    "present": "spotted at",
}


def log_lines(frames) -> list[str]:
    lines = []
    for f in frames:
        for d in f.detections:
            lines.append(f"{cap(d.name)} {VERBS[d.action]} {pretty(d.zone)}, {hhmm(f.ts)}.")
    return lines

