from dataclasses import dataclass
from datetime import datetime
from .models import Frame, RESTRICTED_ZONES
from .utils import cap, pretty, hhmm

# ---- Rule thresholds (all tunable; explain them in your report) ----
LOITER_MIN = 5             # person in one zone this long = loitering
NIGHT_START, NIGHT_END = 22, 6
BATTERY_MIN = 20           # percent
ALT_MIN, ALT_MAX = 10, 60  # safe patrol altitude, metres
REPEAT_ENTRIES = 2         # vehicle entering this many times in a day


@dataclass
class Alert:
    frame_id: int
    ts: datetime
    rule: str
    severity: str          # LOW | MEDIUM | HIGH
    zone: str
    message: str
    recommendation: str


def is_night(ts: datetime) -> bool:
    return ts.hour >= NIGHT_START or ts.hour < NIGHT_END


class AlertEngine:
    def __init__(self):
        self.alerts: list[Alert] = []
        self._fired: set = set()      # dedup keys for object alerts
        self._latched: set = set()    # state for telemetry alerts

    def _once(self, key) -> bool:
        """True the first time a key is seen, so we don't spam the same alert every frame."""
        if key in self._fired:
            return False
        self._fired.add(key)
        return True

    def _latch(self, name: str, condition: bool) -> bool:
        """True only on the frame a condition BECOMES true; resets when it clears."""
        if not condition:
            self._latched.discard(name)
            return False
        if name in self._latched:
            return False
        self._latched.add(name)
        return True

    def _emit(self, frame, rule, severity, zone, message, recommendation):
        alert = Alert(frame.frame_id, frame.ts, rule, severity, zone, message, recommendation)
        self.alerts.append(alert)
        return alert

    def evaluate(self, frame: Frame, seen: list) -> list:
        """Check every rule for one frame. `seen` is the tracker's output for this frame."""
        new = []
        tel = frame.telemetry
        t = hhmm(frame.ts)

        # ---- Drone safety rules (telemetry) ----
        if self._latch("low_battery", tel.battery_pct < BATTERY_MIN):
            new.append(self._emit(
                frame, "LOW_BATTERY", "HIGH", tel.zone,
                f"Drone battery low ({tel.battery_pct:.0f}%), {t}.",
                "Return the drone to the dock to charge before the next patrol."))

        if self._latch("altitude", not (ALT_MIN <= tel.altitude_m <= ALT_MAX)):
            new.append(self._emit(
                frame, "ALTITUDE_ANOMALY", "MEDIUM", tel.zone,
                f"Drone altitude {tel.altitude_m:.0f} m outside safe range {ALT_MIN}-{ALT_MAX} m, {t}.",
                "Check the flight controller and bring the drone back to patrol altitude."))

        # ---- Security rules (objects, using tracker memory) ----
        for ent, det in seen:
            name, where = cap(ent.key), pretty(det.zone)
            stay = (ent.key, ent.zone_since)      # identifies this continuous stay
            night = is_night(frame.ts)

            if ent.label == "person":
                if night and self._once(("night",) + stay):
                    new.append(self._emit(
                        frame, "NIGHT_PRESENCE", "HIGH", det.zone,
                        f"{name} detected at {where} at night, {t}.",
                        "Check the live feed and dispatch security if the person is unidentified."))

                if ent.dwell_minutes() >= LOITER_MIN and self._once(("loiter",) + stay):
                    new.append(self._emit(
                        frame, "LOITERING", "HIGH" if night else "MEDIUM", det.zone,
                        f"{name} loitering at {where} for {ent.dwell_minutes():.0f} min, {t}.",
                        "Ask security to verify the person; consider an audio warning."))

            if det.zone in RESTRICTED_ZONES and self._once(("restricted",) + stay):
                new.append(self._emit(
                    frame, "RESTRICTED_ZONE", "HIGH", det.zone,
                    f"{name} in restricted zone ({where}), {t}.",
                    "Dispatch a guard to the zone and log the incident."))

            if (ent.label != "person" and det.action == "enters"
                    and ent.entries >= REPEAT_ENTRIES
                    and self._once(("repeat", ent.key, ent.entries))):
                new.append(self._emit(
                    frame, "REPEAT_ENTRY", "LOW", det.zone,
                    f"{name} entered {ent.entries} times today, {t}.",
                    "Check whether the visits are expected against the approved vehicle list."))
        return new

    