from dataclasses import dataclass, field
from datetime import datetime

RESTRICTED_ZONES = {"warehouse", "perimeter_fence"}

@dataclass
class Telemetry:
    ts: datetime
    zone: str
    altitude_m: float
    battery_pct: float

@dataclass
class Detection:
    label: str                 # person | truck | car | van | motorcycle
    zone: str
    action: str = "present"    # enters | exits | stationary | present
    attrs: dict = field(default_factory=dict)   # {"color": "blue", "make": "Ford F150"}

    @property
    def name(self) -> str:
        """Human name, e.g. 'blue Ford F150', 'red car', or 'person'."""
        color = self.attrs.get("color")
        make = self.attrs.get("make")
        if make:
            parts = (color, make)
        else:
            parts = (color, self.label)
        return " ".join(p for p in parts if p)

@dataclass
class Frame:
    frame_id: int
    ts: datetime
    telemetry: Telemetry
    description: str
    detections: list = field(default_factory=list)

    