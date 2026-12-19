import re
from .models import Detection

COLORS = ["blue", "red", "white", "black", "silver", "green", "yellow", "grey"]
MAKES = ["ford f150", "toyota fortuner", "tata ace", "mahindra bolero", "maruti swift"]
VEHICLE_WORDS = {"truck": "truck", "f150": "truck", "pickup": "truck", "car": "car",
                 "sedan": "car", "suv": "car", "van": "van", "motorcycle": "motorcycle"}
PERSON_WORDS = ["person", "man", "woman", "intruder", "people"]
# longest alias first so "main gate" wins over "gate"
ZONES = {"main gate": "main_gate", "gate": "main_gate", "garage": "garage",
         "fence": "perimeter_fence", "parking": "parking",
         "backyard": "backyard", "warehouse": "warehouse"}
ACTIONS = [("enter", "enters"), ("arriv", "enters"), ("leav", "exits"),
           ("exit", "exits"), ("depart", "exits"), ("loiter", "stationary"),
           ("linger", "stationary"), ("stand", "stationary"),
           ("wait", "stationary"), ("parked", "stationary")]

def _zone(text: str) -> str:
    for alias in sorted(ZONES, key=len, reverse=True):
        if alias in text:
            return ZONES[alias]
    return "unknown"

def _action(text: str) -> str:
    for stem, action in ACTIONS:
        if stem in text:
            return action
    return "present"

def parse_description(description: str) -> list[Detection]:
    text = description.lower()
    zone, action = _zone(text), _action(text)
    out = []

    # vehicles
    label = next((v for w, v in VEHICLE_WORDS.items() if re.search(rf"\b{w}\b", text)), None)
    if label:
        attrs = {}
        color = next((c for c in COLORS if c in text), None)
        if color:
            attrs["color"] = color
        make = next((m for m in MAKES if m in text), None)
        if make:
            attrs["make"] = make.title()
        out.append(Detection(label, zone, action, attrs))

    # people
    if any(re.search(rf"\b{w}\b", text) for w in PERSON_WORDS):
        out.append(Detection("person", zone, action))
    return out

