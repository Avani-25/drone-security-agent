def cap(text: str) -> str:
    return text[:1].upper() + text[1:]

def pretty(zone: str) -> str:
    return zone.replace("_", " ")

def hhmm(ts) -> str:
    return ts.strftime("%H:%M")

