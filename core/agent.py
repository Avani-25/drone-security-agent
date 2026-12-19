import os
import re

import requests
from dotenv import load_dotenv

from .logs import VERBS, log_lines
from .perception_text import ZONES
from .utils import cap, hhmm, pretty

load_dotenv()

GEMINI_URL = "https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
SYSTEM = ("You are a drone security analyst assistant. Answer ONLY from the facts provided. "
          "If the facts do not contain the answer, say so. Be concise and factual.")
NO_ANSWER = ("I couldn't find anything about that. Try asking about objects, alerts, "
             "a time such as 12:00, a zone, or a specific vehicle.")

SYNONYMS = {"people": "person", "man": "person", "woman": "person", "intruder": "person",
            "pickup": "truck", "trucks": "truck", "cars": "car", "vans": "van"}
PERIODS = {"midnight": ("00:00", "00:30"), "morning": ("06:00", "11:59"),
           "afternoon": ("12:00", "17:59"), "evening": ("18:00", "21:59")}
ALERT_WORDS = ("alert", "alarm", "suspicious", "threat", "incident", "danger")
STOP = {"what", "show", "where", "when", "were", "there", "video", "that", "this", "with",
        "about", "have", "from", "does", "into", "tell", "which", "happened", "anything"}


def plural(n: int, word: str) -> str:
    return f"{n} {word}{'' if n == 1 else 's'}"


class DroneAgent:
    def __init__(self, frames, tracker, engine, index):
        self.frames, self.tracker, self.engine, self.index = frames, tracker, engine, index
        self.last_error = None

    # ---------- question understanding ----------
    @staticmethod
    def _tokens(q: str) -> list:
        return [SYNONYMS.get(w, w) for w in re.findall(r"[a-z0-9]+", q.lower())]

    def _object_term(self, tokens):
        if "vehicle" in tokens or "vehicles" in tokens:
            return "vehicle"
        known = set()
        for e in self.tracker.entities.values():
            known.add(e.label)
            known.update(e.key.lower().split())
        return next((t for t in tokens if t in known), None)

    @staticmethod
    def _zone(q: str):
        low = q.lower()
        for alias in sorted(ZONES, key=len, reverse=True):
            if re.search(rf"\b{alias}\b", low):
                return ZONES[alias]
        return None

    @staticmethod
    def _window(q: str):
        times = re.findall(r"\b(\d{1,2}):(\d{2})\b", q)
        if len(times) >= 2:
            (h1, m1), (h2, m2) = times[:2]
            return f"{int(h1):02d}:{m1}", f"{int(h2):02d}:{m2}"
        if len(times) == 1:
            mins = int(times[0][0]) * 60 + int(times[0][1])
            lo, hi = max(mins - 30, 0), min(mins + 30, 24 * 60 - 1)
            return f"{lo // 60:02d}:{lo % 60:02d}", f"{hi // 60:02d}:{hi % 60:02d}"
        low = q.lower()
        for word, win in PERIODS.items():
            if word in low:
                return win
        return None

    def _matching_entities(self, term):
        ents = self.tracker.entities.values()
        if term == "vehicle":
            return [e for e in ents if e.label != "person"]
        return [e for e in ents if term == e.label or term in e.key.lower().split()]

    def _events_for(self, term):
        if term == "vehicle":
            return [r for r in self.index.by_object("") if r["label"] != "person"]
        return self.index.by_object(term)

    @staticmethod
    def _fmt_event(r) -> str:
        return f"{cap(r['name'])} {VERBS[r['action']]} {pretty(r['zone'])}, {r['ts'][11:16]}."

    # ---------- retrieval (deterministic, no LLM) ----------
    def retrieve(self, question: str):
        q = question.lower()
        tokens = self._tokens(question)
        window = self._window(question)
        zone = self._zone(question)
        term = self._object_term(tokens)

        if ("summar" in q or "overview" in q or "recap" in q
                or ("what happened" in q and not window)):
            return "summary", [self._rule_summary()]

        if any(w in q for w in ALERT_WORDS):
            alerts = self.engine.alerts
            if window:
                alerts = [a for a in alerts if window[0] <= hhmm(a.ts) <= window[1]]
            if zone:
                alerts = [a for a in alerts if a.zone == zone]
            if "high" in tokens:
                alerts = [a for a in alerts if a.severity == "HIGH"]
            if term and term != "vehicle":
                names = {term} | {e.key.lower() for e in self._matching_entities(term)}
                alerts = [a for a in alerts if any(n in a.message.lower() for n in names)]
            facts = [f"[{a.severity}] {a.message} Recommended: {a.recommendation}"
                     for a in alerts]
            return "alerts", facts or ["No alerts matched."]

        if ("object" in q or "what was in" in q or "what did the drone see" in q) \
                and not (window or zone):
            facts = []
            for r in self.index.object_summary():
                first, last = r["first_seen"][11:16], r["last_seen"][11:16]
                span = first if first == last else f"{first} to {last}"
                facts.append(f"{cap(r['name'])}: {plural(r['sightings'], 'sighting')}, {span}")
            return "objects", facts

        if ("how many" in q or "how often" in q or "times" in q) and term:
            facts = [f"{cap(e.key)} entered {plural(e.entries, 'time')} and exited "
                     f"{plural(e.exits, 'time')}; seen in {plural(e.sightings, 'frame')}."
                     for e in self._matching_entities(term)]
            return "count", facts or [f"No {term} was seen."]

        if term:
            rows = self._events_for(term)
            if window:
                rows = [r for r in rows if window[0] <= r["ts"][11:16] <= window[1]]
            if zone:
                rows = [r for r in rows if r["zone"] == zone]
            return "object", [self._fmt_event(r) for r in rows] or [f"No {term} events matched."]

        if window or zone:
            frames = self.frames
            if window:
                frames = [f for f in frames if window[0] <= hhmm(f.ts) <= window[1]]
            if zone:
                frames = [f for f in frames if any(d.zone == zone for d in f.detections)]
            facts = [f"{hhmm(f.ts)}: {f.description}" for f in frames]
            facts += [f"ALERT [{a.severity}] {a.message}" for a in self.engine.alerts
                      if (not window or window[0] <= hhmm(a.ts) <= window[1])
                      and (not zone or a.zone == zone)]
            return "time", facts or ["No frames matched."]

        # last resort: keyword search over frame descriptions
        seen, facts = set(), []
        for w in (t for t in tokens if len(t) > 3 and t not in STOP):
            for r in self.index.search_text(w):
                if r["frame_id"] not in seen:
                    seen.add(r["frame_id"])
                    facts.append(f"{r['ts'][11:16]}: {r['description']}")
        return ("search", facts) if facts else ("unknown", [])

    # ---------- summary ----------
    def _rule_summary(self) -> str:
        names = [e.key for e in self.tracker.entities.values()]
        if len(names) > 1:
            listed = ", ".join(names[:-1]) + " and " + names[-1]
        else:
            listed = names[0] if names else "nothing"
        alerts = self.engine.alerts
        high = [a for a in alerts if a.severity == "HIGH"]
        s = (f"Across {len(self.frames)} frames the drone tracked {len(names)} objects "
             f"({listed}) and raised {len(alerts)} alerts ({len(high)} high severity)")
        if high:
            s += f", the first being: {high[0].message.rstrip('.')}"
        return s + "."

    def _context(self) -> str:
        lines = ["EVENT LOG:"] + log_lines(self.frames)
        lines += ["ALERTS:"] + [f"[{a.severity}] {a.message}" for a in self.engine.alerts]
        return "\n".join(lines)

    def summary(self, use_llm: bool = True) -> str:
        self.last_error = None
        if use_llm:
            text = self._llm("Write exactly ONE sentence (max 40 words) summarising this day "
                             "of drone security footage.", self._context())
            if text:
                return text
        return self._rule_summary()

    # ---------- LLM (optional, only phrases retrieved facts) ----------
    def _llm(self, instruction: str, facts_text: str):
        key = os.getenv("GEMINI_API_KEY")
        if not key:
            return None
        model = os.getenv("GEMINI_MODEL", "gemini-3.5-flash-lite")
        prompt = f"{SYSTEM}\n\n{instruction}\n\nFACTS:\n{facts_text}"
        try:
            resp = requests.post(
                GEMINI_URL.format(model=model),
                headers={"x-goog-api-key": key, "Content-Type": "application/json"},
                json={"contents": [{"parts": [{"text": prompt}]}],
                      "generationConfig": {"temperature": 0.2}},
                timeout=20,
            )
            resp.raise_for_status()
            return resp.json()["candidates"][0]["content"]["parts"][0]["text"].strip()
        except Exception as exc:
            self.last_error = f"{type(exc).__name__}: {exc}"
            return None

    # ---------- public entry point ----------
    def ask(self, question: str, use_llm: bool = True) -> dict:
        self.last_error = None
        intent, facts = self.retrieve(question)
        if not facts:
            return {"question": question, "intent": intent, "answer": NO_ANSWER,
                    "facts": [], "mode": "rules"}
        answer, mode = "\n".join(facts), "rules"
        if use_llm:
            text = self._llm(f"Question: {question}\nAnswer concisely using only the facts below.",
                             "\n".join(facts))
            if text:
                answer, mode = text, "llm"
        return {"question": question, "intent": intent, "answer": answer,
                "facts": facts, "mode": mode}

    
