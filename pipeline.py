from .scenario import build_scenario
from .tracker import EntityTracker
from .alerts import AlertEngine


def run_pipeline(frames=None):
    """Frames in, (frames, tracker, alert engine) out. The dashboard will call this too."""
    frames = frames or build_scenario()
    tracker, engine = EntityTracker(), AlertEngine()
    for f in frames:
        engine.evaluate(f, tracker.update(f))
    return frames, tracker, engine

