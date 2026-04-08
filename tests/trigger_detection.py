from backend.database import get_db
from backend.detection import DetectionEngine
import sys

def trigger():
    db = next(get_db())
    engine = DetectionEngine(db)
    print("Running Detection Engine...")
    alerts = engine.run_detection()
    print(f"Detection complete. Generated {len(alerts)} alerts.")
    
    if len(alerts) > 0:
        print("Alerts generated:")
        for a in alerts:
            print(f" - {a.title} ({a.severity})")
    else:
        print("No alerts generated from recent events.")

if __name__ == "__main__":
    trigger()
