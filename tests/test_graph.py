import unittest
from datetime import datetime, timedelta
from backend.graph_engine import LateralGraph
from backend.detection_rules import RuleEngine

class TestGraphDetection(unittest.TestCase):
    def setUp(self):
        self.engine = RuleEngine()
        self.graph = self.engine.graph

    def test_pivot_detection(self):
        # Scenario: Workstation -> FileSrv -> DC
        now = datetime.utcnow()
        t1 = now - timedelta(minutes=10)
        t2 = now - timedelta(minutes=5)

        # 1. Workstation -> FileSrv
        self.graph.add_event("WORKSTATION-01", "FILESRV-01", "admin", t1, "e1")
        
        # 2. FileSrv -> DC
        self.graph.add_event("FILESRV-01", "DC-01", "admin", t2, "e2")
        
        # Run detection
        alerts = self.engine.run_rules()
        
        # Should find PV-001
        found = False
        for a in alerts:
            if "PV-001" in a and "WORKSTATION-01 -> FILESRV-01 -> DC-01" in a:
                found = True
        
        self.assertTrue(found, "Failed to detect PV-001 Pivot chain")

    def test_pruning(self):
        # Add old event
        old_time = datetime.utcnow() - timedelta(minutes=30)
        self.graph.add_event("A", "B", "user", old_time, "old")
        
        self.graph.prune_old_events()
        self.assertEqual(self.graph.graph.number_of_edges(), 0, "Failed to prune old event")

if __name__ == "__main__":
    unittest.main()
