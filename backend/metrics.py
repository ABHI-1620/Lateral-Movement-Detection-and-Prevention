"""
Performance Metrics Collection for Detection Engine
Tracks detection latency, throughput, resource usage, and accuracy metrics.
"""
import time
import logging
from datetime import datetime, timedelta
from collections import defaultdict, deque
from typing import Dict, Any
import threading

logger = logging.getLogger("Metrics")

class MetricsCollector:
    """
    Collects and tracks system performance metrics.
    Thread-safe for concurrent access from detection engine.
    """
    
    def __init__(self, window_minutes: int = 60):
        self.window_minutes = window_minutes
        self.lock = threading.Lock()
        
        # Detection metrics
        self.events_processed = 0
        self.alerts_generated = 0
        self.rules_executed = defaultdict(int)
        
        # Timing metrics (use deque for sliding window)
        self.detection_latencies = deque(maxlen=1000)  # Last 1000 detections
        self.event_processing_times = deque(maxlen=1000)
        
        # Graph metrics
        self.graph_node_counts = deque(maxlen=100)
        self.graph_edge_counts = deque(maxlen=100)
        
        # Accuracy tracking (requires ground truth labels)
        self.true_positives = 0
        self.false_positives = 0
        self.false_negatives = 0
        
        # Alert breakdown
        self.alerts_by_rule = defaultdict(int)
        self.alerts_by_severity = defaultdict(int)
        
        # Hourly counters
        self.hourly_events = defaultdict(int)
        self.hourly_alerts = defaultdict(int)
        
        self.start_time = datetime.utcnow()
    
    def record_event_batch(self, event_count: int, processing_time_ms: float):
        """Record a batch of events processed."""
        with self.lock:
            self.events_processed += event_count
            self.event_processing_times.append(processing_time_ms)
            
            # Track hourly
            hour_key = datetime.utcnow().strftime("%Y-%m-%d %H:00")
            self.hourly_events[hour_key] += event_count
    
    def record_detection(self, rule_id: str, latency_ms: float, severity: str = "medium"):
        """Record a detection alert."""
        with self.lock:
            self.alerts_generated += 1
            self.detection_latencies.append(latency_ms)
            self.rules_executed[rule_id] += 1
            self.alerts_by_rule[rule_id] += 1
            self.alerts_by_severity[severity] += 1
            
            # Track hourly
            hour_key = datetime.utcnow().strftime("%Y-%m-%d %H:00")
            self.hourly_alerts[hour_key] += 1
    
    def record_graph_stats(self, node_count: int, edge_count: int):
        """Record graph size metrics."""
        with self.lock:
            self.graph_node_counts.append(node_count)
            self.graph_edge_counts.append(edge_count)
    
    def record_ground_truth(self, is_true_positive: bool = None, 
                           is_false_positive: bool = None,
                           is_false_negative: bool = None):
        """Record accuracy metrics (requires manual labeling)."""
        with self.lock:
            if is_true_positive:
                self.true_positives += 1
            if is_false_positive:
                self.false_positives += 1
            if is_false_negative:
                self.false_negatives += 1
    
    def get_summary(self) -> Dict[str, Any]:
        """Get comprehensive metrics summary."""
        with self.lock:
            uptime = (datetime.utcnow() - self.start_time).total_seconds()
            
            # Calculate averages
            avg_detection_latency = sum(self.detection_latencies) / len(self.detection_latencies) if self.detection_latencies else 0
            avg_processing_time = sum(self.event_processing_times) / len(self.event_processing_times) if self.event_processing_times else 0
            avg_graph_nodes = sum(self.graph_node_counts) / len(self.graph_node_counts) if self.graph_node_counts else 0
            avg_graph_edges = sum(self.graph_edge_counts) / len(self.graph_edge_counts) if self.graph_edge_counts else 0
            
            # Calculate rates
            events_per_second = self.events_processed / uptime if uptime > 0 else 0
            alerts_per_hour = (self.alerts_generated / uptime) * 3600 if uptime > 0 else 0
            
            # Calculate accuracy metrics
            precision = self.true_positives / (self.true_positives + self.false_positives) if (self.true_positives + self.false_positives) > 0 else 0
            recall = self.true_positives / (self.true_positives + self.false_negatives) if (self.true_positives + self.false_negatives) > 0 else 0
            f1_score = 2 * (precision * recall) / (precision + recall) if (precision + recall) > 0 else 0
            
            return {
                "system": {
                    "uptime_seconds": uptime,
                    "start_time": self.start_time.isoformat()
                },
                "throughput": {
                    "total_events_processed": self.events_processed,
                    "total_alerts_generated": self.alerts_generated,
                    "events_per_second": round(events_per_second, 2),
                    "alerts_per_hour": round(alerts_per_hour, 2)
                },
                "latency": {
                    "avg_detection_latency_ms": round(avg_detection_latency, 2),
                    "avg_event_processing_ms": round(avg_processing_time, 2),
                    "p95_detection_latency_ms": round(sorted(self.detection_latencies)[int(len(self.detection_latencies)*0.95)], 2) if self.detection_latencies else 0,
                    "p99_detection_latency_ms": round(sorted(self.detection_latencies)[int(len(self.detection_latencies)*0.99)], 2) if self.detection_latencies else 0
                },
                "graph": {
                    "avg_nodes": round(avg_graph_nodes, 1),
                    "avg_edges": round(avg_graph_edges, 1),
                    "current_nodes": self.graph_node_counts[-1] if self.graph_node_counts else 0,
                    "current_edges": self.graph_edge_counts[-1] if self.graph_edge_counts else 0
                },
                "accuracy": {
                    "true_positives": self.true_positives,
                    "false_positives": self.false_positives,
                    "false_negatives": self.false_negatives,
                    "precision": round(precision, 4),
                    "recall": round(recall, 4),
                    "f1_score": round(f1_score, 4)
                },
                "alerts": {
                    "by_rule": dict(self.alerts_by_rule),
                    "by_severity": dict(self.alerts_by_severity)
                },
                "hourly": {
                    "events": dict(self.hourly_events),
                    "alerts": dict(self.hourly_alerts)
                }
            }
    
    def get_prometheus_metrics(self) -> str:
        """Export metrics in Prometheus format."""
        summary = self.get_summary()
        
        lines = [
            "# HELP lm_events_processed_total Total number of events processed",
            "# TYPE lm_events_processed_total counter",
            f"lm_events_processed_total {self.events_processed}",
            "",
            "# HELP lm_alerts_generated_total Total number of alerts generated",
            "# TYPE lm_alerts_generated_total counter",
            f"lm_alerts_generated_total {self.alerts_generated}",
            "",
            "# HELP lm_detection_latency_ms Average detection latency in milliseconds",
            "# TYPE lm_detection_latency_ms gauge",
            f"lm_detection_latency_ms {summary['latency']['avg_detection_latency_ms']}",
            "",
            "# HELP lm_graph_nodes Current number of nodes in lateral movement graph",
            "# TYPE lm_graph_nodes gauge",
            f"lm_graph_nodes {summary['graph']['current_nodes']}",
            "",
            "# HELP lm_graph_edges Current number of edges in lateral movement graph",
            "# TYPE lm_graph_edges gauge",
            f"lm_graph_edges {summary['graph']['current_edges']}"
        ]
        
        return "\n".join(lines)
    
    def reset(self):
        """Reset all metrics (for testing)."""
        with self.lock:
            self.events_processed = 0
            self.alerts_generated = 0
            self.rules_executed.clear()
            self.detection_latencies.clear()
            self.event_processing_times.clear()
            self.graph_node_counts.clear()
            self.graph_edge_counts.clear()
            self.alerts_by_rule.clear()
            self.alerts_by_severity.clear()
            self.hourly_events.clear()
            self.hourly_alerts.clear()
            self.start_time = datetime.utcnow()

# Global metrics instance
metrics_collector = MetricsCollector()
