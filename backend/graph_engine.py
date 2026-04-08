import logging
from datetime import datetime, timedelta
from typing import List, Dict, Any

logger = logging.getLogger("GraphEngine")

class LateralGraph:
    def __init__(self):
        import networkx as nx   # lazy import — stays off the startup path
        self.graph = nx.MultiDiGraph() # MultiDiGraph to allow multiple events between same nodes
        self.window_minutes = 15

    def add_event(self, source_host: str, target_host: str, user: str, timestamp: datetime, event_id: str):
        """
        Adds a directed edge: Source -> Target.
        Attributes: User, Timestamp, EventID.
        """
        self.graph.add_edge(
            source_host, 
            target_host, 
            user=user, 
            timestamp=timestamp, 
            event_id=event_id,
            weight=1 # Abstract weight
        )
        logger.debug(f"Graph Edge Added: {user} from {source_host} -> {target_host} at {timestamp}")

    def prune_old_events(self):
        """Removes edges older than the time window."""
        cutoff_time = datetime.utcnow() - timedelta(minutes=self.window_minutes)
        edges_to_remove = []
        
        for u, v, key, data in self.graph.edges(keys=True, data=True):
            if data['timestamp'] < cutoff_time:
                edges_to_remove.append((u, v, key))
                
        if edges_to_remove:
            self.graph.remove_edges_from(edges_to_remove)
            logger.debug(f"Pruned {len(edges_to_remove)} old events.")

    def find_paths(self, start_node: str, end_node: str, user: str = None) -> List[List[str]]:
        """
        Finds all paths from start to end.
        Optionally filters by user to ensure it's the same actor.
        """
        if start_node not in self.graph or end_node not in self.graph:
            return []
            
        try:
            # Simple path finding first (topology only)
            all_paths = list(nx.all_simple_paths(self.graph, source=start_node, target=end_node, cutoff=4))
            
            valid_paths = []
            for path in all_paths:
                # Check if this path makes sense legally (time wise, user wise)
                if self._validate_path(path, user):
                    valid_paths.append(path)
            return valid_paths
        except Exception as e:
            logger.error(f"Error finding paths: {e}")
            return []

    def _validate_path(self, path: List[str], target_user: str) -> bool:
        """
        Validates that a path (A -> B -> C) essentially happened in order 
        and ideally by the same user.
        """
        # path is list of nodes [A, B, C]
        # We need to find edges A->B and B->C that satisfy constraints.
        
        current_time = datetime.min
        
        for i in range(len(path) - 1):
            u, v = path[i], path[i+1]
            
            # Get all edges between u and v
            edges = self.graph.get_edge_data(u, v)
            if not edges: 
                return False
            
            # Find closest valid edge (after current_time, match user)
            found_valid_edge = False
            for key, data in edges.items():
                if target_user and data['user'] != target_user:
                    continue
                if data['timestamp'] >= current_time:
                    current_time = data['timestamp']
                    found_valid_edge = True
                    break
            
            if not found_valid_edge:
                return False
                
        return True

    def get_stats(self):
        return {
            "nodes": self.graph.number_of_nodes(),
            "edges": self.graph.number_of_edges()
        }
