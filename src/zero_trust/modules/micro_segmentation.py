"""
Micro-Segmentation Module
Implements network segmentation and isolation policies
"""
from typing import Dict, List, Set, Optional
import networkx as nx
from datetime import datetime
from ..core.models import NetworkSegment, Resource, TrafficFlow, ResourceType


class MicroSegmentationEngine:
    """
    Manages network micro-segmentation
    Implements fine-grained network isolation and access control
    """

    def __init__(self):
        self.segments: Dict[str, NetworkSegment] = {}
        self.segment_graph = nx.DiGraph()  # Directed graph of allowed segment communications
        self.traffic_flows: List[TrafficFlow] = []

    def create_segment(
        self,
        name: str,
        trust_zone: str = "default",
        security_policies: List[str] = None
    ) -> NetworkSegment:
        """Create a new network segment"""
        segment = NetworkSegment(
            name=name,
            trust_zone=trust_zone,
            security_policies=security_policies or []
        )

        self.segments[segment.segment_id] = segment
        self.segment_graph.add_node(segment.segment_id, name=name, trust_zone=trust_zone)

        return segment

    def add_resource_to_segment(self, resource: Resource, segment_id: str):
        """Add a resource to a network segment"""
        if segment_id not in self.segments:
            raise ValueError(f"Segment {segment_id} does not exist")

        segment = self.segments[segment_id]
        segment.resources.append(resource)
        resource.segment_id = segment_id

    def allow_segment_communication(
        self,
        source_segment_id: str,
        destination_segment_id: str,
        bidirectional: bool = False
    ):
        """
        Allow communication between two segments

        Args:
            source_segment_id: Source segment ID
            destination_segment_id: Destination segment ID
            bidirectional: If True, allow communication in both directions
        """
        if source_segment_id not in self.segments:
            raise ValueError(f"Source segment {source_segment_id} does not exist")
        if destination_segment_id not in self.segments:
            raise ValueError(f"Destination segment {destination_segment_id} does not exist")

        source_segment = self.segments[source_segment_id]
        source_segment.allowed_segments.add(destination_segment_id)

        self.segment_graph.add_edge(source_segment_id, destination_segment_id)

        if bidirectional:
            dest_segment = self.segments[destination_segment_id]
            dest_segment.allowed_segments.add(source_segment_id)
            self.segment_graph.add_edge(destination_segment_id, source_segment_id)

    def is_communication_allowed(
        self,
        source_segment_id: str,
        destination_segment_id: str
    ) -> bool:
        """Check if communication is allowed between segments"""
        if source_segment_id == destination_segment_id:
            return True  # Intra-segment communication is always allowed

        if source_segment_id not in self.segments:
            return False
        if destination_segment_id not in self.segments:
            return False

        source_segment = self.segments[source_segment_id]
        return destination_segment_id in source_segment.allowed_segments

    def validate_traffic_flow(self, flow: TrafficFlow) -> bool:
        """
        Validate if a traffic flow is allowed based on segment policies

        Returns:
            True if traffic is allowed, False otherwise
        """
        # Check if segments exist
        if flow.source_segment not in self.segments:
            flow.allowed = False
            flow.risk_score = 1.0
            return False

        if flow.destination_segment not in self.segments:
            flow.allowed = False
            flow.risk_score = 1.0
            return False

        # Check if communication is allowed
        allowed = self.is_communication_allowed(
            flow.source_segment,
            flow.destination_segment
        )

        flow.allowed = allowed
        flow.risk_score = 0.0 if allowed else 0.8

        # Additional risk scoring for allowed traffic
        if allowed:
            # Check for unusual ports
            if flow.port not in [80, 443, 22, 3306, 5432, 27017]:
                flow.risk_score += 0.1

            # Check for high data transfer
            if flow.bytes_transferred > 1000000000:  # > 1GB
                flow.risk_score += 0.1

        self.traffic_flows.append(flow)
        return allowed

    def get_segment_isolation_score(self, segment_id: str) -> float:
        """
        Calculate isolation score for a segment

        Higher score = more isolated/secure
        Lower score = more connected/exposed
        """
        if segment_id not in self.segments:
            return 0.0

        segment = self.segments[segment_id]
        total_segments = len(self.segments)

        if total_segments <= 1:
            return 1.0

        # Calculate based on number of allowed connections
        connections = len(segment.allowed_segments)
        max_possible_connections = total_segments - 1

        # Inverse relationship: fewer connections = higher isolation
        isolation_score = 1.0 - (connections / max_possible_connections)

        return isolation_score

    def detect_lateral_movement(self) -> List[Dict]:
        """
        Detect potential lateral movement patterns in traffic flows

        Returns:
            List of suspicious traffic patterns
        """
        suspicious_patterns = []

        # Group flows by source IP
        source_connections: Dict[str, List[TrafficFlow]] = {}
        for flow in self.traffic_flows:
            if flow.source_ip not in source_connections:
                source_connections[flow.source_ip] = []
            source_connections[flow.source_ip].append(flow)

        # Check for sources connecting to multiple segments
        for source_ip, flows in source_connections.items():
            unique_segments = set(flow.destination_segment for flow in flows)

            if len(unique_segments) > 3:  # Connecting to more than 3 segments
                suspicious_patterns.append({
                    "type": "potential_lateral_movement",
                    "source_ip": source_ip,
                    "segments_accessed": len(unique_segments),
                    "risk_score": min(len(unique_segments) / 10.0, 1.0),
                    "flows": len(flows)
                })

        # Check for failed access attempts followed by successful ones
        for source_ip, flows in source_connections.items():
            failed_flows = [f for f in flows if not f.allowed]
            successful_flows = [f for f in flows if f.allowed]

            if len(failed_flows) > 5 and len(successful_flows) > 0:
                suspicious_patterns.append({
                    "type": "reconnaissance_followed_by_access",
                    "source_ip": source_ip,
                    "failed_attempts": len(failed_flows),
                    "successful_attempts": len(successful_flows),
                    "risk_score": 0.8
                })

        return suspicious_patterns

    def get_segment_map(self) -> Dict:
        """
        Get a map of all segments and their relationships

        Returns:
            Dictionary containing segment information and connections
        """
        segment_map = {
            "segments": {},
            "connections": []
        }

        for seg_id, segment in self.segments.items():
            segment_map["segments"][seg_id] = {
                "name": segment.name,
                "trust_zone": segment.trust_zone,
                "resource_count": len(segment.resources),
                "isolation_score": self.get_segment_isolation_score(seg_id),
                "allowed_connections": len(segment.allowed_segments)
            }

        for edge in self.segment_graph.edges():
            segment_map["connections"].append({
                "source": edge[0],
                "destination": edge[1]
            })

        return segment_map

    def create_default_segmentation(self) -> Dict[str, NetworkSegment]:
        """
        Create a default micro-segmentation architecture

        Creates common segments for a typical enterprise environment
        """
        segments = {}

        # DMZ segment for external-facing services
        segments["dmz"] = self.create_segment(
            name="DMZ",
            trust_zone="low_trust",
            security_policies=["strict_egress", "web_traffic_only"]
        )

        # Web tier
        segments["web"] = self.create_segment(
            name="Web Tier",
            trust_zone="medium_trust",
            security_policies=["http_https_only", "rate_limiting"]
        )

        # Application tier
        segments["app"] = self.create_segment(
            name="Application Tier",
            trust_zone="high_trust",
            security_policies=["authenticated_access", "encryption_required"]
        )

        # Database tier
        segments["db"] = self.create_segment(
            name="Database Tier",
            trust_zone="high_trust",
            security_policies=["db_traffic_only", "encryption_at_rest", "strict_access"]
        )

        # Management segment
        segments["mgmt"] = self.create_segment(
            name="Management",
            trust_zone="high_trust",
            security_policies=["mfa_required", "privileged_access"]
        )

        # Set up allowed communications
        # DMZ can talk to Web
        self.allow_segment_communication(
            segments["dmz"].segment_id,
            segments["web"].segment_id
        )

        # Web can talk to App (bidirectional)
        self.allow_segment_communication(
            segments["web"].segment_id,
            segments["app"].segment_id,
            bidirectional=True
        )

        # App can talk to DB
        self.allow_segment_communication(
            segments["app"].segment_id,
            segments["db"].segment_id
        )

        # Management can access all segments
        for key, segment in segments.items():
            if key != "mgmt":
                self.allow_segment_communication(
                    segments["mgmt"].segment_id,
                    segment.segment_id,
                    bidirectional=True
                )

        return segments

    def get_traffic_statistics(self) -> Dict:
        """Get statistics about traffic flows"""
        total_flows = len(self.traffic_flows)

        if total_flows == 0:
            return {
                "total_flows": 0,
                "allowed_flows": 0,
                "blocked_flows": 0,
                "average_risk_score": 0.0,
                "unique_sources": 0,
                "unique_destinations": 0
            }

        allowed = sum(1 for f in self.traffic_flows if f.allowed)
        blocked = total_flows - allowed
        avg_risk = sum(f.risk_score for f in self.traffic_flows) / total_flows

        unique_sources = len(set(f.source_ip for f in self.traffic_flows))
        unique_destinations = len(set(f.destination_ip for f in self.traffic_flows))

        return {
            "total_flows": total_flows,
            "allowed_flows": allowed,
            "blocked_flows": blocked,
            "average_risk_score": avg_risk,
            "unique_sources": unique_sources,
            "unique_destinations": unique_destinations,
            "allow_rate": allowed / total_flows if total_flows > 0 else 0
        }
