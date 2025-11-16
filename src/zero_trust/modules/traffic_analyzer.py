"""
Network Traffic Analysis Module
Implements traffic monitoring, anomaly detection, and threat analysis
"""
from typing import Dict, List, Optional, Tuple
from datetime import datetime, timedelta
from collections import defaultdict
import statistics
from ..core.models import TrafficFlow, AccessLog


class TrafficAnalyzer:
    """
    Analyzes network traffic for security threats and anomalies
    Implements behavioral analysis and threat detection
    """

    def __init__(self):
        self.traffic_flows: List[TrafficFlow] = []
        self.baseline_profiles: Dict[str, Dict] = {}
        self.anomalies: List[Dict] = []
        self.threat_indicators: List[Dict] = []

    def analyze_flow(self, flow: TrafficFlow) -> Dict:
        """
        Analyze a single traffic flow for threats and anomalies

        Returns:
            Analysis result with risk assessment
        """
        analysis = {
            "flow_id": flow.flow_id,
            "timestamp": datetime.now(),
            "risk_score": flow.risk_score,
            "threats_detected": [],
            "anomalies_detected": [],
            "recommendations": []
        }

        # Check for suspicious ports
        suspicious_ports = [1337, 31337, 4444, 5555, 6666, 12345]
        if flow.port in suspicious_ports:
            analysis["threats_detected"].append({
                "type": "suspicious_port",
                "description": f"Traffic on commonly exploited port {flow.port}",
                "severity": "high"
            })
            flow.risk_score += 0.3

        # Check for large data transfers
        if flow.bytes_transferred > 10000000000:  # > 10GB
            analysis["anomalies_detected"].append({
                "type": "large_data_transfer",
                "description": f"Unusually large data transfer: {flow.bytes_transferred} bytes",
                "severity": "medium"
            })
            flow.risk_score += 0.2

        # Check for denied flows
        if not flow.allowed:
            analysis["threats_detected"].append({
                "type": "blocked_traffic",
                "description": "Traffic blocked by segmentation policy",
                "severity": "medium"
            })

        # Check protocol-port mismatches
        if flow.protocol == "TCP":
            if flow.port == 53:  # DNS should be UDP
                analysis["anomalies_detected"].append({
                    "type": "protocol_mismatch",
                    "description": "DNS traffic over TCP (potential data exfiltration)",
                    "severity": "high"
                })
                flow.risk_score += 0.4

        # Store the flow
        self.traffic_flows.append(flow)

        # Update risk score
        analysis["risk_score"] = min(flow.risk_score, 1.0)

        # Generate recommendations
        if analysis["threats_detected"] or analysis["anomalies_detected"]:
            analysis["recommendations"].append("Investigate this traffic flow")
            if flow.risk_score > 0.7:
                analysis["recommendations"].append("Consider blocking source IP")

        return analysis

    def detect_anomalies(self, source_ip: str, time_window_minutes: int = 60) -> List[Dict]:
        """
        Detect anomalous behavior for a specific source IP

        Returns:
            List of detected anomalies
        """
        anomalies = []
        cutoff_time = datetime.now() - timedelta(minutes=time_window_minutes)

        # Get recent flows from this source
        recent_flows = [
            f for f in self.traffic_flows
            if f.source_ip == source_ip and f.timestamp >= cutoff_time
        ]

        if not recent_flows:
            return anomalies

        # Check for port scanning
        unique_ports = set(f.port for f in recent_flows)
        if len(unique_ports) > 20:
            anomalies.append({
                "type": "port_scanning",
                "source_ip": source_ip,
                "unique_ports_accessed": len(unique_ports),
                "time_window_minutes": time_window_minutes,
                "severity": "high",
                "risk_score": 0.8
            })

        # Check for rapid connection attempts
        if len(recent_flows) > 100:
            anomalies.append({
                "type": "excessive_connections",
                "source_ip": source_ip,
                "connection_count": len(recent_flows),
                "time_window_minutes": time_window_minutes,
                "severity": "medium",
                "risk_score": 0.6
            })

        # Check for access to multiple segments
        unique_segments = set(f.destination_segment for f in recent_flows)
        if len(unique_segments) > 5:
            anomalies.append({
                "type": "lateral_movement",
                "source_ip": source_ip,
                "segments_accessed": len(unique_segments),
                "time_window_minutes": time_window_minutes,
                "severity": "high",
                "risk_score": 0.9
            })

        # Check for high failure rate
        failed_flows = [f for f in recent_flows if not f.allowed]
        if len(failed_flows) > len(recent_flows) * 0.5:
            anomalies.append({
                "type": "high_failure_rate",
                "source_ip": source_ip,
                "failure_rate": len(failed_flows) / len(recent_flows),
                "time_window_minutes": time_window_minutes,
                "severity": "medium",
                "risk_score": 0.5
            })

        # Check for unusual traffic volume
        total_bytes = sum(f.bytes_transferred for f in recent_flows)
        if total_bytes > 50000000000:  # > 50GB
            anomalies.append({
                "type": "unusual_data_volume",
                "source_ip": source_ip,
                "total_bytes": total_bytes,
                "time_window_minutes": time_window_minutes,
                "severity": "high",
                "risk_score": 0.7
            })

        # Store detected anomalies
        self.anomalies.extend(anomalies)

        return anomalies

    def build_baseline_profile(
        self,
        source_ip: str,
        time_window_hours: int = 24
    ) -> Dict:
        """
        Build a baseline traffic profile for a source IP

        This creates a normal behavior profile used for anomaly detection
        """
        cutoff_time = datetime.now() - timedelta(hours=time_window_hours)

        flows = [
            f for f in self.traffic_flows
            if f.source_ip == source_ip and f.timestamp >= cutoff_time
        ]

        if not flows:
            return {
                "source_ip": source_ip,
                "profile_created": datetime.now(),
                "insufficient_data": True
            }

        # Calculate baseline metrics
        ports_used = [f.port for f in flows]
        bytes_transferred = [f.bytes_transferred for f in flows]
        destinations = [f.destination_ip for f in flows]

        profile = {
            "source_ip": source_ip,
            "profile_created": datetime.now(),
            "time_window_hours": time_window_hours,
            "total_flows": len(flows),
            "unique_destinations": len(set(destinations)),
            "unique_ports": len(set(ports_used)),
            "common_ports": self._get_most_common(ports_used, 5),
            "average_bytes": statistics.mean(bytes_transferred) if bytes_transferred else 0,
            "median_bytes": statistics.median(bytes_transferred) if bytes_transferred else 0,
            "flows_per_hour": len(flows) / time_window_hours,
            "protocols_used": list(set(f.protocol for f in flows))
        }

        self.baseline_profiles[source_ip] = profile
        return profile

    def compare_to_baseline(
        self,
        source_ip: str,
        time_window_minutes: int = 60
    ) -> Dict:
        """
        Compare recent activity to baseline profile

        Returns:
            Comparison result with deviations
        """
        if source_ip not in self.baseline_profiles:
            return {
                "source_ip": source_ip,
                "baseline_exists": False,
                "message": "No baseline profile exists for this IP"
            }

        baseline = self.baseline_profiles[source_ip]
        cutoff_time = datetime.now() - timedelta(minutes=time_window_minutes)

        recent_flows = [
            f for f in self.traffic_flows
            if f.source_ip == source_ip and f.timestamp >= cutoff_time
        ]

        if not recent_flows:
            return {
                "source_ip": source_ip,
                "baseline_exists": True,
                "insufficient_recent_data": True
            }

        # Calculate current metrics
        current_unique_destinations = len(set(f.destination_ip for f in recent_flows))
        current_unique_ports = len(set(f.port for f in recent_flows))
        current_avg_bytes = statistics.mean(
            [f.bytes_transferred for f in recent_flows]
        ) if recent_flows else 0
        current_flows_per_hour = len(recent_flows) / (time_window_minutes / 60)

        # Calculate deviations
        deviations = []

        if current_unique_destinations > baseline["unique_destinations"] * 2:
            deviations.append({
                "metric": "unique_destinations",
                "baseline": baseline["unique_destinations"],
                "current": current_unique_destinations,
                "severity": "medium"
            })

        if current_unique_ports > baseline["unique_ports"] * 3:
            deviations.append({
                "metric": "unique_ports",
                "baseline": baseline["unique_ports"],
                "current": current_unique_ports,
                "severity": "high"
            })

        if current_avg_bytes > baseline["average_bytes"] * 10:
            deviations.append({
                "metric": "average_bytes",
                "baseline": baseline["average_bytes"],
                "current": current_avg_bytes,
                "severity": "high"
            })

        if current_flows_per_hour > baseline["flows_per_hour"] * 5:
            deviations.append({
                "metric": "flows_per_hour",
                "baseline": baseline["flows_per_hour"],
                "current": current_flows_per_hour,
                "severity": "medium"
            })

        return {
            "source_ip": source_ip,
            "baseline_exists": True,
            "deviations": deviations,
            "is_anomalous": len(deviations) > 0,
            "risk_score": min(len(deviations) * 0.2, 1.0)
        }

    def _get_most_common(self, items: List, n: int) -> List:
        """Get n most common items from a list"""
        from collections import Counter
        counter = Counter(items)
        return [item for item, count in counter.most_common(n)]

    def detect_data_exfiltration(self) -> List[Dict]:
        """
        Detect potential data exfiltration attempts

        Returns:
            List of potential exfiltration indicators
        """
        exfiltration_indicators = []

        # Group flows by source IP
        flows_by_source: Dict[str, List[TrafficFlow]] = defaultdict(list)
        for flow in self.traffic_flows:
            flows_by_source[flow.source_ip].append(flow)

        for source_ip, flows in flows_by_source.items():
            # Check for large outbound transfers
            outbound_bytes = sum(f.bytes_transferred for f in flows)
            if outbound_bytes > 100000000000:  # > 100GB
                exfiltration_indicators.append({
                    "type": "large_outbound_transfer",
                    "source_ip": source_ip,
                    "total_bytes": outbound_bytes,
                    "flow_count": len(flows),
                    "severity": "critical",
                    "risk_score": 0.9
                })

            # Check for unusual time of access
            off_hours_flows = [
                f for f in flows
                if f.timestamp.hour < 6 or f.timestamp.hour > 22
            ]
            if len(off_hours_flows) > len(flows) * 0.7:
                exfiltration_indicators.append({
                    "type": "off_hours_activity",
                    "source_ip": source_ip,
                    "off_hours_percentage": len(off_hours_flows) / len(flows),
                    "severity": "high",
                    "risk_score": 0.7
                })

            # Check for connections to many external IPs
            unique_destinations = set(f.destination_ip for f in flows)
            if len(unique_destinations) > 50:
                exfiltration_indicators.append({
                    "type": "many_external_connections",
                    "source_ip": source_ip,
                    "unique_destinations": len(unique_destinations),
                    "severity": "high",
                    "risk_score": 0.75
                })

        self.threat_indicators.extend(exfiltration_indicators)
        return exfiltration_indicators

    def get_traffic_summary(self) -> Dict:
        """Get summary statistics of all traffic"""
        total_flows = len(self.traffic_flows)

        if total_flows == 0:
            return {
                "total_flows": 0,
                "total_bytes": 0,
                "unique_sources": 0,
                "unique_destinations": 0,
                "anomalies_detected": 0,
                "threats_detected": 0
            }

        return {
            "total_flows": total_flows,
            "total_bytes": sum(f.bytes_transferred for f in self.traffic_flows),
            "unique_sources": len(set(f.source_ip for f in self.traffic_flows)),
            "unique_destinations": len(set(f.destination_ip for f in self.traffic_flows)),
            "allowed_flows": sum(1 for f in self.traffic_flows if f.allowed),
            "blocked_flows": sum(1 for f in self.traffic_flows if not f.allowed),
            "average_risk_score": statistics.mean(
                [f.risk_score for f in self.traffic_flows]
            ),
            "anomalies_detected": len(self.anomalies),
            "threats_detected": len(self.threat_indicators)
        }
