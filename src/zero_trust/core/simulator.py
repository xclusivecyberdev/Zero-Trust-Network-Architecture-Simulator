"""
Main Zero Trust Network Architecture Simulator
Orchestrates all components and provides simulation capabilities
"""
from typing import Dict, List, Optional
from datetime import datetime
import random
from .models import (
    User, Device, Resource, AccessRequest, NetworkSegment,
    TrafficFlow, UserRole, ResourceType, DevicePosture, TrustLevel
)
from .identity import IdentityProvider
from .policy_engine import PolicyEngine, Policy
from ..modules.micro_segmentation import MicroSegmentationEngine
from ..modules.device_trust import DeviceTrustAssessor
from ..modules.traffic_analyzer import TrafficAnalyzer


class ZeroTrustSimulator:
    """
    Main simulator class that orchestrates all Zero Trust components
    """

    def __init__(self):
        # Initialize all components
        self.identity_provider = IdentityProvider()
        self.policy_engine = PolicyEngine()
        self.segmentation_engine = MicroSegmentationEngine()
        self.device_assessor = DeviceTrustAssessor()
        self.traffic_analyzer = TrafficAnalyzer()

        # Storage
        self.users: Dict[str, User] = {}
        self.devices: Dict[str, Device] = {}
        self.resources: Dict[str, Resource] = {}
        self.segments: Dict[str, NetworkSegment] = {}

        # Simulation state
        self.simulation_running = False
        self.simulation_start_time: Optional[datetime] = None
        self.access_requests_processed = 0

    def initialize_environment(self, scenario: str = "default") -> Dict:
        """
        Initialize the simulation environment with default or custom scenario

        Args:
            scenario: Scenario name ("default", "enterprise", "minimal")

        Returns:
            Initialization summary
        """
        summary = {
            "scenario": scenario,
            "users_created": 0,
            "devices_created": 0,
            "resources_created": 0,
            "segments_created": 0,
            "policies_created": 0
        }

        if scenario == "default" or scenario == "enterprise":
            # Create network segments
            self.segments = self.segmentation_engine.create_default_segmentation()
            summary["segments_created"] = len(self.segments)

            # Create users with different roles
            users_to_create = [
                ("alice", UserRole.ADMIN, "IT", True),
                ("bob", UserRole.DEVELOPER, "Engineering", True),
                ("charlie", UserRole.USER, "Sales", False),
                ("diana", UserRole.SECURITY_OFFICER, "Security", True),
                ("eve", UserRole.USER, "Marketing", False),
            ]

            for username, role, dept, mfa in users_to_create:
                user = self.identity_provider.register_user(
                    username=username,
                    role=role,
                    department=dept,
                    mfa_enabled=mfa
                )
                self.users[user.user_id] = user
                summary["users_created"] += 1

            # Create devices
            device_configs = [
                ("laptop", "Windows 11", DevicePosture.COMPLIANT, True, True, True),
                ("laptop", "macOS 14", DevicePosture.COMPLIANT, True, True, True),
                ("laptop", "Ubuntu 22.04", DevicePosture.NON_COMPLIANT, False, True, True),
                ("mobile", "iOS 17", DevicePosture.COMPLIANT, True, True, True),
                ("laptop", "Windows 10", DevicePosture.NON_COMPLIANT, True, False, False),
            ]

            for dev_type, os_ver, posture, patches, av, enc in device_configs:
                device = Device(
                    device_type=dev_type,
                    os_version=os_ver,
                    posture=posture,
                    patches_up_to_date=patches,
                    antivirus_active=av,
                    encryption_enabled=enc
                )
                device = self.identity_provider.register_device(device)
                device = self.device_assessor.register_device(device)
                self.devices[device.device_id] = device
                summary["devices_created"] += 1

            # Create resources
            resources_to_create = [
                ("Customer Database", ResourceType.DATABASE, 5, "db"),
                ("API Gateway", ResourceType.API, 3, "app"),
                ("Web Portal", ResourceType.APPLICATION, 2, "web"),
                ("File Server", ResourceType.FILE_SERVER, 4, "app"),
                ("Payment Service", ResourceType.MICROSERVICE, 5, "app"),
                ("Admin Panel", ResourceType.APPLICATION, 5, "mgmt"),
            ]

            for name, res_type, sensitivity, segment_key in resources_to_create:
                resource = Resource(
                    name=name,
                    resource_type=res_type,
                    sensitivity_level=sensitivity
                )

                # Add resource to segment
                if segment_key in self.segments:
                    segment = self.segments[segment_key]
                    self.segmentation_engine.add_resource_to_segment(
                        resource,
                        segment.segment_id
                    )

                self.resources[resource.resource_id] = resource
                summary["resources_created"] += 1

            # Create default policies
            self._create_default_policies()
            summary["policies_created"] = len(self.policy_engine.policies)

        elif scenario == "minimal":
            # Minimal setup for testing
            segment = self.segmentation_engine.create_segment("test_segment")
            self.segments["test"] = segment
            summary["segments_created"] = 1

            user = self.identity_provider.register_user("test_user")
            self.users[user.user_id] = user
            summary["users_created"] = 1

            device = Device(
                device_type="laptop",
                os_version="Linux",
                posture=DevicePosture.COMPLIANT
            )
            device = self.identity_provider.register_device(device)
            self.devices[device.device_id] = device
            summary["devices_created"] = 1

        return summary

    def _create_default_policies(self):
        """Create default security policies"""

        # Admin access to all resources
        self.policy_engine.create_least_privilege_policy(
            policy_id="admin_full_access",
            name="Admin Full Access",
            user_role=UserRole.ADMIN,
            resource_type=ResourceType.APPLICATION.value,
            allowed_actions=["read", "write", "delete", "admin"],
            min_trust_level=TrustLevel.HIGH,
            require_compliant_device=True
        )

        # Developer access to APIs
        self.policy_engine.create_least_privilege_policy(
            policy_id="dev_api_access",
            name="Developer API Access",
            user_role=UserRole.DEVELOPER,
            resource_type=ResourceType.API.value,
            allowed_actions=["read", "write"],
            min_trust_level=TrustLevel.MEDIUM,
            require_compliant_device=True
        )

        # Regular user read-only access
        self.policy_engine.create_least_privilege_policy(
            policy_id="user_read_access",
            name="User Read Access",
            user_role=UserRole.USER,
            resource_type=ResourceType.APPLICATION.value,
            allowed_actions=["read"],
            min_trust_level=TrustLevel.MEDIUM,
            require_compliant_device=False
        )

        # Security officer access
        self.policy_engine.create_least_privilege_policy(
            policy_id="security_officer_access",
            name="Security Officer Access",
            user_role=UserRole.SECURITY_OFFICER,
            resource_type=ResourceType.APPLICATION.value,
            allowed_actions=["read", "audit", "monitor"],
            min_trust_level=TrustLevel.HIGH,
            require_compliant_device=True
        )

    def process_access_request(
        self,
        user: User,
        device: Device,
        resource: Resource,
        action: str = "read",
        context: Dict = None
    ) -> Dict:
        """
        Process an access request through the complete Zero Trust workflow

        Returns:
            Complete access decision with all evaluations
        """
        context = context or {}
        result = {
            "timestamp": datetime.now(),
            "user": user.username,
            "device": device.device_id[:8],
            "resource": resource.name,
            "action": action,
            "steps": []
        }

        # Step 1: Identity Verification
        auth_success, auth_event = self.identity_provider.authenticate(
            user=user,
            device=device,
            auth_factors=user.authentication_factors,
            context=context
        )

        result["steps"].append({
            "step": "identity_verification",
            "success": auth_success,
            "risk_indicators": auth_event.risk_indicators,
            "challenge_required": auth_event.challenge_required
        })

        if not auth_success or auth_event.challenge_required:
            result["decision"] = "DENY"
            result["reason"] = "Authentication failed or challenge required"
            return result

        # Step 2: Device Trust Assessment
        device_assessment = self.device_assessor.assess_device(device)

        result["steps"].append({
            "step": "device_trust_assessment",
            "posture": device.posture.value,
            "trust_score": device_assessment["trust_score"],
            "compliance_issues": device_assessment["compliance_issues"]
        })

        # Step 3: Calculate Identity Trust Score
        identity_trust_score = self.identity_provider.calculate_identity_trust_score(
            user, device
        )

        result["steps"].append({
            "step": "identity_trust_calculation",
            "trust_score": identity_trust_score,
            "trust_level": self.identity_provider.get_trust_level(identity_trust_score).value
        })

        # Step 4: Create and evaluate access request
        access_request = AccessRequest(
            user=user,
            device=device,
            resource=resource,
            requested_action=action,
            context=context
        )

        # Step 5: Policy evaluation
        access_log = self.policy_engine.evaluate_access(
            request=access_request,
            identity_trust_score=identity_trust_score,
            context=context
        )

        result["steps"].append({
            "step": "policy_evaluation",
            "decision": access_log.decision.value,
            "policy_matched": access_log.policy_matched,
            "risk_score": access_log.risk_score,
            "reason": access_log.reason
        })

        # Step 6: Network segmentation check
        if resource.segment_id and device.device_id:
            # Simulate network flow
            flow = TrafficFlow(
                source_ip=f"10.0.0.{random.randint(1, 254)}",
                destination_ip=f"10.0.1.{random.randint(1, 254)}",
                source_segment=context.get("source_segment", "default"),
                destination_segment=resource.segment_id,
                protocol="TCP",
                port=443,
                bytes_transferred=random.randint(1000, 100000)
            )

            segment_allowed = self.segmentation_engine.validate_traffic_flow(flow)
            traffic_analysis = self.traffic_analyzer.analyze_flow(flow)

            result["steps"].append({
                "step": "network_segmentation",
                "allowed": segment_allowed,
                "traffic_risk_score": traffic_analysis["risk_score"],
                "threats": traffic_analysis["threats_detected"]
            })

            if not segment_allowed:
                result["decision"] = "DENY"
                result["reason"] = "Network segmentation policy violation"
                return result

        # Final decision
        result["decision"] = access_log.decision.value
        result["reason"] = access_log.reason
        result["overall_risk_score"] = access_log.risk_score

        self.access_requests_processed += 1

        return result

    def simulate_continuous_verification(
        self,
        user: User,
        device: Device,
        duration_minutes: int = 60
    ) -> List[Dict]:
        """
        Simulate continuous authentication and verification over time

        Returns:
            List of verification events
        """
        events = []

        # Initial verification
        is_valid, risk_indicators = self.identity_provider.verify_continuous_authentication(
            user, device, {}
        )

        events.append({
            "timestamp": datetime.now(),
            "type": "initial_verification",
            "valid": is_valid,
            "risk_indicators": risk_indicators
        })

        # Simulate device monitoring
        monitoring_result = self.device_assessor.continuous_monitoring(device)
        events.append({
            "timestamp": datetime.now(),
            "type": "device_monitoring",
            "status": monitoring_result["status"],
            "changes": monitoring_result["changes_detected"],
            "issues": monitoring_result["new_issues"]
        })

        return events

    def get_security_dashboard(self) -> Dict:
        """
        Get comprehensive security dashboard data

        Returns:
            Dashboard data with all security metrics
        """
        return {
            "timestamp": datetime.now(),
            "access_control": self.policy_engine.get_access_stats(),
            "network_segmentation": self.segmentation_engine.get_traffic_statistics(),
            "device_fleet": self.device_assessor.get_fleet_health_report(),
            "traffic_analysis": self.traffic_analyzer.get_traffic_summary(),
            "authentication": {
                "total_events": len(self.identity_provider.auth_events),
                "users_registered": len(self.identity_provider.users),
                "devices_registered": len(self.identity_provider.devices)
            },
            "simulation_stats": {
                "access_requests_processed": self.access_requests_processed,
                "total_users": len(self.users),
                "total_devices": len(self.devices),
                "total_resources": len(self.resources),
                "total_segments": len(self.segments)
            }
        }

    def run_scenario(self, scenario_name: str, num_requests: int = 10) -> Dict:
        """
        Run a pre-defined simulation scenario

        Args:
            scenario_name: Name of the scenario to run
            num_requests: Number of access requests to simulate

        Returns:
            Scenario execution summary
        """
        results = {
            "scenario": scenario_name,
            "requests": [],
            "summary": {}
        }

        if not self.users or not self.devices or not self.resources:
            return {
                "error": "Environment not initialized. Call initialize_environment() first."
            }

        user_list = list(self.users.values())
        device_list = list(self.devices.values())
        resource_list = list(self.resources.values())

        for i in range(num_requests):
            user = random.choice(user_list)
            device = random.choice(device_list)
            resource = random.choice(resource_list)
            action = random.choice(["read", "write", "delete"])

            result = self.process_access_request(user, device, resource, action)
            results["requests"].append(result)

        # Generate summary
        allowed = sum(1 for r in results["requests"] if r["decision"] == "ALLOW")
        denied = sum(1 for r in results["requests"] if r["decision"] == "DENY")
        challenged = sum(1 for r in results["requests"] if r["decision"] == "CHALLENGE")

        results["summary"] = {
            "total_requests": num_requests,
            "allowed": allowed,
            "denied": denied,
            "challenged": challenged,
            "allow_rate": allowed / num_requests if num_requests > 0 else 0
        }

        return results
