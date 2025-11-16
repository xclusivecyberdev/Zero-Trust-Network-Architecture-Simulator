"""
Policy Engine for Zero Trust Architecture
Implements policy evaluation, least privilege access control, and decision making
"""
from typing import Dict, List, Optional, Callable
from datetime import datetime
import json
from .models import (
    AccessRequest, AccessDecision, AccessLog, User, Device, Resource,
    TrustLevel, UserRole, DevicePosture
)


class Policy:
    """Represents a security policy"""

    def __init__(
        self,
        policy_id: str,
        name: str,
        description: str,
        priority: int = 100,
        conditions: Dict = None,
        action: AccessDecision = AccessDecision.DENY
    ):
        self.policy_id = policy_id
        self.name = name
        self.description = description
        self.priority = priority  # Lower number = higher priority
        self.conditions = conditions or {}
        self.action = action
        self.enabled = True

    def evaluate(self, request: AccessRequest, context: Dict) -> bool:
        """Evaluate if this policy matches the request"""
        for condition_key, condition_value in self.conditions.items():
            if not self._check_condition(condition_key, condition_value, request, context):
                return False
        return True

    def _check_condition(
        self,
        key: str,
        expected_value,
        request: AccessRequest,
        context: Dict
    ) -> bool:
        """Check a single condition"""
        actual_value = self._get_value_from_request(key, request, context)

        if isinstance(expected_value, list):
            return actual_value in expected_value
        elif isinstance(expected_value, dict):
            operator = expected_value.get("operator", "eq")
            value = expected_value.get("value")

            if operator == "eq":
                return actual_value == value
            elif operator == "ne":
                return actual_value != value
            elif operator == "gt":
                return actual_value > value
            elif operator == "lt":
                return actual_value < value
            elif operator == "gte":
                return actual_value >= value
            elif operator == "lte":
                return actual_value <= value
            elif operator == "in":
                return actual_value in value
            elif operator == "contains":
                return value in actual_value

        return actual_value == expected_value

    def _get_value_from_request(
        self,
        key: str,
        request: AccessRequest,
        context: Dict
    ):
        """Extract value from request based on key path"""
        if key.startswith("user."):
            attr = key.split(".", 1)[1]
            return getattr(request.user, attr, None)
        elif key.startswith("device."):
            attr = key.split(".", 1)[1]
            return getattr(request.device, attr, None)
        elif key.startswith("resource."):
            attr = key.split(".", 1)[1]
            return getattr(request.resource, attr, None)
        elif key.startswith("context."):
            attr = key.split(".", 1)[1]
            return context.get(attr)
        else:
            return context.get(key)


class PolicyEngine:
    """
    Core policy engine for Zero Trust access control
    Implements least privilege and attribute-based access control (ABAC)
    """

    def __init__(self):
        self.policies: Dict[str, Policy] = {}
        self.access_logs: List[AccessLog] = []
        self.default_decision = AccessDecision.DENY

    def add_policy(self, policy: Policy):
        """Add a policy to the engine"""
        self.policies[policy.policy_id] = policy

    def remove_policy(self, policy_id: str):
        """Remove a policy from the engine"""
        if policy_id in self.policies:
            del self.policies[policy_id]

    def evaluate_access(
        self,
        request: AccessRequest,
        identity_trust_score: float,
        context: Dict = None
    ) -> AccessLog:
        """
        Evaluate an access request against all policies

        Args:
            request: The access request to evaluate
            identity_trust_score: Trust score from identity verification
            context: Additional context for evaluation

        Returns:
            AccessLog with the decision and reasoning
        """
        context = context or {}
        context['identity_trust_score'] = identity_trust_score
        context['timestamp'] = datetime.now()

        # Calculate risk score
        risk_score = self._calculate_risk_score(request, identity_trust_score, context)
        context['risk_score'] = risk_score

        # Get all matching policies sorted by priority
        matching_policies = self._get_matching_policies(request, context)

        if not matching_policies:
            # No matching policy - use default deny
            return AccessLog(
                request=request,
                decision=self.default_decision,
                reason="No matching policy found - default deny",
                timestamp=datetime.now(),
                risk_score=risk_score
            )

        # Use the highest priority matching policy
        matched_policy = matching_policies[0]
        decision = matched_policy.action

        # Apply adaptive access control based on risk
        if decision == AccessDecision.ALLOW:
            if risk_score > 0.7:
                decision = AccessDecision.CHALLENGE
                reason = f"Policy '{matched_policy.name}' matched, but high risk score requires additional verification"
            elif risk_score > 0.5:
                decision = AccessDecision.CHALLENGE
                reason = f"Policy '{matched_policy.name}' matched, but moderate risk requires step-up authentication"
            else:
                reason = f"Policy '{matched_policy.name}' matched - access granted"
        else:
            reason = f"Policy '{matched_policy.name}' matched - access denied"

        access_log = AccessLog(
            request=request,
            decision=decision,
            reason=reason,
            timestamp=datetime.now(),
            policy_matched=matched_policy.policy_id,
            risk_score=risk_score
        )

        self.access_logs.append(access_log)
        return access_log

    def _get_matching_policies(
        self,
        request: AccessRequest,
        context: Dict
    ) -> List[Policy]:
        """Get all policies that match the request, sorted by priority"""
        matching = []

        for policy in self.policies.values():
            if not policy.enabled:
                continue

            if policy.evaluate(request, context):
                matching.append(policy)

        # Sort by priority (lower number = higher priority)
        matching.sort(key=lambda p: p.priority)
        return matching

    def _calculate_risk_score(
        self,
        request: AccessRequest,
        identity_trust_score: float,
        context: Dict
    ) -> float:
        """
        Calculate risk score for an access request

        Risk factors:
        - Identity trust score
        - Device posture
        - Resource sensitivity
        - Time of access
        - Location
        - Behavioral anomalies
        """
        risk_factors = []

        # Identity risk
        identity_risk = 1.0 - identity_trust_score
        risk_factors.append(identity_risk * 0.3)

        # Device risk
        device_trust = request.device.calculate_trust_score()
        device_risk = 1.0 - device_trust
        risk_factors.append(device_risk * 0.25)

        # Resource sensitivity risk
        resource_sensitivity = request.resource.sensitivity_level / 5.0
        risk_factors.append(resource_sensitivity * 0.2)

        # Time-based risk (accessing high-value resources outside business hours)
        hour = datetime.now().hour
        if hour < 6 or hour > 20:
            time_risk = 0.3 if request.resource.sensitivity_level >= 3 else 0.1
        else:
            time_risk = 0.0
        risk_factors.append(time_risk * 0.15)

        # Behavioral risk
        if context.get('anomalous_behavior', False):
            risk_factors.append(0.5 * 0.1)

        total_risk = sum(risk_factors)
        return min(total_risk, 1.0)

    def create_least_privilege_policy(
        self,
        policy_id: str,
        name: str,
        user_role: UserRole,
        resource_type: str,
        allowed_actions: List[str],
        min_trust_level: TrustLevel = TrustLevel.MEDIUM,
        require_compliant_device: bool = True
    ) -> Policy:
        """
        Create a least privilege policy

        This enforces the principle of least privilege by granting
        minimal necessary access based on role and trust
        """
        conditions = {
            "user.role": user_role.value,
            "resource.resource_type": resource_type,
            "context.requested_action": allowed_actions,
        }

        if require_compliant_device:
            conditions["device.posture"] = DevicePosture.COMPLIANT.value

        conditions["context.identity_trust_score"] = {
            "operator": "gte",
            "value": self._trust_level_to_score(min_trust_level)
        }

        policy = Policy(
            policy_id=policy_id,
            name=name,
            description=f"Least privilege policy for {user_role.value} accessing {resource_type}",
            conditions=conditions,
            action=AccessDecision.ALLOW
        )

        self.add_policy(policy)
        return policy

    def _trust_level_to_score(self, trust_level: TrustLevel) -> float:
        """Convert trust level to numeric score"""
        mapping = {
            TrustLevel.UNKNOWN: 0.0,
            TrustLevel.LOW: 0.2,
            TrustLevel.MEDIUM: 0.4,
            TrustLevel.HIGH: 0.6,
            TrustLevel.VERIFIED: 0.8
        }
        return mapping.get(trust_level, 0.0)

    def get_access_logs(
        self,
        user_id: Optional[str] = None,
        resource_id: Optional[str] = None,
        decision: Optional[AccessDecision] = None,
        limit: int = 100
    ) -> List[AccessLog]:
        """Get access logs with optional filtering"""
        logs = self.access_logs

        if user_id:
            logs = [log for log in logs if log.request.user.user_id == user_id]

        if resource_id:
            logs = [log for log in logs if log.request.resource.resource_id == resource_id]

        if decision:
            logs = [log for log in logs if log.decision == decision]

        return logs[-limit:]

    def get_access_stats(self) -> Dict:
        """Get statistics about access decisions"""
        total = len(self.access_logs)
        if total == 0:
            return {
                "total_requests": 0,
                "allowed": 0,
                "denied": 0,
                "challenged": 0,
                "average_risk_score": 0.0
            }

        allowed = sum(1 for log in self.access_logs if log.decision == AccessDecision.ALLOW)
        denied = sum(1 for log in self.access_logs if log.decision == AccessDecision.DENY)
        challenged = sum(1 for log in self.access_logs if log.decision == AccessDecision.CHALLENGE)
        avg_risk = sum(log.risk_score for log in self.access_logs) / total

        return {
            "total_requests": total,
            "allowed": allowed,
            "denied": denied,
            "challenged": challenged,
            "average_risk_score": avg_risk,
            "allow_rate": allowed / total if total > 0 else 0,
            "deny_rate": denied / total if total > 0 else 0
        }
