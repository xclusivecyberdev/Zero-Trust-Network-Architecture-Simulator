"""
Identity Verification and Management System
Implements multi-factor authentication and identity verification
"""
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Tuple
import hashlib
import secrets
from .models import User, Device, AuthenticationEvent, TrustLevel, UserRole


class IdentityProvider:
    """
    Manages user identities and authentication
    Implements continuous verification and multi-factor authentication
    """

    def __init__(self):
        self.users: Dict[str, User] = {}
        self.devices: Dict[str, Device] = {}
        self.auth_events: List[AuthenticationEvent] = []
        self.session_timeout = timedelta(minutes=30)
        self.mfa_required_for_roles = {UserRole.ADMIN, UserRole.SECURITY_OFFICER}

    def register_user(
        self,
        username: str,
        role: UserRole = UserRole.USER,
        department: str = "",
        mfa_enabled: bool = False
    ) -> User:
        """Register a new user in the system"""
        user = User(
            username=username,
            role=role,
            department=department,
            mfa_enabled=mfa_enabled,
            authentication_factors=["password"]
        )

        if mfa_enabled:
            user.authentication_factors.extend(["totp", "biometric"])

        self.users[user.user_id] = user
        return user

    def register_device(self, device: Device) -> Device:
        """Register a new device"""
        self.devices[device.device_id] = device
        return device

    def authenticate(
        self,
        user: User,
        device: Device,
        auth_factors: List[str],
        context: Dict = None
    ) -> Tuple[bool, AuthenticationEvent]:
        """
        Authenticate user with multiple factors

        Args:
            user: User attempting authentication
            device: Device being used
            auth_factors: List of authentication factors provided
            context: Additional context (location, time, etc.)

        Returns:
            Tuple of (success, authentication_event)
        """
        context = context or {}
        risk_indicators = []
        challenge_required = False

        # Check if user exists
        if user.user_id not in self.users:
            risk_indicators.append("unknown_user")

        # Check device trust
        device_trust = device.calculate_trust_score()
        if device_trust < 0.5:
            risk_indicators.append("untrusted_device")

        # Check if MFA is required
        mfa_required = user.role in self.mfa_required_for_roles or user.mfa_enabled
        if mfa_required and len(auth_factors) < 2:
            risk_indicators.append("insufficient_auth_factors")
            challenge_required = True

        # Check for anomalous behavior
        if self._detect_anomalies(user, device, context):
            risk_indicators.append("anomalous_behavior")
            challenge_required = True

        # Check time since last authentication
        if user.last_authentication:
            time_since_auth = datetime.now() - user.last_authentication
            if time_since_auth > self.session_timeout:
                risk_indicators.append("session_expired")

        # Determine authentication success
        success = len(risk_indicators) == 0 or (
            len(risk_indicators) == 1 and risk_indicators[0] == "session_expired"
        )

        if success and not challenge_required:
            user.last_authentication = datetime.now()
            user.trust_score = min(user.trust_score + 0.1, 1.0)
        else:
            user.trust_score = max(user.trust_score - 0.2, 0.0)

        # Create authentication event
        auth_event = AuthenticationEvent(
            user=user,
            device=device,
            timestamp=datetime.now(),
            auth_method="+".join(auth_factors),
            success=success and not challenge_required,
            risk_indicators=risk_indicators,
            challenge_required=challenge_required
        )

        self.auth_events.append(auth_event)
        return (success and not challenge_required, auth_event)

    def verify_continuous_authentication(
        self,
        user: User,
        device: Device,
        context: Dict = None
    ) -> Tuple[bool, List[str]]:
        """
        Continuously verify user identity during an active session

        Returns:
            Tuple of (is_valid, risk_indicators)
        """
        context = context or {}
        risk_indicators = []

        # Check session timeout
        if user.last_authentication:
            time_since_auth = datetime.now() - user.last_authentication
            if time_since_auth > self.session_timeout:
                risk_indicators.append("session_timeout")

        # Check device posture changes
        current_device_trust = device.calculate_trust_score()
        if current_device_trust < 0.5:
            risk_indicators.append("device_trust_degraded")

        # Check for behavioral anomalies
        if self._detect_anomalies(user, device, context):
            risk_indicators.append("behavioral_anomaly")

        # Check location changes
        if context.get("location_changed", False):
            risk_indicators.append("location_change")

        is_valid = len(risk_indicators) == 0
        return (is_valid, risk_indicators)

    def _detect_anomalies(self, user: User, device: Device, context: Dict) -> bool:
        """
        Detect anomalous authentication patterns

        This is a simplified implementation. In production, this would use
        machine learning models and behavioral analytics.
        """
        anomalies = []

        # Check for unusual login times
        current_hour = datetime.now().hour
        if current_hour < 6 or current_hour > 22:
            anomalies.append("unusual_time")

        # Check for rapid location changes
        if context.get("rapid_location_change", False):
            anomalies.append("impossible_travel")

        # Check for multiple failed attempts
        recent_events = [
            e for e in self.auth_events[-10:]
            if e.user.user_id == user.user_id
        ]
        failed_attempts = sum(1 for e in recent_events if not e.success)
        if failed_attempts >= 3:
            anomalies.append("multiple_failed_attempts")

        return len(anomalies) > 0

    def calculate_identity_trust_score(self, user: User, device: Device) -> float:
        """
        Calculate overall identity trust score

        Combines user trust score, device trust score, and recent authentication history
        """
        user_score = user.trust_score
        device_score = device.calculate_trust_score()

        # Check recent authentication success rate
        recent_events = [
            e for e in self.auth_events[-20:]
            if e.user.user_id == user.user_id
        ]

        if recent_events:
            success_rate = sum(1 for e in recent_events if e.success) / len(recent_events)
        else:
            success_rate = 0.5

        # Weight the scores
        identity_trust = (
            user_score * 0.4 +
            device_score * 0.4 +
            success_rate * 0.2
        )

        return min(identity_trust, 1.0)

    def get_trust_level(self, trust_score: float) -> TrustLevel:
        """Convert numeric trust score to trust level"""
        if trust_score >= 0.8:
            return TrustLevel.VERIFIED
        elif trust_score >= 0.6:
            return TrustLevel.HIGH
        elif trust_score >= 0.4:
            return TrustLevel.MEDIUM
        elif trust_score >= 0.2:
            return TrustLevel.LOW
        else:
            return TrustLevel.UNKNOWN

    def get_authentication_history(
        self,
        user_id: Optional[str] = None,
        limit: int = 100
    ) -> List[AuthenticationEvent]:
        """Get authentication event history"""
        events = self.auth_events

        if user_id:
            events = [e for e in events if e.user.user_id == user_id]

        return events[-limit:]
