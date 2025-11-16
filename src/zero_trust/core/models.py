"""
Core data models for the Zero Trust Network Architecture Simulator
"""
from dataclasses import dataclass, field
from enum import Enum
from typing import Dict, List, Optional, Set
from datetime import datetime
import uuid


class TrustLevel(Enum):
    """Trust levels for entities in the network"""
    UNKNOWN = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    VERIFIED = 4


class AccessDecision(Enum):
    """Access control decisions"""
    ALLOW = "allow"
    DENY = "deny"
    CHALLENGE = "challenge"


class ResourceType(Enum):
    """Types of resources in the network"""
    DATABASE = "database"
    API = "api"
    FILE_SERVER = "file_server"
    APPLICATION = "application"
    MICROSERVICE = "microservice"


class UserRole(Enum):
    """User roles for access control"""
    GUEST = "guest"
    USER = "user"
    DEVELOPER = "developer"
    ADMIN = "admin"
    SECURITY_OFFICER = "security_officer"


class DevicePosture(Enum):
    """Device security posture"""
    COMPLIANT = "compliant"
    NON_COMPLIANT = "non_compliant"
    UNKNOWN = "unknown"
    COMPROMISED = "compromised"


@dataclass
class User:
    """Represents a user in the system"""
    user_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    username: str = ""
    role: UserRole = UserRole.USER
    department: str = ""
    trust_score: float = 0.5
    mfa_enabled: bool = False
    last_authentication: Optional[datetime] = None
    authentication_factors: List[str] = field(default_factory=list)

    def __post_init__(self):
        if not self.username:
            self.username = f"user_{self.user_id[:8]}"


@dataclass
class Device:
    """Represents a device in the network"""
    device_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    device_type: str = "laptop"
    os_version: str = "unknown"
    posture: DevicePosture = DevicePosture.UNKNOWN
    last_scan: Optional[datetime] = None
    compliance_score: float = 0.0
    patches_up_to_date: bool = False
    antivirus_active: bool = False
    encryption_enabled: bool = False
    trust_score: float = 0.0

    def calculate_trust_score(self) -> float:
        """Calculate device trust score based on security posture"""
        score = 0.0

        if self.patches_up_to_date:
            score += 0.3
        if self.antivirus_active:
            score += 0.3
        if self.encryption_enabled:
            score += 0.2
        if self.posture == DevicePosture.COMPLIANT:
            score += 0.2

        self.trust_score = min(score, 1.0)
        return self.trust_score


@dataclass
class Resource:
    """Represents a protected resource"""
    resource_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    name: str = ""
    resource_type: ResourceType = ResourceType.APPLICATION
    sensitivity_level: int = 1  # 1-5, 5 being most sensitive
    segment_id: str = ""
    required_trust_level: TrustLevel = TrustLevel.MEDIUM
    allowed_roles: Set[UserRole] = field(default_factory=set)

    def __post_init__(self):
        if not self.name:
            self.name = f"resource_{self.resource_id[:8]}"


@dataclass
class AccessRequest:
    """Represents an access request"""
    request_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    user: User = field(default_factory=User)
    device: Device = field(default_factory=Device)
    resource: Resource = field(default_factory=Resource)
    timestamp: datetime = field(default_factory=datetime.now)
    source_ip: str = "0.0.0.0"
    requested_action: str = "read"
    context: Dict = field(default_factory=dict)


@dataclass
class AccessLog:
    """Log entry for access decisions"""
    log_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    request: AccessRequest = field(default_factory=AccessRequest)
    decision: AccessDecision = AccessDecision.DENY
    reason: str = ""
    timestamp: datetime = field(default_factory=datetime.now)
    policy_matched: Optional[str] = None
    risk_score: float = 0.0


@dataclass
class NetworkSegment:
    """Represents a network micro-segment"""
    segment_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    name: str = ""
    trust_zone: str = "default"
    resources: List[Resource] = field(default_factory=list)
    allowed_segments: Set[str] = field(default_factory=set)
    security_policies: List[str] = field(default_factory=list)

    def __post_init__(self):
        if not self.name:
            self.name = f"segment_{self.segment_id[:8]}"


@dataclass
class TrafficFlow:
    """Represents network traffic flow"""
    flow_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    source_ip: str = "0.0.0.0"
    destination_ip: str = "0.0.0.0"
    source_segment: str = ""
    destination_segment: str = ""
    protocol: str = "TCP"
    port: int = 443
    bytes_transferred: int = 0
    timestamp: datetime = field(default_factory=datetime.now)
    allowed: bool = False
    risk_score: float = 0.0


@dataclass
class AuthenticationEvent:
    """Authentication event"""
    event_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    user: User = field(default_factory=User)
    device: Device = field(default_factory=Device)
    timestamp: datetime = field(default_factory=datetime.now)
    auth_method: str = "password"
    success: bool = False
    risk_indicators: List[str] = field(default_factory=list)
    challenge_required: bool = False
