"""
Zero Trust Network Architecture Simulator
A comprehensive simulation environment for demonstrating Zero Trust security principles.
"""

__version__ = "1.0.0"
__author__ = "Zero Trust Simulator Team"

from .core.simulator import ZeroTrustSimulator
from .core.identity import IdentityProvider
from .core.policy_engine import PolicyEngine

__all__ = [
    "ZeroTrustSimulator",
    "IdentityProvider",
    "PolicyEngine",
]
