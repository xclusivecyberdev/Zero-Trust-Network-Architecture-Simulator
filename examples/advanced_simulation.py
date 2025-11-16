#!/usr/bin/env python3
"""
Advanced Zero Trust Simulation Example

Demonstrates advanced features including:
- Custom policy creation
- Continuous verification
- Anomaly detection
- Traffic analysis
"""
import sys
sys.path.insert(0, '../src')

from zero_trust import ZeroTrustSimulator
from zero_trust.core.models import (
    User, Device, Resource, UserRole, ResourceType,
    DevicePosture, TrafficFlow
)
from zero_trust.core.policy_engine import Policy
from zero_trust.visualization import ZeroTrustDashboard
import random
from datetime import datetime


def create_custom_policies(simulator):
    """Create custom security policies"""
    print("\n[*] Creating custom policies...")

    # High-security policy for sensitive data
    high_security_policy = Policy(
        policy_id="high_security_db_access",
        name="High Security Database Access",
        description="Strict policy for database access requiring high trust",
        priority=10,  # High priority
        conditions={
            "resource.resource_type": ResourceType.DATABASE.value,
            "resource.sensitivity_level": {"operator": "gte", "value": 4},
            "context.identity_trust_score": {"operator": "gte", "value": 0.8},
            "device.posture": DevicePosture.COMPLIANT.value,
            "user.mfa_enabled": True
        },
        action=Policy(policy_id="", name="", description="").action.__class__.ALLOW
    )

    from zero_trust.core.models import AccessDecision
    high_security_policy.action = AccessDecision.ALLOW
    simulator.policy_engine.add_policy(high_security_policy)

    # Time-based access policy
    time_based_policy = Policy(
        policy_id="business_hours_only",
        name="Business Hours Access",
        description="Allow access only during business hours for certain resources",
        priority=50,
        conditions={
            "resource.sensitivity_level": {"operator": "gte", "value": 3}
        },
        action=AccessDecision.CHALLENGE
    )
    simulator.policy_engine.add_policy(time_based_policy)

    print("    ✓ Created 2 custom policies")


def simulate_traffic_patterns(simulator):
    """Simulate various traffic patterns"""
    print("\n[*] Simulating network traffic patterns...")

    # Get segments
    segments = list(simulator.segments.values())
    if len(segments) < 2:
        print("    ⚠ Not enough segments for traffic simulation")
        return

    # Normal traffic
    for i in range(50):
        flow = TrafficFlow(
            source_ip=f"10.0.0.{random.randint(1, 254)}",
            destination_ip=f"10.0.1.{random.randint(1, 254)}",
            source_segment=random.choice(segments).segment_id,
            destination_segment=random.choice(segments).segment_id,
            protocol=random.choice(["TCP", "UDP"]),
            port=random.choice([80, 443, 22, 3306]),
            bytes_transferred=random.randint(1000, 1000000)
        )
        simulator.segmentation_engine.validate_traffic_flow(flow)
        simulator.traffic_analyzer.analyze_flow(flow)

    # Suspicious traffic (port scanning)
    suspicious_ip = "10.0.0.100"
    for port in range(1, 100):
        flow = TrafficFlow(
            source_ip=suspicious_ip,
            destination_ip="10.0.1.50",
            source_segment=segments[0].segment_id,
            destination_segment=segments[1].segment_id if len(segments) > 1 else segments[0].segment_id,
            protocol="TCP",
            port=port,
            bytes_transferred=100
        )
        simulator.segmentation_engine.validate_traffic_flow(flow)
        simulator.traffic_analyzer.analyze_flow(flow)

    print("    ✓ Simulated 150 traffic flows")


def detect_threats(simulator):
    """Run threat detection"""
    print("\n[*] Running threat detection...")

    # Detect anomalies
    anomalies = simulator.traffic_analyzer.detect_anomalies("10.0.0.100")
    print(f"    ✓ Detected {len(anomalies)} anomalies")

    if anomalies:
        for anomaly in anomalies:
            print(f"      - {anomaly['type']}: Risk Score {anomaly['risk_score']:.2f}")

    # Detect data exfiltration
    exfiltration = simulator.traffic_analyzer.detect_data_exfiltration()
    print(f"    ✓ Detected {len(exfiltration)} potential exfiltration attempts")


def demonstrate_continuous_verification(simulator):
    """Demonstrate continuous verification"""
    print("\n[*] Demonstrating continuous verification...")

    if not simulator.users or not simulator.devices:
        print("    ⚠ No users or devices available")
        return

    user = list(simulator.users.values())[0]
    device = list(simulator.devices.values())[0]

    events = simulator.simulate_continuous_verification(user, device, duration_minutes=60)

    print(f"    ✓ Completed {len(events)} verification events")
    for event in events:
        print(f"      - {event['type']}: Valid={event.get('valid', event.get('status', 'N/A'))}")


def test_different_scenarios(simulator):
    """Test different access scenarios"""
    print("\n[*] Testing different access scenarios...")

    if not simulator.users or not simulator.devices or not simulator.resources:
        print("    ⚠ Environment not fully initialized")
        return

    scenarios = [
        ("Admin with compliant device", UserRole.ADMIN, DevicePosture.COMPLIANT, True),
        ("User with non-compliant device", UserRole.USER, DevicePosture.NON_COMPLIANT, False),
        ("Developer without MFA", UserRole.DEVELOPER, DevicePosture.COMPLIANT, False),
        ("Security Officer with MFA", UserRole.SECURITY_OFFICER, DevicePosture.COMPLIANT, True),
    ]

    results_summary = []

    for scenario_name, role, posture, mfa in scenarios:
        # Create test user and device
        user = User(
            username=f"test_{role.value}",
            role=role,
            mfa_enabled=mfa,
            trust_score=0.7 if mfa else 0.5
        )

        device = Device(
            device_type="laptop",
            os_version="Linux",
            posture=posture,
            patches_up_to_date=(posture == DevicePosture.COMPLIANT),
            antivirus_active=True,
            encryption_enabled=(posture == DevicePosture.COMPLIANT)
        )

        # Test access to high-sensitivity resource
        high_sens_resource = next(
            (r for r in simulator.resources.values() if r.sensitivity_level >= 4),
            list(simulator.resources.values())[0]
        )

        result = simulator.process_access_request(
            user, device, high_sens_resource, action="read"
        )

        results_summary.append({
            'scenario': scenario_name,
            'decision': result['decision'],
            'risk_score': result.get('overall_risk_score', 0)
        })

    print(f"    ✓ Tested {len(scenarios)} scenarios")
    print("\n    Results:")
    for result in results_summary:
        print(f"      {result['scenario']:35} → {result['decision']:10} (Risk: {result['risk_score']:.2f})")


def main():
    print("=" * 70)
    print("Advanced Zero Trust Simulation")
    print("=" * 70)

    # Initialize
    simulator = ZeroTrustSimulator()
    simulator.initialize_environment(scenario="enterprise")

    # Run advanced features
    create_custom_policies(simulator)
    simulate_traffic_patterns(simulator)
    detect_threats(simulator)
    demonstrate_continuous_verification(simulator)
    test_different_scenarios(simulator)

    # Generate comprehensive report
    print("\n[*] Generating comprehensive security report...")
    dashboard_data = simulator.get_security_dashboard()

    print("\n" + "=" * 70)
    print("SECURITY POSTURE REPORT")
    print("=" * 70)

    print(f"\nAccess Control:")
    print(f"  Total Requests: {dashboard_data['access_control']['total_requests']}")
    print(f"  Allow Rate: {dashboard_data['access_control']['allow_rate']:.1%}")
    print(f"  Deny Rate: {dashboard_data['access_control']['deny_rate']:.1%}")
    print(f"  Avg Risk Score: {dashboard_data['access_control']['average_risk_score']:.2f}")

    print(f"\nDevice Fleet:")
    print(f"  Total Devices: {dashboard_data['device_fleet']['total_devices']}")
    print(f"  Compliance Rate: {dashboard_data['device_fleet']['compliance_rate']:.1%}")
    print(f"  Fleet Health: {dashboard_data['device_fleet']['fleet_health'].title()}")
    print(f"  Devices Needing Attention: {dashboard_data['device_fleet']['devices_needing_attention']}")

    print(f"\nNetwork Traffic:")
    print(f"  Total Flows: {dashboard_data['traffic_analysis']['total_flows']}")
    print(f"  Allowed Flows: {dashboard_data['traffic_analysis'].get('allowed_flows', 0)}")
    print(f"  Blocked Flows: {dashboard_data['traffic_analysis'].get('blocked_flows', 0)}")
    print(f"  Anomalies Detected: {dashboard_data['traffic_analysis']['anomalies_detected']}")
    print(f"  Threats Detected: {dashboard_data['traffic_analysis']['threats_detected']}")

    print(f"\nNetwork Segmentation:")
    print(f"  Total Segments: {dashboard_data['simulation_stats']['total_segments']}")
    print(f"  Protected Resources: {dashboard_data['simulation_stats']['total_resources']}")

    # Create visualizations
    dashboard = ZeroTrustDashboard()
    dashboard.create_comprehensive_dashboard(
        dashboard_data,
        save_path='../diagrams/advanced_dashboard.png'
    )

    print("\n" + "=" * 70)
    print("Advanced simulation completed!")
    print("Dashboard saved to '../diagrams/advanced_dashboard.png'")
    print("=" * 70)


if __name__ == "__main__":
    main()
