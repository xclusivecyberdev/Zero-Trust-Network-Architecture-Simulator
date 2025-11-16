#!/usr/bin/env python3
"""
Basic Zero Trust Simulation Example

This script demonstrates basic usage of the Zero Trust simulator
"""
import sys
sys.path.insert(0, '../src')

from zero_trust import ZeroTrustSimulator
from zero_trust.visualization import ZeroTrustDashboard
from zero_trust.visualization.architecture_diagrams import (
    generate_zero_trust_architecture_diagram,
    generate_traditional_vs_zero_trust_diagram,
    generate_access_flow_diagram
)
import matplotlib.pyplot as plt


def main():
    print("=" * 70)
    print("Zero Trust Network Architecture Simulator")
    print("=" * 70)

    # Initialize simulator
    print("\n[1] Initializing simulator...")
    simulator = ZeroTrustSimulator()

    # Setup environment
    print("[2] Setting up enterprise environment...")
    init_summary = simulator.initialize_environment(scenario="enterprise")

    print(f"    ✓ Created {init_summary['users_created']} users")
    print(f"    ✓ Created {init_summary['devices_created']} devices")
    print(f"    ✓ Created {init_summary['resources_created']} resources")
    print(f"    ✓ Created {init_summary['segments_created']} network segments")
    print(f"    ✓ Created {init_summary['policies_created']} policies")

    # Run simulation scenario
    print("\n[3] Running access request simulation...")
    results = simulator.run_scenario("enterprise", num_requests=20)

    print(f"\n    Simulation Results:")
    print(f"    Total Requests: {results['summary']['total_requests']}")
    print(f"    Allowed: {results['summary']['allowed']}")
    print(f"    Denied: {results['summary']['denied']}")
    print(f"    Challenged: {results['summary']['challenged']}")
    print(f"    Allow Rate: {results['summary']['allow_rate']:.1%}")

    # Show sample access request details
    print("\n[4] Sample Access Request Detail:")
    if results['requests']:
        sample = results['requests'][0]
        print(f"    User: {sample['user']}")
        print(f"    Resource: {sample['resource']}")
        print(f"    Action: {sample['action']}")
        print(f"    Decision: {sample['decision']}")
        print(f"    Risk Score: {sample.get('overall_risk_score', 0):.2f}")
        print(f"\n    Processing Steps:")
        for step in sample['steps']:
            print(f"      - {step['step']}: {step.get('success', step.get('decision', 'N/A'))}")

    # Get security dashboard data
    print("\n[5] Generating security dashboard...")
    dashboard_data = simulator.get_security_dashboard()

    # Create visualizations
    dashboard = ZeroTrustDashboard()

    print("\n[6] Creating visualizations...")

    # Access decisions
    dashboard.plot_access_decisions(
        dashboard_data['access_control'],
        save_path='../diagrams/access_decisions.png'
    )
    print("    ✓ Saved access decisions chart")

    # Network segmentation
    segment_map = simulator.segmentation_engine.get_segment_map()
    dashboard.plot_network_segments(
        segment_map,
        save_path='../diagrams/network_segments.png'
    )
    print("    ✓ Saved network segmentation diagram")

    # Device health
    dashboard.plot_device_health(
        dashboard_data['device_fleet'],
        save_path='../diagrams/device_health.png'
    )
    print("    ✓ Saved device health dashboard")

    # Comprehensive dashboard
    dashboard.create_comprehensive_dashboard(
        dashboard_data,
        save_path='../diagrams/comprehensive_dashboard.png'
    )
    print("    ✓ Saved comprehensive security dashboard")

    # Generate architecture diagrams
    print("\n[7] Generating architecture diagrams...")

    generate_zero_trust_architecture_diagram(
        save_path='../diagrams/zero_trust_architecture.png'
    )
    print("    ✓ Saved Zero Trust architecture diagram")

    generate_traditional_vs_zero_trust_diagram(
        save_path='../diagrams/traditional_vs_zero_trust.png'
    )
    print("    ✓ Saved comparison diagram")

    generate_access_flow_diagram(
        save_path='../diagrams/access_flow.png'
    )
    print("    ✓ Saved access flow diagram")

    print("\n[8] Simulation Complete!")
    print(f"\n    All diagrams saved to '../diagrams/' directory")
    print(f"\n    Dashboard Summary:")
    print(f"    - Total Access Requests Processed: {dashboard_data['simulation_stats']['access_requests_processed']}")
    print(f"    - Device Fleet Health: {dashboard_data['device_fleet']['fleet_health'].title()}")
    print(f"    - Average Risk Score: {dashboard_data['access_control']['average_risk_score']:.2f}")
    print(f"    - Network Segments: {dashboard_data['simulation_stats']['total_segments']}")

    print("\n" + "=" * 70)
    print("Simulation completed successfully!")
    print("=" * 70)


if __name__ == "__main__":
    main()
