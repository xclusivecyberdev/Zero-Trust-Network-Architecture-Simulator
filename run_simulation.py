#!/usr/bin/env python3
"""
Zero Trust Network Architecture Simulator - Main Runner
Comprehensive demonstration of all features
"""
import sys
sys.path.insert(0, 'src')

from zero_trust import ZeroTrustSimulator
from zero_trust.visualization import ZeroTrustDashboard
from zero_trust.visualization.architecture_diagrams import (
    generate_zero_trust_architecture_diagram,
    generate_traditional_vs_zero_trust_diagram,
    generate_access_flow_diagram
)
from zero_trust.core.models import (
    User, Device, Resource, UserRole, ResourceType,
    DevicePosture, TrafficFlow
)
import argparse
import os
from colorama import init, Fore, Style
from tabulate import tabulate

# Initialize colorama for cross-platform colored output
init(autoreset=True)


def print_header(text):
    """Print a formatted header"""
    print(f"\n{Fore.CYAN}{'=' * 70}")
    print(f"{Fore.CYAN}{text.center(70)}")
    print(f"{Fore.CYAN}{'=' * 70}{Style.RESET_ALL}\n")


def print_success(text):
    """Print success message"""
    print(f"{Fore.GREEN}✓ {text}{Style.RESET_ALL}")


def print_info(text):
    """Print info message"""
    print(f"{Fore.BLUE}ℹ {text}{Style.RESET_ALL}")


def print_warning(text):
    """Print warning message"""
    print(f"{Fore.YELLOW}⚠ {text}{Style.RESET_ALL}")


def print_error(text):
    """Print error message"""
    print(f"{Fore.RED}✗ {text}{Style.RESET_ALL}")


def run_full_simulation(output_dir='diagrams'):
    """Run complete simulation with all features"""

    print_header("Zero Trust Network Architecture Simulator")

    # Create output directory
    os.makedirs(output_dir, exist_ok=True)
    print_success(f"Output directory: {output_dir}/")

    # Initialize simulator
    print_info("Initializing simulator...")
    simulator = ZeroTrustSimulator()

    # Setup environment
    print_info("Setting up enterprise environment...")
    init_summary = simulator.initialize_environment(scenario="enterprise")

    print_success(f"Created {init_summary['users_created']} users")
    print_success(f"Created {init_summary['devices_created']} devices")
    print_success(f"Created {init_summary['resources_created']} resources")
    print_success(f"Created {init_summary['segments_created']} network segments")
    print_success(f"Created {init_summary['policies_created']} security policies")

    # Display users
    print_header("Registered Users")
    user_data = []
    for user in simulator.users.values():
        user_data.append([
            user.username,
            user.role.value,
            user.department,
            "Yes" if user.mfa_enabled else "No",
            f"{user.trust_score:.2f}"
        ])
    print(tabulate(user_data, headers=["Username", "Role", "Department", "MFA", "Trust Score"],
                   tablefmt="grid"))

    # Display devices
    print_header("Registered Devices")
    device_data = []
    for device in simulator.devices.values():
        device_data.append([
            device.device_id[:8],
            device.device_type,
            device.os_version,
            device.posture.value,
            f"{device.calculate_trust_score():.2f}"
        ])
    print(tabulate(device_data, headers=["Device ID", "Type", "OS", "Posture", "Trust Score"],
                   tablefmt="grid"))

    # Display resources
    print_header("Protected Resources")
    resource_data = []
    for resource in simulator.resources.values():
        resource_data.append([
            resource.name,
            resource.resource_type.value,
            resource.sensitivity_level,
            resource.segment_id[:8] if resource.segment_id else "N/A"
        ])
    print(tabulate(resource_data, headers=["Resource", "Type", "Sensitivity", "Segment"],
                   tablefmt="grid"))

    # Run access request simulation
    print_header("Simulating Access Requests")
    print_info("Processing 30 access requests...")
    results = simulator.run_scenario("enterprise", num_requests=30)

    # Display results summary
    print_success(f"Simulation complete!\n")
    summary_data = [
        ["Total Requests", results['summary']['total_requests']],
        ["Allowed", f"{results['summary']['allowed']} ({results['summary']['allowed']/results['summary']['total_requests']*100:.1f}%)"],
        ["Denied", f"{results['summary']['denied']} ({results['summary']['denied']/results['summary']['total_requests']*100:.1f}%)"],
        ["Challenged", f"{results['summary']['challenged']} ({results['summary']['challenged']/results['summary']['total_requests']*100:.1f}%)"],
    ]
    print(tabulate(summary_data, headers=["Metric", "Value"], tablefmt="grid"))

    # Sample access request details
    print_header("Sample Access Request Details")
    if results['requests']:
        sample = results['requests'][0]
        print(f"{Fore.CYAN}User:{Style.RESET_ALL} {sample['user']}")
        print(f"{Fore.CYAN}Resource:{Style.RESET_ALL} {sample['resource']}")
        print(f"{Fore.CYAN}Action:{Style.RESET_ALL} {sample['action']}")
        print(f"{Fore.CYAN}Decision:{Style.RESET_ALL} {Fore.GREEN if sample['decision'] == 'ALLOW' else Fore.RED}{sample['decision']}{Style.RESET_ALL}")
        print(f"{Fore.CYAN}Risk Score:{Style.RESET_ALL} {sample.get('overall_risk_score', 0):.3f}\n")

        print(f"{Fore.YELLOW}Processing Steps:{Style.RESET_ALL}")
        for i, step in enumerate(sample['steps'], 1):
            print(f"  {i}. {step['step']}")

    # Simulate traffic
    print_header("Network Traffic Simulation")
    print_info("Simulating network traffic patterns...")

    import random
    segments = list(simulator.segments.values())
    for i in range(100):
        flow = TrafficFlow(
            source_ip=f"10.0.{random.randint(0,255)}.{random.randint(1,254)}",
            destination_ip=f"10.0.{random.randint(0,255)}.{random.randint(1,254)}",
            source_segment=random.choice(segments).segment_id,
            destination_segment=random.choice(segments).segment_id,
            protocol=random.choice(["TCP", "UDP"]),
            port=random.choice([80, 443, 22, 3306, 5432]),
            bytes_transferred=random.randint(1000, 10000000)
        )
        simulator.segmentation_engine.validate_traffic_flow(flow)
        simulator.traffic_analyzer.analyze_flow(flow)

    print_success("Simulated 100 traffic flows")

    # Detect threats
    print_info("Running threat detection...")
    anomalies = []
    unique_sources = set(f.source_ip for f in simulator.traffic_analyzer.traffic_flows)
    for source_ip in list(unique_sources)[:5]:  # Check first 5 sources
        detected = simulator.traffic_analyzer.detect_anomalies(source_ip)
        anomalies.extend(detected)

    if anomalies:
        print_warning(f"Detected {len(anomalies)} anomalies")
    else:
        print_success("No anomalies detected")

    # Get comprehensive dashboard data
    print_header("Security Posture Report")
    dashboard_data = simulator.get_security_dashboard()

    # Display security metrics
    metrics_data = [
        ["Access Requests Processed", dashboard_data['simulation_stats']['access_requests_processed']],
        ["Average Risk Score", f"{dashboard_data['access_control']['average_risk_score']:.3f}"],
        ["Allow Rate", f"{dashboard_data['access_control']['allow_rate']:.1%}"],
        ["Device Compliance Rate", f"{dashboard_data['device_fleet']['compliance_rate']:.1%}"],
        ["Fleet Health", dashboard_data['device_fleet']['fleet_health'].title()],
        ["Traffic Flows Analyzed", dashboard_data['traffic_analysis']['total_flows']],
        ["Anomalies Detected", dashboard_data['traffic_analysis']['anomalies_detected']],
        ["Network Segments", dashboard_data['simulation_stats']['total_segments']],
    ]
    print(tabulate(metrics_data, headers=["Security Metric", "Value"], tablefmt="grid"))

    # Generate visualizations
    print_header("Generating Visualizations")
    dashboard = ZeroTrustDashboard()

    print_info("Creating access decisions chart...")
    dashboard.plot_access_decisions(
        dashboard_data['access_control'],
        save_path=f'{output_dir}/access_decisions.png'
    )
    print_success(f"Saved to {output_dir}/access_decisions.png")

    print_info("Creating network segmentation diagram...")
    segment_map = simulator.segmentation_engine.get_segment_map()
    dashboard.plot_network_segments(
        segment_map,
        save_path=f'{output_dir}/network_segments.png'
    )
    print_success(f"Saved to {output_dir}/network_segments.png")

    print_info("Creating device health dashboard...")
    dashboard.plot_device_health(
        dashboard_data['device_fleet'],
        save_path=f'{output_dir}/device_health.png'
    )
    print_success(f"Saved to {output_dir}/device_health.png")

    print_info("Creating traffic analysis dashboard...")
    dashboard.plot_traffic_analysis(
        dashboard_data['traffic_analysis'],
        save_path=f'{output_dir}/traffic_analysis.png'
    )
    print_success(f"Saved to {output_dir}/traffic_analysis.png")

    print_info("Creating comprehensive security dashboard...")
    dashboard.create_comprehensive_dashboard(
        dashboard_data,
        save_path=f'{output_dir}/comprehensive_dashboard.png'
    )
    print_success(f"Saved to {output_dir}/comprehensive_dashboard.png")

    # Generate architecture diagrams
    print_header("Generating Architecture Diagrams")

    print_info("Creating Zero Trust architecture diagram...")
    generate_zero_trust_architecture_diagram(
        save_path=f'{output_dir}/zero_trust_architecture.png'
    )
    print_success(f"Saved to {output_dir}/zero_trust_architecture.png")

    print_info("Creating comparison diagram...")
    generate_traditional_vs_zero_trust_diagram(
        save_path=f'{output_dir}/traditional_vs_zero_trust.png'
    )
    print_success(f"Saved to {output_dir}/traditional_vs_zero_trust.png")

    print_info("Creating access flow diagram...")
    generate_access_flow_diagram(
        save_path=f'{output_dir}/access_flow.png'
    )
    print_success(f"Saved to {output_dir}/access_flow.png")

    # Final summary
    print_header("Simulation Complete")
    print(f"\n{Fore.GREEN}All visualizations and diagrams have been generated!{Style.RESET_ALL}")
    print(f"\n{Fore.CYAN}Output Location:{Style.RESET_ALL} {output_dir}/")
    print(f"\n{Fore.CYAN}Generated Files:{Style.RESET_ALL}")
    files = [
        "access_decisions.png",
        "network_segments.png",
        "device_health.png",
        "traffic_analysis.png",
        "comprehensive_dashboard.png",
        "zero_trust_architecture.png",
        "traditional_vs_zero_trust.png",
        "access_flow.png"
    ]
    for f in files:
        print(f"  • {f}")

    print(f"\n{Fore.YELLOW}Next Steps:{Style.RESET_ALL}")
    print("  1. Review the generated visualizations")
    print("  2. Read the documentation in docs/")
    print("  3. Explore example scripts in examples/")
    print("  4. Customize policies and run your own scenarios")

    print(f"\n{Fore.CYAN}{'=' * 70}{Style.RESET_ALL}\n")

    return simulator, dashboard_data


def main():
    """Main entry point"""
    parser = argparse.ArgumentParser(
        description='Zero Trust Network Architecture Simulator',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python run_simulation.py                    # Run full simulation
  python run_simulation.py --output results/  # Custom output directory
        """
    )

    parser.add_argument(
        '--output', '-o',
        default='diagrams',
        help='Output directory for diagrams (default: diagrams/)'
    )

    args = parser.parse_args()

    try:
        simulator, dashboard_data = run_full_simulation(output_dir=args.output)
        return 0
    except KeyboardInterrupt:
        print_warning("\nSimulation interrupted by user")
        return 1
    except Exception as e:
        print_error(f"Simulation failed: {str(e)}")
        import traceback
        traceback.print_exc()
        return 1


if __name__ == "__main__":
    sys.exit(main())
