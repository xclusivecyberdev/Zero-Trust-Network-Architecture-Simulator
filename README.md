# Zero Trust Network Architecture Simulator

A comprehensive Python-based simulation environment demonstrating Zero Trust security principles and architecture.

![Zero Trust](https://img.shields.io/badge/Security-Zero%20Trust-blue)
![Python](https://img.shields.io/badge/Python-3.8%2B-green)
![License](https://img.shields.io/badge/License-MIT-yellow)

## Overview

This simulator provides a complete implementation of Zero Trust Network Architecture (ZTNA), demonstrating core security principles including identity verification, least privilege access control, micro-segmentation, continuous authentication, device trust assessment, and network traffic analysis.

### Key Features

✅ **Identity Verification System**
- Multi-factor authentication (MFA)
- Continuous authentication and authorization
- Identity trust scoring
- Behavioral anomaly detection

✅ **Least Privilege Access Control**
- Attribute-based access control (ABAC)
- Role-based policies
- Just-in-time (JIT) access
- Risk-based adaptive access

✅ **Micro-Segmentation**
- Network isolation
- Segment-to-segment access control
- Lateral movement prevention
- Traffic flow validation

✅ **Device Trust Assessment**
- Security posture checking
- Compliance validation
- Continuous monitoring
- Automated remediation triggers

✅ **Network Traffic Analysis**
- Anomaly detection
- Threat identification
- Behavioral baselining
- Data exfiltration detection

✅ **Policy Engine**
- Flexible policy framework
- Priority-based evaluation
- Context-aware decisions
- Real-time risk calculation

✅ **Monitoring Dashboard**
- Real-time security metrics
- Visualization of all components
- Comprehensive reporting
- Architecture diagrams

## Architecture

The simulator implements the core components of Zero Trust Architecture:

```
┌─────────────────────────────────────────────────────────────┐
│                     Policy Engine                            │
│              (Central Decision Point)                        │
└────────────────────┬────────────────────────────────────────┘
                     │
        ┌────────────┼────────────┐
        │            │            │
   ┌────▼───┐   ┌───▼────┐   ┌──▼─────┐
   │Identity│   │Device  │   │Network │
   │Provider│   │ Trust  │   │Segment │
   └────────┘   └────────┘   └────────┘
        │            │            │
        └────────────┼────────────┘
                     │
             ┌───────▼────────┐
             │   Resources    │
             │  (Protected)   │
             └────────────────┘
```

### Core Principles Demonstrated

1. **Verify Explicitly**: Always authenticate and authorize based on all available data points
2. **Least Privilege Access**: Limit user access with Just-In-Time and Just-Enough-Access (JIT/JEA)
3. **Assume Breach**: Minimize blast radius and segment access. Verify end-to-end encryption

## Installation

### Prerequisites

- Python 3.8 or higher
- pip package manager

### Setup

```bash
# Clone the repository
git clone https://github.com/yourusername/Zero-Trust-Network-Architecture-Simulator.git
cd Zero-Trust-Network-Architecture-Simulator

# Install dependencies
pip install -r requirements.txt
```

### Dependencies

- `networkx` - Network graph analysis
- `matplotlib` - Visualization
- `numpy` - Numerical operations
- `pandas` - Data manipulation
- `simpy` - Discrete event simulation
- `plotly` - Interactive visualizations
- `dash` - Web-based dashboard
- `pydantic` - Data validation
- `cryptography` - Security primitives

## Quick Start

### Basic Simulation

```python
from zero_trust import ZeroTrustSimulator

# Initialize simulator
simulator = ZeroTrustSimulator()

# Setup environment
simulator.initialize_environment(scenario="enterprise")

# Run simulation
results = simulator.run_scenario("enterprise", num_requests=20)

# Get security dashboard
dashboard_data = simulator.get_security_dashboard()

print(f"Allow Rate: {results['summary']['allow_rate']:.1%}")
```

### Run Example Scripts

```bash
# Basic simulation with visualizations
cd examples
python basic_simulation.py

# Advanced simulation with custom policies
python advanced_simulation.py
```

## Usage Examples

### 1. Process Access Request

```python
from zero_trust import ZeroTrustSimulator
from zero_trust.core.models import User, Device, Resource, UserRole

# Initialize
simulator = ZeroTrustSimulator()
simulator.initialize_environment()

# Get users, devices, and resources
user = list(simulator.users.values())[0]
device = list(simulator.devices.values())[0]
resource = list(simulator.resources.values())[0]

# Process access request
result = simulator.process_access_request(
    user=user,
    device=device,
    resource=resource,
    action="read"
)

print(f"Decision: {result['decision']}")
print(f"Risk Score: {result['overall_risk_score']:.2f}")
```

### 2. Create Custom Policy

```python
from zero_trust.core.policy_engine import Policy
from zero_trust.core.models import AccessDecision

# Create high-security policy
policy = Policy(
    policy_id="custom_high_security",
    name="High Security Access",
    description="Strict access control for sensitive resources",
    priority=5,
    conditions={
        "resource.sensitivity_level": {"operator": "gte", "value": 4},
        "user.mfa_enabled": True,
        "device.posture": "compliant",
        "context.identity_trust_score": {"operator": "gte", "value": 0.8}
    },
    action=AccessDecision.ALLOW
)

simulator.policy_engine.add_policy(policy)
```

### 3. Analyze Network Traffic

```python
from zero_trust.core.models import TrafficFlow

# Create traffic flow
flow = TrafficFlow(
    source_ip="10.0.0.50",
    destination_ip="10.0.1.100",
    source_segment="web_tier",
    destination_segment="db_tier",
    protocol="TCP",
    port=3306,
    bytes_transferred=50000
)

# Validate and analyze
allowed = simulator.segmentation_engine.validate_traffic_flow(flow)
analysis = simulator.traffic_analyzer.analyze_flow(flow)

print(f"Traffic Allowed: {allowed}")
print(f"Risk Score: {analysis['risk_score']:.2f}")
```

### 4. Generate Visualizations

```python
from zero_trust.visualization import ZeroTrustDashboard

# Create dashboard
dashboard = ZeroTrustDashboard()

# Get data
dashboard_data = simulator.get_security_dashboard()

# Generate comprehensive dashboard
dashboard.create_comprehensive_dashboard(
    dashboard_data,
    save_path='security_dashboard.png'
)

# Generate architecture diagram
from zero_trust.visualization.architecture_diagrams import (
    generate_zero_trust_architecture_diagram
)

generate_zero_trust_architecture_diagram(
    save_path='architecture.png'
)
```

## Project Structure

```
Zero-Trust-Network-Architecture-Simulator/
│
├── src/
│   └── zero_trust/
│       ├── __init__.py
│       ├── core/
│       │   ├── models.py              # Data models
│       │   ├── identity.py            # Identity verification
│       │   ├── policy_engine.py       # Policy evaluation
│       │   └── simulator.py           # Main simulator
│       ├── modules/
│       │   ├── micro_segmentation.py  # Network segmentation
│       │   ├── device_trust.py        # Device assessment
│       │   └── traffic_analyzer.py    # Traffic analysis
│       └── visualization/
│           ├── dashboard.py           # Monitoring dashboard
│           └── architecture_diagrams.py # Diagram generation
│
├── examples/
│   ├── basic_simulation.py           # Basic usage example
│   └── advanced_simulation.py        # Advanced features
│
├── docs/
│   ├── POLICIES.md                   # Policy examples
│   └── ZERO_TRUST_VS_PERIMETER.md   # Architecture comparison
│
├── diagrams/                         # Generated diagrams
├── requirements.txt                  # Python dependencies
└── README.md                         # This file
```

## Features in Detail

### Identity Verification

The identity provider implements:
- **Multi-factor authentication (MFA)**: Supports password, TOTP, and biometric factors
- **Continuous authentication**: Ongoing verification throughout sessions
- **Trust scoring**: Dynamic calculation based on user behavior and context
- **Anomaly detection**: Identifies unusual authentication patterns

### Access Control

The policy engine provides:
- **Attribute-based access control (ABAC)**: Fine-grained policies based on user, device, resource, and context
- **Least privilege**: Minimal necessary permissions granted
- **Risk-based decisions**: Dynamic adaptation based on calculated risk scores
- **Priority-based evaluation**: Ordered policy processing

### Micro-Segmentation

Network segmentation features:
- **Segment isolation**: Resources grouped into isolated segments
- **Access control between segments**: Explicit allow rules required
- **Lateral movement prevention**: Restricted communication paths
- **Violation detection**: Identifies unauthorized segment access

### Device Trust Assessment

Device security features:
- **Posture checking**: Validates security configuration
- **Compliance scoring**: Measures adherence to security standards
- **Continuous monitoring**: Ongoing device state verification
- **Fleet management**: Organization-wide device health tracking

### Traffic Analysis

Network monitoring capabilities:
- **Anomaly detection**: Identifies unusual traffic patterns
- **Threat identification**: Recognizes known attack signatures
- **Baseline profiling**: Establishes normal behavior patterns
- **Exfiltration detection**: Identifies potential data theft

## Documentation

- **[Policy Examples](docs/POLICIES.md)**: Comprehensive policy configuration guide
- **[Zero Trust vs Perimeter Security](docs/ZERO_TRUST_VS_PERIMETER.md)**: Detailed comparison and analysis

## Simulation Scenarios

The simulator includes several pre-configured scenarios:

### Enterprise Scenario
- 5 users with different roles (Admin, Developer, User, Security Officer)
- 5 devices with varying compliance levels
- 6 resources across multiple sensitivity levels
- 5 network segments (DMZ, Web, App, Database, Management)
- Default least-privilege policies

### Minimal Scenario
- Basic setup for testing and development
- Single user, device, and resource
- Simplified configuration

### Custom Scenarios
Create your own scenarios by configuring:
- User roles and permissions
- Device compliance requirements
- Resource sensitivity levels
- Network segmentation
- Security policies

## Monitoring and Dashboards

The simulator generates comprehensive security dashboards including:

1. **Access Decisions**: Allow/Deny/Challenge rates
2. **Device Health**: Compliance and trust scores
3. **Network Segmentation**: Segment map and traffic flows
4. **Risk Trends**: Risk score analysis over time
5. **Traffic Analysis**: Flow statistics and anomalies
6. **Architecture Diagrams**: Visual representation of Zero Trust architecture

All visualizations can be saved as high-resolution PNG images.

## Performance Metrics

The simulator tracks:
- Total access requests processed
- Authentication success rates
- Policy evaluation times
- Device compliance rates
- Traffic flow statistics
- Anomaly detection counts
- Average risk scores

## Best Practices

1. **Start with least privilege**: Deny by default, explicitly allow necessary access
2. **Layer policies**: Use multiple policies for defense in depth
3. **Monitor continuously**: Track metrics and adjust policies based on results
4. **Test scenarios**: Validate policies before production deployment
5. **Regular assessment**: Periodically review device compliance and user trust scores

## Comparison with Traditional Security

See [docs/ZERO_TRUST_VS_PERIMETER.md](docs/ZERO_TRUST_VS_PERIMETER.md) for a comprehensive comparison between Zero Trust and traditional perimeter-based security.

### Key Advantages of Zero Trust

- **No implicit trust**: Every access request verified
- **Minimized blast radius**: Segmentation limits breach impact
- **Insider threat protection**: Internal users also verified
- **Cloud-compatible**: Works with distributed architectures
- **Adaptive security**: Risk-based decision making

## Contributing

Contributions are welcome! Please feel free to submit pull requests or open issues for bugs and feature requests.

## License

This project is licensed under the MIT License - see the LICENSE file for details.

## Acknowledgments

Based on:
- NIST Special Publication 800-207: Zero Trust Architecture
- Forrester Zero Trust eXtended (ZTX) Framework
- Industry best practices and research

## Contact

For questions or support, please open an issue on GitHub.

## References

- [NIST Zero Trust Architecture](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-207.pdf)
- [CISA Zero Trust Maturity Model](https://www.cisa.gov/zero-trust-maturity-model)
- [Forrester Zero Trust](https://www.forrester.com/what-it-means/zero-trust/)

---

**Version**: 1.0.0
**Last Updated**: 2024
**Status**: Production Ready
