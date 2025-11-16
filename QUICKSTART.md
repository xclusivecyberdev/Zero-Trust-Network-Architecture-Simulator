# Quick Start Guide

Get up and running with the Zero Trust Network Architecture Simulator in minutes!

## Installation

```bash
# Install dependencies
pip install -r requirements.txt
```

## Run Your First Simulation

### Option 1: Comprehensive Simulation (Recommended)

Run the complete simulation with all features:

```bash
python run_simulation.py
```

This will:
- ✅ Initialize an enterprise environment
- ✅ Create users, devices, and resources
- ✅ Process 30 access requests
- ✅ Simulate network traffic
- ✅ Detect anomalies and threats
- ✅ Generate 8 visualization diagrams
- ✅ Display comprehensive security report

**Output**: All diagrams saved to `diagrams/` directory

---

### Option 2: Basic Example

```bash
cd examples
python basic_simulation.py
```

This runs a simplified simulation demonstrating core features.

---

### Option 3: Advanced Features

```bash
cd examples
python advanced_simulation.py
```

This demonstrates:
- Custom policy creation
- Traffic analysis
- Threat detection
- Continuous verification

---

## Quick Code Example

```python
from zero_trust import ZeroTrustSimulator

# Initialize
simulator = ZeroTrustSimulator()
simulator.initialize_environment(scenario="enterprise")

# Run simulation
results = simulator.run_scenario("enterprise", num_requests=20)

# View results
print(f"Allow Rate: {results['summary']['allow_rate']:.1%}")
print(f"Deny Rate: {results['summary']['deny_rate']:.1%}")
```

---

## Understanding the Output

### Generated Diagrams

After running `run_simulation.py`, you'll find these diagrams in `diagrams/`:

1. **access_decisions.png** - Pie chart and bar graph of allow/deny/challenge decisions
2. **network_segments.png** - Visual map of network micro-segmentation
3. **device_health.png** - Device compliance and trust scores
4. **traffic_analysis.png** - Network traffic statistics
5. **comprehensive_dashboard.png** - All-in-one security dashboard
6. **zero_trust_architecture.png** - Zero Trust architecture diagram
7. **traditional_vs_zero_trust.png** - Comparison diagram
8. **access_flow.png** - Access request processing flow

---

## Key Concepts

### 1. Identity Verification
Every access request requires:
- User authentication (MFA supported)
- Device trust assessment
- Continuous verification

### 2. Least Privilege
Users receive:
- Minimal necessary permissions
- Time-limited access
- Resource-specific grants

### 3. Micro-Segmentation
Network is divided into:
- Isolated segments
- Explicit allow rules between segments
- Traffic monitoring and validation

### 4. Risk-Based Decisions
Access decisions consider:
- Identity trust score (0.0 - 1.0)
- Device compliance
- Resource sensitivity
- Context (time, location, behavior)

---

## Next Steps

### 1. Explore Documentation

- **[README.md](README.md)** - Complete project documentation
- **[POLICIES.md](docs/POLICIES.md)** - Policy configuration guide
- **[ZERO_TRUST_VS_PERIMETER.md](docs/ZERO_TRUST_VS_PERIMETER.md)** - Architecture comparison

### 2. Customize Your Simulation

Edit `run_simulation.py` or create your own script:

```python
from zero_trust import ZeroTrustSimulator
from zero_trust.core.models import User, UserRole

# Create custom environment
simulator = ZeroTrustSimulator()
simulator.initialize_environment()

# Add custom user
custom_user = simulator.identity_provider.register_user(
    username="alice",
    role=UserRole.ADMIN,
    mfa_enabled=True
)

# Run custom scenario
results = simulator.run_scenario("enterprise", num_requests=50)
```

### 3. Create Custom Policies

```python
from zero_trust.core.policy_engine import Policy
from zero_trust.core.models import AccessDecision

policy = Policy(
    policy_id="my_custom_policy",
    name="My Custom Policy",
    description="Custom access control",
    priority=10,
    conditions={
        "user.role": "admin",
        "device.posture": "compliant",
    },
    action=AccessDecision.ALLOW
)

simulator.policy_engine.add_policy(policy)
```

---

## Troubleshooting

### Import Errors

If you see import errors, ensure you're running from the project root:

```bash
cd Zero-Trust-Network-Architecture-Simulator
python run_simulation.py
```

### Missing Dependencies

Install all dependencies:

```bash
pip install -r requirements.txt
```

### Visualization Issues

If diagrams don't appear, ensure matplotlib backend is configured:

```python
import matplotlib
matplotlib.use('Agg')  # For headless environments
```

---

## Common Use Cases

### 1. Test Security Policies

```python
simulator = ZeroTrustSimulator()
simulator.initialize_environment()

# Add your policies
# ...

# Test with different scenarios
results = simulator.run_scenario("enterprise", num_requests=100)
```

### 2. Analyze Access Patterns

```python
dashboard_data = simulator.get_security_dashboard()
print(f"Average Risk Score: {dashboard_data['access_control']['average_risk_score']}")
```

### 3. Monitor Device Fleet

```python
fleet_report = simulator.device_assessor.get_fleet_health_report()
print(f"Compliance Rate: {fleet_report['compliance_rate']:.1%}")
print(f"Fleet Health: {fleet_report['fleet_health']}")
```

### 4. Detect Network Anomalies

```python
anomalies = simulator.traffic_analyzer.detect_anomalies("10.0.0.50")
for anomaly in anomalies:
    print(f"{anomaly['type']}: Risk {anomaly['risk_score']:.2f}")
```

---

## Getting Help

- Check the full [README.md](README.md) for detailed documentation
- Review example scripts in `examples/`
- Read policy examples in `docs/POLICIES.md`

---

## What's Next?

Now that you've run your first simulation, explore:

1. **Custom Scenarios**: Create your own users, devices, and resources
2. **Policy Development**: Build sophisticated access control policies
3. **Threat Simulation**: Test how the system responds to attacks
4. **Continuous Monitoring**: Implement ongoing security verification
5. **Integration**: Extend the simulator with your own modules

Happy simulating! 🔒
