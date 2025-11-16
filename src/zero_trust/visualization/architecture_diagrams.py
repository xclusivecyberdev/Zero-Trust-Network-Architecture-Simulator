"""
Architecture Diagram Generator
Creates visual representations of Zero Trust architecture
"""
import matplotlib.pyplot as plt
import matplotlib.patches as mpatches
from matplotlib.patches import FancyBboxPatch, FancyArrowPatch
import matplotlib.lines as mlines


def generate_zero_trust_architecture_diagram(save_path: str = None):
    """
    Generate a comprehensive Zero Trust architecture diagram

    Args:
        save_path: Optional path to save the figure
    """
    fig, ax = plt.subplots(figsize=(16, 12))

    # Colors
    color_policy = '#3498db'
    color_identity = '#2ecc71'
    color_device = '#e67e22'
    color_network = '#9b59b6'
    color_data = '#e74c3c'
    color_monitoring = '#f39c12'

    # Title
    fig.suptitle('Zero Trust Network Architecture',
                 fontsize=20, fontweight='bold', y=0.98)

    # Layer 1: Control Plane (Top)
    control_y = 0.85

    # Policy Engine
    policy_box = FancyBboxPatch(
        (0.35, control_y), 0.3, 0.1,
        boxstyle="round,pad=0.01",
        edgecolor=color_policy, facecolor=color_policy,
        linewidth=3, alpha=0.3, transform=ax.transAxes
    )
    ax.add_patch(policy_box)
    ax.text(0.5, control_y + 0.05, 'Policy Engine\n(Decision Point)',
            ha='center', va='center', fontsize=11, fontweight='bold',
            transform=ax.transAxes)

    # Policy Administrator
    admin_box = FancyBboxPatch(
        (0.05, control_y), 0.25, 0.1,
        boxstyle="round,pad=0.01",
        edgecolor=color_policy, facecolor=color_policy,
        linewidth=2, alpha=0.2, transform=ax.transAxes
    )
    ax.add_patch(admin_box)
    ax.text(0.175, control_y + 0.05, 'Policy\nAdministrator',
            ha='center', va='center', fontsize=10,
            transform=ax.transAxes)

    # Policy Enforcement
    enforce_box = FancyBboxPatch(
        (0.7, control_y), 0.25, 0.1,
        boxstyle="round,pad=0.01",
        edgecolor=color_policy, facecolor=color_policy,
        linewidth=2, alpha=0.2, transform=ax.transAxes
    )
    ax.add_patch(enforce_box)
    ax.text(0.825, control_y + 0.05, 'Policy Enforcement\nPoints',
            ha='center', va='center', fontsize=10,
            transform=ax.transAxes)

    # Layer 2: Verification Layer
    verify_y = 0.65

    # Identity Verification
    identity_box = FancyBboxPatch(
        (0.05, verify_y), 0.2, 0.12,
        boxstyle="round,pad=0.01",
        edgecolor=color_identity, facecolor=color_identity,
        linewidth=2, alpha=0.3, transform=ax.transAxes
    )
    ax.add_patch(identity_box)
    ax.text(0.15, verify_y + 0.06, 'Identity\nVerification\n• MFA\n• Continuous Auth',
            ha='center', va='center', fontsize=9,
            transform=ax.transAxes)

    # Device Trust
    device_box = FancyBboxPatch(
        (0.28, verify_y), 0.2, 0.12,
        boxstyle="round,pad=0.01",
        edgecolor=color_device, facecolor=color_device,
        linewidth=2, alpha=0.3, transform=ax.transAxes
    )
    ax.add_patch(device_box)
    ax.text(0.38, verify_y + 0.06, 'Device Trust\nAssessment\n• Posture\n• Compliance',
            ha='center', va='center', fontsize=9,
            transform=ax.transAxes)

    # Network Context
    network_box = FancyBboxPatch(
        (0.51, verify_y), 0.2, 0.12,
        boxstyle="round,pad=0.01",
        edgecolor=color_network, facecolor=color_network,
        linewidth=2, alpha=0.3, transform=ax.transAxes
    )
    ax.add_patch(network_box)
    ax.text(0.61, verify_y + 0.06, 'Network\nMicro-Segmentation\n• Isolation\n• Traffic Control',
            ha='center', va='center', fontsize=9,
            transform=ax.transAxes)

    # Monitoring
    monitor_box = FancyBboxPatch(
        (0.74, verify_y), 0.2, 0.12,
        boxstyle="round,pad=0.01",
        edgecolor=color_monitoring, facecolor=color_monitoring,
        linewidth=2, alpha=0.3, transform=ax.transAxes
    )
    ax.add_patch(monitor_box)
    ax.text(0.84, verify_y + 0.06, 'Continuous\nMonitoring\n• Analytics\n• Threat Detection',
            ha='center', va='center', fontsize=9,
            transform=ax.transAxes)

    # Layer 3: Data Plane
    data_y = 0.42

    # User
    user_circle = plt.Circle((0.15, data_y), 0.04,
                             color=color_identity, alpha=0.5,
                             transform=ax.transAxes)
    ax.add_patch(user_circle)
    ax.text(0.15, data_y - 0.08, 'User',
            ha='center', va='top', fontsize=10,
            transform=ax.transAxes)

    # Device
    device_rect = FancyBboxPatch(
        (0.35, data_y - 0.04), 0.1, 0.08,
        boxstyle="round,pad=0.005",
        edgecolor=color_device, facecolor=color_device,
        linewidth=2, alpha=0.4, transform=ax.transAxes
    )
    ax.add_patch(device_rect)
    ax.text(0.4, data_y, 'Device',
            ha='center', va='center', fontsize=10,
            transform=ax.transAxes)

    # Network segments
    segments = [
        (0.6, data_y + 0.1, 'DMZ'),
        (0.7, data_y, 'Web Tier'),
        (0.8, data_y + 0.1, 'App Tier'),
        (0.9, data_y, 'Data Tier')
    ]

    for x, y, label in segments:
        seg_box = FancyBboxPatch(
            (x - 0.04, y - 0.03), 0.08, 0.06,
            boxstyle="round,pad=0.003",
            edgecolor=color_network, facecolor=color_network,
            linewidth=1.5, alpha=0.3, transform=ax.transAxes
        )
        ax.add_patch(seg_box)
        ax.text(x, y, label, ha='center', va='center',
                fontsize=8, transform=ax.transAxes)

    # Layer 4: Resources
    resource_y = 0.2

    resources = [
        (0.2, 'Database'),
        (0.4, 'API'),
        (0.6, 'Application'),
        (0.8, 'Files')
    ]

    for x, label in resources:
        res_box = FancyBboxPatch(
            (x - 0.06, resource_y - 0.03), 0.12, 0.06,
            boxstyle="round,pad=0.005",
            edgecolor=color_data, facecolor=color_data,
            linewidth=2, alpha=0.3, transform=ax.transAxes
        )
        ax.add_patch(res_box)
        ax.text(x, resource_y, label, ha='center', va='center',
                fontsize=9, transform=ax.transAxes)

    # Add arrows showing flow
    arrow_props = dict(
        arrowstyle='->', lw=2, color='black',
        alpha=0.5, connectionstyle="arc3,rad=0.1"
    )

    # Policy engine to verification layer
    ax.annotate('', xy=(0.15, verify_y + 0.12), xytext=(0.4, control_y),
                arrowprops=arrow_props, transform=ax.transAxes)

    # User to device
    ax.annotate('', xy=(0.35, data_y), xytext=(0.19, data_y),
                arrowprops=arrow_props, transform=ax.transAxes)

    # Device to network
    ax.annotate('', xy=(0.6, data_y), xytext=(0.45, data_y),
                arrowprops=arrow_props, transform=ax.transAxes)

    # Network to resources
    ax.annotate('', xy=(0.5, resource_y + 0.06), xytext=(0.7, data_y - 0.04),
                arrowprops=arrow_props, transform=ax.transAxes)

    # Add principles text box
    principles_text = """
    ZERO TRUST PRINCIPLES:

    ✓ Verify Explicitly
       - Always authenticate and authorize

    ✓ Least Privilege Access
       - Limit access with JIT/JEA

    ✓ Assume Breach
       - Minimize blast radius
       - Segment access
       - Verify end-to-end encryption
    """

    props = dict(boxstyle='round', facecolor='wheat', alpha=0.3)
    ax.text(0.02, 0.12, principles_text,
            fontsize=8, verticalalignment='bottom',
            bbox=props, family='monospace',
            transform=ax.transAxes)

    ax.set_xlim(0, 1)
    ax.set_ylim(0, 1)
    ax.axis('off')

    plt.tight_layout()

    if save_path:
        plt.savefig(save_path, dpi=300, bbox_inches='tight')

    return fig


def generate_traditional_vs_zero_trust_diagram(save_path: str = None):
    """
    Generate comparison diagram: Traditional Perimeter vs Zero Trust

    Args:
        save_path: Optional path to save the figure
    """
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(16, 8))

    # Traditional Perimeter Security
    ax1.set_title('Traditional Perimeter Security\n("Castle and Moat")',
                  fontsize=14, fontweight='bold', pad=20)

    # Firewall (the moat)
    firewall = FancyBboxPatch(
        (0.15, 0.4), 0.7, 0.4,
        boxstyle="round,pad=0.02",
        edgecolor='red', facecolor='none',
        linewidth=4, linestyle='--',
        transform=ax1.transAxes
    )
    ax1.add_patch(firewall)
    ax1.text(0.5, 0.85, 'FIREWALL PERIMETER',
             ha='center', fontsize=10, fontweight='bold',
             color='red', transform=ax1.transAxes)

    # Trusted internal network (the castle)
    internal = FancyBboxPatch(
        (0.25, 0.5), 0.5, 0.25,
        boxstyle="round,pad=0.01",
        edgecolor='green', facecolor='lightgreen',
        linewidth=2, alpha=0.3,
        transform=ax1.transAxes
    )
    ax1.add_patch(internal)
    ax1.text(0.5, 0.625, 'Trusted Internal Network\n(Unrestricted Access)',
             ha='center', va='center', fontsize=9,
             transform=ax1.transAxes)

    # External users
    ax1.text(0.05, 0.6, '🌐\nExternal',
             ha='center', fontsize=10, transform=ax1.transAxes)

    # Internal resources
    for i, (x, label) in enumerate([(0.35, 'DB'), (0.5, 'Server'), (0.65, 'Files')]):
        res = plt.Circle((x, 0.55), 0.03,
                        color='blue', alpha=0.5,
                        transform=ax1.transAxes)
        ax1.add_patch(res)
        ax1.text(x, 0.55, label, ha='center', va='center',
                fontsize=8, transform=ax1.transAxes)

    # Problems
    problems = """
    PROBLEMS:

    ❌ Implicit trust inside perimeter
    ❌ Lateral movement unrestricted
    ❌ Single point of failure
    ❌ VPN = full network access
    ❌ Weak insider threat protection
    ❌ Binary trust model
    """

    ax1.text(0.5, 0.2, problems,
             ha='center', fontsize=9, color='red',
             family='monospace', transform=ax1.transAxes)

    ax1.set_xlim(0, 1)
    ax1.set_ylim(0, 1)
    ax1.axis('off')

    # Zero Trust Architecture
    ax2.set_title('Zero Trust Architecture\n("Never Trust, Always Verify")',
                  fontsize=14, fontweight='bold', pad=20)

    # Micro-segments
    segments = [
        (0.2, 0.7, 'Segment 1'),
        (0.5, 0.7, 'Segment 2'),
        (0.8, 0.7, 'Segment 3'),
        (0.35, 0.45, 'Segment 4'),
        (0.65, 0.45, 'Segment 5'),
    ]

    for x, y, label in segments:
        seg = FancyBboxPatch(
            (x - 0.08, y - 0.06), 0.16, 0.12,
            boxstyle="round,pad=0.005",
            edgecolor='purple', facecolor='lavender',
            linewidth=2, alpha=0.5,
            transform=ax2.transAxes
        )
        ax2.add_patch(seg)
        ax2.text(x, y, label, ha='center', va='center',
                fontsize=8, transform=ax2.transAxes)

    # Policy engine in center
    policy = plt.Circle((0.5, 0.55), 0.06,
                       color='darkblue', alpha=0.7,
                       transform=ax2.transAxes)
    ax2.add_patch(policy)
    ax2.text(0.5, 0.55, 'Policy\nEngine',
            ha='center', va='center', fontsize=8,
            color='white', fontweight='bold',
            transform=ax2.transAxes)

    # Verification gates
    for x, y in [(0.3, 0.6), (0.7, 0.6), (0.4, 0.35), (0.6, 0.35)]:
        gate = FancyBboxPatch(
            (x - 0.02, y - 0.015), 0.04, 0.03,
            boxstyle="round,pad=0.002",
            edgecolor='orange', facecolor='yellow',
            linewidth=1.5, alpha=0.6,
            transform=ax2.transAxes
        )
        ax2.add_patch(gate)
        ax2.text(x, y, '🔒', ha='center', va='center',
                fontsize=6, transform=ax2.transAxes)

    # Benefits
    benefits = """
    BENEFITS:

    ✓ Verify every access request
    ✓ Least privilege access
    ✓ Micro-segmentation limits blast radius
    ✓ Continuous monitoring & validation
    ✓ Context-aware access control
    ✓ Strong insider threat protection
    """

    ax2.text(0.5, 0.15, benefits,
             ha='center', fontsize=9, color='green',
             family='monospace', transform=ax2.transAxes)

    ax2.set_xlim(0, 1)
    ax2.set_ylim(0, 1)
    ax2.axis('off')

    plt.tight_layout()

    if save_path:
        plt.savefig(save_path, dpi=300, bbox_inches='tight')

    return fig


def generate_access_flow_diagram(save_path: str = None):
    """
    Generate Zero Trust access request flow diagram

    Args:
        save_path: Optional path to save the figure
    """
    fig, ax = plt.subplots(figsize=(14, 10))

    fig.suptitle('Zero Trust Access Request Flow',
                 fontsize=16, fontweight='bold', y=0.98)

    steps = [
        (0.5, 0.9, "1. Access Request\n(User + Device + Resource)", '#3498db'),
        (0.5, 0.78, "2. Identity Verification\n(MFA, Continuous Auth)", '#2ecc71'),
        (0.5, 0.66, "3. Device Trust Assessment\n(Posture, Compliance)", '#e67e22'),
        (0.5, 0.54, "4. Calculate Trust Score\n(User + Device)", '#9b59b6'),
        (0.5, 0.42, "5. Policy Evaluation\n(ABAC, Least Privilege)", '#e74c3c'),
        (0.5, 0.30, "6. Network Segmentation Check\n(Micro-segment Policies)", '#1abc9c'),
        (0.5, 0.18, "7. Access Decision\n(Allow / Deny / Challenge)", '#f39c12'),
    ]

    for x, y, text, color in steps:
        box = FancyBboxPatch(
            (x - 0.15, y - 0.04), 0.3, 0.08,
            boxstyle="round,pad=0.01",
            edgecolor=color, facecolor=color,
            linewidth=2, alpha=0.3,
            transform=ax.transAxes
        )
        ax.add_patch(box)
        ax.text(x, y, text, ha='center', va='center',
                fontsize=10, fontweight='bold',
                transform=ax.transAxes)

    # Add arrows between steps
    for i in range(len(steps) - 1):
        y1 = steps[i][1] - 0.04
        y2 = steps[i + 1][1] + 0.04
        ax.annotate('', xy=(0.5, y2), xytext=(0.5, y1),
                   arrowprops=dict(arrowstyle='->', lw=2, color='black'),
                   transform=ax.transAxes)

    # Add continuous monitoring loop
    loop_arrow = FancyArrowPatch(
        (0.7, 0.5), (0.7, 0.7),
        arrowstyle='->', mutation_scale=20,
        lw=2, color='red', linestyle='--',
        transform=ax.transAxes
    )
    ax.add_patch(loop_arrow)
    ax.text(0.78, 0.6, 'Continuous\nMonitoring\n& Re-validation',
            ha='left', va='center', fontsize=9, color='red',
            fontweight='bold', transform=ax.transAxes)

    ax.set_xlim(0, 1)
    ax.set_ylim(0, 1)
    ax.axis('off')

    plt.tight_layout()

    if save_path:
        plt.savefig(save_path, dpi=300, bbox_inches='tight')

    return fig
