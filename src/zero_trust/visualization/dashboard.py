"""
Monitoring Dashboard
Provides visualization and monitoring capabilities for the Zero Trust simulator
"""
import matplotlib.pyplot as plt
import matplotlib.patches as mpatches
from datetime import datetime
from typing import Dict, List
import networkx as nx


class ZeroTrustDashboard:
    """
    Visualization dashboard for Zero Trust metrics and monitoring
    """

    def __init__(self):
        self.figures = []

    def plot_access_decisions(self, stats: Dict, save_path: str = None):
        """
        Plot access decision statistics

        Args:
            stats: Access statistics from policy engine
            save_path: Optional path to save the figure
        """
        fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(14, 6))

        # Pie chart of decisions
        labels = ['Allowed', 'Denied', 'Challenged']
        sizes = [
            stats.get('allowed', 0),
            stats.get('denied', 0),
            stats.get('challenged', 0)
        ]
        colors = ['#2ecc71', '#e74c3c', '#f39c12']
        explode = (0.1, 0, 0)

        ax1.pie(sizes, explode=explode, labels=labels, colors=colors,
                autopct='%1.1f%%', shadow=True, startangle=90)
        ax1.set_title('Access Decisions Distribution', fontsize=14, fontweight='bold')

        # Bar chart
        categories = labels
        values = sizes
        ax2.bar(categories, values, color=colors)
        ax2.set_ylabel('Count', fontsize=12)
        ax2.set_title('Access Decisions Count', fontsize=14, fontweight='bold')
        ax2.grid(axis='y', alpha=0.3)

        plt.tight_layout()

        if save_path:
            plt.savefig(save_path, dpi=300, bbox_inches='tight')

        self.figures.append(fig)
        return fig

    def plot_network_segments(
        self,
        segment_map: Dict,
        save_path: str = None
    ):
        """
        Visualize network micro-segmentation

        Args:
            segment_map: Segment map from micro-segmentation engine
            save_path: Optional path to save the figure
        """
        fig, ax = plt.subplots(figsize=(12, 8))

        # Create directed graph
        G = nx.DiGraph()

        # Add nodes
        for seg_id, seg_info in segment_map['segments'].items():
            G.add_node(
                seg_id,
                label=seg_info['name'],
                trust_zone=seg_info['trust_zone']
            )

        # Add edges
        for connection in segment_map['connections']:
            G.add_edge(connection['source'], connection['destination'])

        # Layout
        pos = nx.spring_layout(G, k=2, iterations=50)

        # Node colors based on trust zone
        trust_zone_colors = {
            'low_trust': '#e74c3c',
            'medium_trust': '#f39c12',
            'high_trust': '#2ecc71',
            'default': '#3498db'
        }

        node_colors = []
        for node in G.nodes():
            trust_zone = G.nodes[node].get('trust_zone', 'default')
            node_colors.append(trust_zone_colors.get(trust_zone, '#95a5a6'))

        # Draw network
        nx.draw_networkx_nodes(
            G, pos, node_color=node_colors, node_size=3000, alpha=0.9, ax=ax
        )
        nx.draw_networkx_labels(
            G, pos,
            labels={node: G.nodes[node].get('label', node[:8])
                    for node in G.nodes()},
            font_size=10,
            font_weight='bold',
            ax=ax
        )
        nx.draw_networkx_edges(
            G, pos, edge_color='#34495e', arrows=True,
            arrowsize=20, arrowstyle='->', width=2, alpha=0.6, ax=ax
        )

        # Legend
        legend_elements = [
            mpatches.Patch(color='#e74c3c', label='Low Trust Zone'),
            mpatches.Patch(color='#f39c12', label='Medium Trust Zone'),
            mpatches.Patch(color='#2ecc71', label='High Trust Zone'),
            mpatches.Patch(color='#3498db', label='Default Zone')
        ]
        ax.legend(handles=legend_elements, loc='upper right')

        ax.set_title('Network Micro-Segmentation Map',
                     fontsize=16, fontweight='bold', pad=20)
        ax.axis('off')

        plt.tight_layout()

        if save_path:
            plt.savefig(save_path, dpi=300, bbox_inches='tight')

        self.figures.append(fig)
        return fig

    def plot_device_health(self, fleet_report: Dict, save_path: str = None):
        """
        Plot device fleet health metrics

        Args:
            fleet_report: Fleet health report from device assessor
            save_path: Optional path to save the figure
        """
        fig, ((ax1, ax2), (ax3, ax4)) = plt.subplots(2, 2, figsize=(14, 10))

        # Device posture distribution
        posture_labels = ['Compliant', 'Non-Compliant', 'Compromised', 'Unknown']
        posture_values = [
            fleet_report.get('compliant_devices', 0),
            fleet_report.get('non_compliant_devices', 0),
            fleet_report.get('compromised_devices', 0),
            fleet_report.get('unknown_devices', 0)
        ]
        colors = ['#2ecc71', '#f39c12', '#e74c3c', '#95a5a6']

        ax1.pie(posture_values, labels=posture_labels, colors=colors,
                autopct='%1.1f%%', startangle=90)
        ax1.set_title('Device Posture Distribution', fontsize=12, fontweight='bold')

        # Fleet health gauge
        compliance_rate = fleet_report.get('compliance_rate', 0) * 100
        ax2.barh(['Compliance Rate'], [compliance_rate],
                 color=self._get_health_color(compliance_rate))
        ax2.set_xlim(0, 100)
        ax2.set_xlabel('Percentage', fontsize=10)
        ax2.set_title(f'Fleet Health: {fleet_report.get("fleet_health", "unknown").title()}',
                      fontsize=12, fontweight='bold')
        ax2.grid(axis='x', alpha=0.3)

        # Trust score
        avg_trust = fleet_report.get('average_trust_score', 0) * 100
        ax3.barh(['Average Trust Score'], [avg_trust],
                 color=self._get_health_color(avg_trust))
        ax3.set_xlim(0, 100)
        ax3.set_xlabel('Score', fontsize=10)
        ax3.set_title('Average Device Trust Score', fontsize=12, fontweight='bold')
        ax3.grid(axis='x', alpha=0.3)

        # Devices needing attention
        total = fleet_report.get('total_devices', 0)
        needs_attention = fleet_report.get('devices_needing_attention', 0)
        healthy = total - needs_attention

        ax4.bar(['Healthy', 'Needs Attention'],
                [healthy, needs_attention],
                color=['#2ecc71', '#e74c3c'])
        ax4.set_ylabel('Device Count', fontsize=10)
        ax4.set_title('Devices Requiring Action', fontsize=12, fontweight='bold')
        ax4.grid(axis='y', alpha=0.3)

        plt.tight_layout()

        if save_path:
            plt.savefig(save_path, dpi=300, bbox_inches='tight')

        self.figures.append(fig)
        return fig

    def plot_risk_trends(
        self,
        access_logs: List,
        save_path: str = None
    ):
        """
        Plot risk score trends over time

        Args:
            access_logs: List of access logs
            save_path: Optional path to save the figure
        """
        if not access_logs:
            return None

        fig, (ax1, ax2) = plt.subplots(2, 1, figsize=(14, 10))

        # Extract risk scores and timestamps
        timestamps = [log.timestamp for log in access_logs]
        risk_scores = [log.risk_score for log in access_logs]

        # Risk scores over time
        ax1.plot(timestamps, risk_scores, marker='o', linestyle='-',
                 color='#3498db', linewidth=2, markersize=6)
        ax1.axhline(y=0.7, color='r', linestyle='--',
                    label='High Risk Threshold', alpha=0.7)
        ax1.axhline(y=0.4, color='orange', linestyle='--',
                    label='Medium Risk Threshold', alpha=0.7)
        ax1.fill_between(timestamps, risk_scores, alpha=0.3, color='#3498db')
        ax1.set_ylabel('Risk Score', fontsize=12)
        ax1.set_title('Risk Score Trends', fontsize=14, fontweight='bold')
        ax1.legend()
        ax1.grid(True, alpha=0.3)

        # Risk distribution histogram
        ax2.hist(risk_scores, bins=20, color='#3498db', alpha=0.7, edgecolor='black')
        ax2.axvline(x=0.7, color='r', linestyle='--',
                    label='High Risk', alpha=0.7)
        ax2.axvline(x=0.4, color='orange', linestyle='--',
                    label='Medium Risk', alpha=0.7)
        ax2.set_xlabel('Risk Score', fontsize=12)
        ax2.set_ylabel('Frequency', fontsize=12)
        ax2.set_title('Risk Score Distribution', fontsize=14, fontweight='bold')
        ax2.legend()
        ax2.grid(True, alpha=0.3)

        plt.tight_layout()

        if save_path:
            plt.savefig(save_path, dpi=300, bbox_inches='tight')

        self.figures.append(fig)
        return fig

    def plot_traffic_analysis(
        self,
        traffic_stats: Dict,
        save_path: str = None
    ):
        """
        Plot traffic analysis metrics

        Args:
            traffic_stats: Traffic statistics from analyzer
            save_path: Optional path to save the figure
        """
        fig, ((ax1, ax2), (ax3, ax4)) = plt.subplots(2, 2, figsize=(14, 10))

        # Traffic flow status
        allowed = traffic_stats.get('allowed_flows', 0)
        blocked = traffic_stats.get('blocked_flows', 0)

        ax1.pie([allowed, blocked],
                labels=['Allowed', 'Blocked'],
                colors=['#2ecc71', '#e74c3c'],
                autopct='%1.1f%%',
                startangle=90)
        ax1.set_title('Traffic Flow Status', fontsize=12, fontweight='bold')

        # Total bytes transferred
        total_bytes = traffic_stats.get('total_bytes', 0)
        total_gb = total_bytes / (1024**3)  # Convert to GB

        ax2.bar(['Total Traffic'], [total_gb], color='#3498db')
        ax2.set_ylabel('Gigabytes (GB)', fontsize=10)
        ax2.set_title('Total Data Transferred', fontsize=12, fontweight='bold')
        ax2.grid(axis='y', alpha=0.3)

        # Unique sources and destinations
        sources = traffic_stats.get('unique_sources', 0)
        destinations = traffic_stats.get('unique_destinations', 0)

        ax3.bar(['Sources', 'Destinations'],
                [sources, destinations],
                color=['#9b59b6', '#e67e22'])
        ax3.set_ylabel('Count', fontsize=10)
        ax3.set_title('Unique IPs', fontsize=12, fontweight='bold')
        ax3.grid(axis='y', alpha=0.3)

        # Threats and anomalies
        anomalies = traffic_stats.get('anomalies_detected', 0)
        threats = traffic_stats.get('threats_detected', 0)

        ax4.bar(['Anomalies', 'Threats'],
                [anomalies, threats],
                color=['#f39c12', '#e74c3c'])
        ax4.set_ylabel('Count', fontsize=10)
        ax4.set_title('Security Events Detected', fontsize=12, fontweight='bold')
        ax4.grid(axis='y', alpha=0.3)

        plt.tight_layout()

        if save_path:
            plt.savefig(save_path, dpi=300, bbox_inches='tight')

        self.figures.append(fig)
        return fig

    def create_comprehensive_dashboard(
        self,
        dashboard_data: Dict,
        save_path: str = None
    ):
        """
        Create a comprehensive dashboard with all metrics

        Args:
            dashboard_data: Complete dashboard data from simulator
            save_path: Optional path to save the figure
        """
        fig = plt.figure(figsize=(18, 12))
        gs = fig.add_gridspec(3, 3, hspace=0.3, wspace=0.3)

        # Access control metrics
        ax1 = fig.add_subplot(gs[0, 0])
        access_stats = dashboard_data.get('access_control', {})
        allowed = access_stats.get('allowed', 0)
        denied = access_stats.get('denied', 0)
        challenged = access_stats.get('challenged', 0)

        if allowed + denied + challenged > 0:
            ax1.pie([allowed, denied, challenged],
                    labels=['Allowed', 'Denied', 'Challenged'],
                    colors=['#2ecc71', '#e74c3c', '#f39c12'],
                    autopct='%1.0f%%')
        ax1.set_title('Access Decisions', fontsize=11, fontweight='bold')

        # Device health
        ax2 = fig.add_subplot(gs[0, 1])
        fleet = dashboard_data.get('device_fleet', {})
        compliance_rate = fleet.get('compliance_rate', 0) * 100

        ax2.barh(['Compliance'], [compliance_rate],
                 color=self._get_health_color(compliance_rate))
        ax2.set_xlim(0, 100)
        ax2.set_title('Device Compliance', fontsize=11, fontweight='bold')
        ax2.set_xlabel('Percentage')

        # Traffic summary
        ax3 = fig.add_subplot(gs[0, 2])
        traffic = dashboard_data.get('traffic_analysis', {})
        traffic_allowed = traffic.get('allowed_flows', 0)
        traffic_blocked = traffic.get('blocked_flows', 0)

        if traffic_allowed + traffic_blocked > 0:
            ax3.bar(['Allowed', 'Blocked'],
                    [traffic_allowed, traffic_blocked],
                    color=['#2ecc71', '#e74c3c'])
        ax3.set_title('Traffic Flows', fontsize=11, fontweight='bold')
        ax3.set_ylabel('Count')

        # Simulation stats
        ax4 = fig.add_subplot(gs[1, :])
        sim_stats = dashboard_data.get('simulation_stats', {})

        stats_text = f"""
        ZERO TRUST SECURITY POSTURE OVERVIEW

        Total Access Requests: {sim_stats.get('access_requests_processed', 0)}
        Registered Users: {sim_stats.get('total_users', 0)}
        Registered Devices: {sim_stats.get('total_devices', 0)}
        Protected Resources: {sim_stats.get('total_resources', 0)}
        Network Segments: {sim_stats.get('total_segments', 0)}

        Average Risk Score: {access_stats.get('average_risk_score', 0):.2f}
        Device Fleet Health: {fleet.get('fleet_health', 'unknown').title()}
        Traffic Anomalies Detected: {traffic.get('anomalies_detected', 0)}
        """

        ax4.text(0.5, 0.5, stats_text, transform=ax4.transAxes,
                fontsize=11, verticalalignment='center',
                horizontalalignment='center',
                bbox=dict(boxstyle='round', facecolor='wheat', alpha=0.3),
                family='monospace')
        ax4.axis('off')

        # Risk indicators
        ax5 = fig.add_subplot(gs[2, 0])
        avg_risk = access_stats.get('average_risk_score', 0) * 100
        ax5.barh(['Risk Level'], [avg_risk],
                 color=self._get_risk_color(avg_risk))
        ax5.set_xlim(0, 100)
        ax5.set_title('Average Risk Score', fontsize=11, fontweight='bold')
        ax5.set_xlabel('Score')

        # Network segmentation
        ax6 = fig.add_subplot(gs[2, 1])
        seg_stats = dashboard_data.get('network_segmentation', {})
        seg_allowed = seg_stats.get('allowed_flows', 0)
        seg_blocked = seg_stats.get('blocked_flows', 0)

        if seg_allowed + seg_blocked > 0:
            ax6.pie([seg_allowed, seg_blocked],
                    labels=['Allowed', 'Blocked'],
                    colors=['#2ecc71', '#e74c3c'],
                    autopct='%1.0f%%')
        ax6.set_title('Segmentation Policy', fontsize=11, fontweight='bold')

        # Authentication events
        ax7 = fig.add_subplot(gs[2, 2])
        auth_stats = dashboard_data.get('authentication', {})
        total_events = auth_stats.get('total_events', 0)
        users_reg = auth_stats.get('users_registered', 0)
        devices_reg = auth_stats.get('devices_registered', 0)

        ax7.bar(['Auth Events', 'Users', 'Devices'],
                [total_events, users_reg, devices_reg],
                color=['#3498db', '#9b59b6', '#e67e22'])
        ax7.set_title('Authentication Overview', fontsize=11, fontweight='bold')
        ax7.set_ylabel('Count')

        fig.suptitle('Zero Trust Network Architecture - Security Dashboard',
                     fontsize=16, fontweight='bold', y=0.98)

        if save_path:
            plt.savefig(save_path, dpi=300, bbox_inches='tight')

        self.figures.append(fig)
        return fig

    def _get_health_color(self, percentage: float) -> str:
        """Get color based on health percentage"""
        if percentage >= 80:
            return '#2ecc71'  # Green
        elif percentage >= 60:
            return '#f39c12'  # Orange
        else:
            return '#e74c3c'  # Red

    def _get_risk_color(self, risk: float) -> str:
        """Get color based on risk score"""
        if risk < 40:
            return '#2ecc71'  # Green - Low risk
        elif risk < 70:
            return '#f39c12'  # Orange - Medium risk
        else:
            return '#e74c3c'  # Red - High risk

    def close_all(self):
        """Close all open figures"""
        plt.close('all')
        self.figures = []
