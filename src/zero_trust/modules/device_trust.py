"""
Device Trust Assessment Module
Implements device posture checking and trust scoring
"""
from typing import Dict, List, Optional
from datetime import datetime, timedelta
from ..core.models import Device, DevicePosture


class DeviceTrustAssessor:
    """
    Assesses device security posture and trust level
    Implements continuous device verification
    """

    def __init__(self):
        self.devices: Dict[str, Device] = {}
        self.scan_history: List[Dict] = []
        self.compliance_requirements = self._get_default_compliance_requirements()

    def _get_default_compliance_requirements(self) -> Dict:
        """Define default compliance requirements for devices"""
        return {
            "os_version": {
                "windows": ["10", "11"],
                "macos": ["12", "13", "14"],
                "linux": ["ubuntu-20.04", "ubuntu-22.04", "debian-11", "debian-12"],
                "ios": ["15", "16", "17"],
                "android": ["12", "13", "14"]
            },
            "patch_window_days": 30,  # Patches must be applied within 30 days
            "antivirus_required": True,
            "encryption_required": True,
            "min_password_length": 12,
            "firewall_required": True,
            "auto_lock_timeout_minutes": 15
        }

    def register_device(self, device: Device) -> Device:
        """Register a device for trust assessment"""
        self.devices[device.device_id] = device
        # Perform initial assessment
        self.assess_device(device)
        return device

    def assess_device(self, device: Device) -> Dict:
        """
        Perform comprehensive device trust assessment

        Returns:
            Assessment report with findings and recommendations
        """
        assessment = {
            "device_id": device.device_id,
            "timestamp": datetime.now(),
            "findings": [],
            "compliance_issues": [],
            "recommendations": [],
            "previous_posture": device.posture,
            "new_posture": DevicePosture.UNKNOWN,
            "trust_score": 0.0,
            "compliance_score": 0.0
        }

        # Check patches
        if not device.patches_up_to_date:
            assessment["compliance_issues"].append("Security patches not up to date")
            assessment["recommendations"].append("Apply latest security patches")
        else:
            assessment["findings"].append("Security patches are current")

        # Check antivirus
        if self.compliance_requirements["antivirus_required"]:
            if not device.antivirus_active:
                assessment["compliance_issues"].append("Antivirus not active")
                assessment["recommendations"].append("Install and activate antivirus software")
            else:
                assessment["findings"].append("Antivirus is active and running")

        # Check encryption
        if self.compliance_requirements["encryption_required"]:
            if not device.encryption_enabled:
                assessment["compliance_issues"].append("Disk encryption not enabled")
                assessment["recommendations"].append("Enable full disk encryption")
            else:
                assessment["findings"].append("Disk encryption is enabled")

        # Check OS version
        if device.os_version != "unknown":
            os_compliant = self._check_os_compliance(device.os_version)
            if not os_compliant:
                assessment["compliance_issues"].append(f"OS version {device.os_version} is not compliant")
                assessment["recommendations"].append("Update to a supported OS version")
            else:
                assessment["findings"].append(f"OS version {device.os_version} is compliant")

        # Check last scan time
        if device.last_scan:
            scan_age = datetime.now() - device.last_scan
            if scan_age > timedelta(hours=24):
                assessment["compliance_issues"].append("Device scan is outdated (>24 hours)")
                assessment["recommendations"].append("Perform a new device security scan")

        # Calculate compliance score
        total_checks = 4  # patches, antivirus, encryption, OS version
        passed_checks = total_checks - len(assessment["compliance_issues"])
        assessment["compliance_score"] = passed_checks / total_checks

        # Update device compliance score
        device.compliance_score = assessment["compliance_score"]

        # Determine device posture
        if len(assessment["compliance_issues"]) == 0:
            device.posture = DevicePosture.COMPLIANT
        elif len(assessment["compliance_issues"]) <= 2:
            device.posture = DevicePosture.NON_COMPLIANT
        else:
            device.posture = DevicePosture.COMPROMISED

        assessment["new_posture"] = device.posture

        # Calculate trust score
        trust_score = device.calculate_trust_score()
        assessment["trust_score"] = trust_score

        # Update last scan time
        device.last_scan = datetime.now()

        # Store assessment in history
        self.scan_history.append(assessment)

        return assessment

    def _check_os_compliance(self, os_version: str) -> bool:
        """Check if OS version meets compliance requirements"""
        os_version_lower = os_version.lower()

        for os_type, allowed_versions in self.compliance_requirements["os_version"].items():
            for allowed in allowed_versions:
                if allowed.lower() in os_version_lower:
                    return True

        return False

    def continuous_monitoring(self, device: Device) -> Dict:
        """
        Perform continuous monitoring of device posture

        Returns:
            Monitoring result with any changes or issues detected
        """
        result = {
            "device_id": device.device_id,
            "timestamp": datetime.now(),
            "changes_detected": [],
            "new_issues": [],
            "status": "stable"
        }

        # Check if device is in the registry
        if device.device_id not in self.devices:
            result["status"] = "unregistered"
            result["new_issues"].append("Device not registered for monitoring")
            return result

        previous_device = self.devices[device.device_id]

        # Check for posture changes
        if device.posture != previous_device.posture:
            result["changes_detected"].append(
                f"Posture changed from {previous_device.posture.value} to {device.posture.value}"
            )

        # Check for security control changes
        if device.antivirus_active != previous_device.antivirus_active:
            if not device.antivirus_active:
                result["new_issues"].append("Antivirus was disabled")
                result["status"] = "degraded"
            else:
                result["changes_detected"].append("Antivirus was enabled")

        if device.encryption_enabled != previous_device.encryption_enabled:
            if not device.encryption_enabled:
                result["new_issues"].append("Encryption was disabled")
                result["status"] = "critical"
            else:
                result["changes_detected"].append("Encryption was enabled")

        if device.patches_up_to_date != previous_device.patches_up_to_date:
            if not device.patches_up_to_date:
                result["new_issues"].append("Device patches are no longer current")
                result["status"] = "degraded"
            else:
                result["changes_detected"].append("Security patches were applied")

        # Update stored device state
        self.devices[device.device_id] = device

        # If new issues detected, trigger reassessment
        if result["new_issues"]:
            self.assess_device(device)

        return result

    def get_device_risk_profile(self, device: Device) -> Dict:
        """
        Generate a comprehensive risk profile for a device

        Returns:
            Risk profile with categorized risks and mitigation strategies
        """
        risk_profile = {
            "device_id": device.device_id,
            "overall_risk": "low",
            "risk_score": 0.0,
            "risk_categories": {
                "configuration": {"score": 0.0, "issues": []},
                "vulnerability": {"score": 0.0, "issues": []},
                "behavioral": {"score": 0.0, "issues": []},
                "compliance": {"score": 0.0, "issues": []}
            },
            "mitigation_strategies": []
        }

        # Configuration risks
        if not device.encryption_enabled:
            risk_profile["risk_categories"]["configuration"]["issues"].append(
                "No disk encryption - data at risk if device is lost/stolen"
            )
            risk_profile["risk_categories"]["configuration"]["score"] += 0.4

        if not device.antivirus_active:
            risk_profile["risk_categories"]["configuration"]["issues"].append(
                "No active antivirus - vulnerable to malware"
            )
            risk_profile["risk_categories"]["configuration"]["score"] += 0.3

        # Vulnerability risks
        if not device.patches_up_to_date:
            risk_profile["risk_categories"]["vulnerability"]["issues"].append(
                "Outdated patches - vulnerable to known exploits"
            )
            risk_profile["risk_categories"]["vulnerability"]["score"] += 0.5

        # Compliance risks
        if device.posture == DevicePosture.NON_COMPLIANT:
            risk_profile["risk_categories"]["compliance"]["issues"].append(
                "Device does not meet compliance requirements"
            )
            risk_profile["risk_categories"]["compliance"]["score"] += 0.3
        elif device.posture == DevicePosture.COMPROMISED:
            risk_profile["risk_categories"]["compliance"]["issues"].append(
                "Device may be compromised - immediate action required"
            )
            risk_profile["risk_categories"]["compliance"]["score"] += 0.9

        # Calculate overall risk score
        total_risk = sum(
            cat["score"] for cat in risk_profile["risk_categories"].values()
        )
        risk_profile["risk_score"] = min(total_risk / 4, 1.0)

        # Determine overall risk level
        if risk_profile["risk_score"] < 0.3:
            risk_profile["overall_risk"] = "low"
        elif risk_profile["risk_score"] < 0.6:
            risk_profile["overall_risk"] = "medium"
        else:
            risk_profile["overall_risk"] = "high"

        # Generate mitigation strategies
        if not device.encryption_enabled:
            risk_profile["mitigation_strategies"].append(
                "Enable full disk encryption (BitLocker, FileVault, LUKS)"
            )

        if not device.antivirus_active:
            risk_profile["mitigation_strategies"].append(
                "Install and activate endpoint protection software"
            )

        if not device.patches_up_to_date:
            risk_profile["mitigation_strategies"].append(
                "Apply all pending security patches and enable automatic updates"
            )

        if device.posture in [DevicePosture.NON_COMPLIANT, DevicePosture.COMPROMISED]:
            risk_profile["mitigation_strategies"].append(
                "Quarantine device and perform full security assessment"
            )

        return risk_profile

    def get_fleet_health_report(self) -> Dict:
        """
        Generate a health report for the entire device fleet

        Returns:
            Fleet-wide statistics and recommendations
        """
        total_devices = len(self.devices)

        if total_devices == 0:
            return {
                "total_devices": 0,
                "compliant_devices": 0,
                "non_compliant_devices": 0,
                "compromised_devices": 0,
                "average_trust_score": 0.0,
                "fleet_health": "unknown"
            }

        compliant = sum(
            1 for d in self.devices.values()
            if d.posture == DevicePosture.COMPLIANT
        )
        non_compliant = sum(
            1 for d in self.devices.values()
            if d.posture == DevicePosture.NON_COMPLIANT
        )
        compromised = sum(
            1 for d in self.devices.values()
            if d.posture == DevicePosture.COMPROMISED
        )

        avg_trust = sum(
            d.calculate_trust_score() for d in self.devices.values()
        ) / total_devices

        compliance_rate = compliant / total_devices

        if compliance_rate >= 0.9:
            fleet_health = "excellent"
        elif compliance_rate >= 0.7:
            fleet_health = "good"
        elif compliance_rate >= 0.5:
            fleet_health = "fair"
        else:
            fleet_health = "poor"

        return {
            "total_devices": total_devices,
            "compliant_devices": compliant,
            "non_compliant_devices": non_compliant,
            "compromised_devices": compromised,
            "unknown_devices": total_devices - compliant - non_compliant - compromised,
            "average_trust_score": avg_trust,
            "compliance_rate": compliance_rate,
            "fleet_health": fleet_health,
            "devices_needing_attention": non_compliant + compromised
        }
