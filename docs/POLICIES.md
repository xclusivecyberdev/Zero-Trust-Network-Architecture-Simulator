# Zero Trust Policy Examples

This document provides examples of security policies used in the Zero Trust Network Architecture Simulator.

## Policy Structure

Each policy in the Zero Trust framework consists of:

- **Policy ID**: Unique identifier
- **Name**: Human-readable policy name
- **Description**: What the policy does
- **Priority**: Lower number = higher priority (10 is higher priority than 100)
- **Conditions**: Criteria that must be met
- **Action**: ALLOW, DENY, or CHALLENGE

## Basic Policy Examples

### 1. Admin Full Access Policy

```python
{
    "policy_id": "admin_full_access",
    "name": "Admin Full Access",
    "description": "Administrators with compliant devices can access all resources",
    "priority": 10,
    "conditions": {
        "user.role": "admin",
        "device.posture": "compliant",
        "context.identity_trust_score": {"operator": "gte", "value": 0.7},
        "user.mfa_enabled": True
    },
    "action": "ALLOW"
}
```

**Explanation**: This policy grants full access to administrators who:
- Have the admin role
- Use a compliant device
- Have an identity trust score >= 0.7
- Have MFA enabled

---

### 2. Developer API Access Policy

```python
{
    "policy_id": "dev_api_access",
    "name": "Developer API Access",
    "description": "Developers can access APIs with read/write permissions",
    "priority": 50,
    "conditions": {
        "user.role": "developer",
        "resource.resource_type": "api",
        "context.requested_action": ["read", "write"],
        "device.posture": "compliant",
        "context.identity_trust_score": {"operator": "gte", "value": 0.5}
    },
    "action": "ALLOW"
}
```

**Explanation**: Allows developers to read/write to APIs when using compliant devices with moderate trust scores.

---

### 3. Read-Only User Access

```python
{
    "policy_id": "user_read_only",
    "name": "Standard User Read Access",
    "description": "Regular users have read-only access to applications",
    "priority": 100,
    "conditions": {
        "user.role": "user",
        "resource.resource_type": "application",
        "context.requested_action": "read",
        "context.identity_trust_score": {"operator": "gte", "value": 0.4}
    },
    "action": "ALLOW"
}
```

**Explanation**: Basic read access for standard users to applications.

---

### 4. High-Security Database Access

```python
{
    "policy_id": "high_security_db",
    "name": "High Security Database Access",
    "description": "Strict requirements for sensitive database access",
    "priority": 5,
    "conditions": {
        "resource.resource_type": "database",
        "resource.sensitivity_level": {"operator": "gte", "value": 4},
        "user.role": ["admin", "security_officer"],
        "device.posture": "compliant",
        "device.encryption_enabled": True,
        "user.mfa_enabled": True,
        "context.identity_trust_score": {"operator": "gte", "value": 0.8}
    },
    "action": "ALLOW"
}
```

**Explanation**: High-security databases (sensitivity level 4+) require:
- Admin or security officer role
- Compliant device with encryption
- MFA enabled
- High identity trust score (0.8+)

---

### 5. Deny Guest Access to Sensitive Resources

```python
{
    "policy_id": "deny_guest_sensitive",
    "name": "Deny Guest Sensitive Access",
    "description": "Explicitly deny guest users from accessing sensitive resources",
    "priority": 1,  # Highest priority
    "conditions": {
        "user.role": "guest",
        "resource.sensitivity_level": {"operator": "gte", "value": 3}
    },
    "action": "DENY"
}
```

**Explanation**: Explicit deny rule for guest users accessing sensitive resources. High priority ensures it's evaluated first.

---

### 6. Time-Based Access Policy

```python
{
    "policy_id": "business_hours_only",
    "name": "Business Hours Access",
    "description": "Require additional verification for access outside business hours",
    "priority": 20,
    "conditions": {
        "resource.sensitivity_level": {"operator": "gte", "value": 3},
        "context.off_hours": True
    },
    "action": "CHALLENGE"
}
```

**Explanation**: Requires step-up authentication for sensitive resource access outside business hours.

---

### 7. Non-Compliant Device Policy

```python
{
    "policy_id": "deny_non_compliant",
    "name": "Deny Non-Compliant Devices",
    "description": "Deny access from non-compliant or compromised devices",
    "priority": 10,
    "conditions": {
        "device.posture": ["non_compliant", "compromised"]
    },
    "action": "DENY"
}
```

**Explanation**: Blocks all access from devices that don't meet compliance requirements.

---

## Advanced Policy Examples

### 8. Adaptive Access Control Based on Risk

```python
{
    "policy_id": "adaptive_risk_based",
    "name": "Adaptive Risk-Based Access",
    "description": "Challenge users when risk score is elevated",
    "priority": 15,
    "conditions": {
        "context.risk_score": {"operator": "gte", "value": 0.6},
        "resource.sensitivity_level": {"operator": "gte", "value": 2}
    },
    "action": "CHALLENGE"
}
```

**Explanation**: When risk score exceeds 0.6, require additional authentication.

---

### 9. Geo-Location Based Policy

```python
{
    "policy_id": "geo_restriction",
    "name": "Geographic Access Restriction",
    "description": "Deny access from unauthorized locations",
    "priority": 5,
    "conditions": {
        "context.location": {"operator": "not_in", "value": ["US", "CA", "UK"]},
        "resource.sensitivity_level": {"operator": "gte", "value": 4}
    },
    "action": "DENY"
}
```

**Explanation**: Denies access to highly sensitive resources from locations outside approved countries.

---

### 10. Least Privilege - Department Segmentation

```python
{
    "policy_id": "dept_segmentation",
    "name": "Department-Based Segmentation",
    "description": "Users can only access resources in their department",
    "priority": 30,
    "conditions": {
        "user.department": {"operator": "ne", "value": {"path": "resource.department"}},
        "user.role": {"operator": "not_in", "value": ["admin", "security_officer"]}
    },
    "action": "DENY"
}
```

**Explanation**: Enforces department boundaries unless user is admin or security officer.

---

## Policy Evaluation Flow

The policy engine evaluates policies in this order:

1. **Priority Sorting**: Policies are sorted by priority (lower number = higher priority)
2. **Condition Matching**: Each policy's conditions are evaluated against the request
3. **First Match**: The first matching policy determines the action
4. **Default Deny**: If no policies match, access is denied

### Example Evaluation

For an access request:
- User: Developer (trust score: 0.75)
- Device: Compliant laptop
- Resource: API (sensitivity: 3)
- Action: write

Evaluation order:
1. Check "deny_guest_sensitive" (priority 1) - No match (not a guest)
2. Check "geo_restriction" (priority 5) - No match (in allowed location)
3. Check "deny_non_compliant" (priority 10) - No match (device is compliant)
4. Check "adaptive_risk_based" (priority 15) - No match (risk < 0.6)
5. Check "business_hours_only" (priority 20) - Depends on time
6. Check "dev_api_access" (priority 50) - **MATCH** → ALLOW

## Risk-Based Adaptive Policies

The Zero Trust system automatically adjusts decisions based on calculated risk scores:

- **Risk Score 0.0 - 0.4**: Low risk → Allow if policy matches
- **Risk Score 0.4 - 0.7**: Medium risk → May require step-up authentication
- **Risk Score 0.7+**: High risk → Challenge or deny

Risk factors include:
- Identity trust score
- Device compliance
- Resource sensitivity
- Time of access
- Location
- Behavioral anomalies

## Best Practices

1. **Use Explicit Deny Rules**: High-priority deny rules for critical security boundaries
2. **Least Privilege**: Grant minimal necessary permissions
3. **Layer Policies**: Combine multiple policies for defense in depth
4. **Monitor and Adjust**: Regularly review policy effectiveness
5. **Context-Aware**: Use all available context (time, location, device, behavior)
6. **Default Deny**: Never allow access by default
7. **Continuous Verification**: Policies should support re-evaluation during sessions

## Policy Templates

### Template: Role-Based Resource Access

```python
def create_role_resource_policy(
    role: str,
    resource_type: str,
    actions: list,
    min_trust_score: float = 0.5
):
    return {
        "policy_id": f"{role}_{resource_type}_access",
        "name": f"{role.title()} {resource_type.title()} Access",
        "description": f"Allow {role} to {','.join(actions)} {resource_type}",
        "priority": 50,
        "conditions": {
            "user.role": role,
            "resource.resource_type": resource_type,
            "context.requested_action": actions,
            "context.identity_trust_score": {"operator": "gte", "value": min_trust_score}
        },
        "action": "ALLOW"
    }
```

### Template: Sensitivity-Based Access

```python
def create_sensitivity_policy(
    min_sensitivity: int,
    required_role: list,
    require_mfa: bool = True,
    require_encryption: bool = True
):
    conditions = {
        "resource.sensitivity_level": {"operator": "gte", "value": min_sensitivity},
        "user.role": required_role,
    }

    if require_mfa:
        conditions["user.mfa_enabled"] = True
    if require_encryption:
        conditions["device.encryption_enabled"] = True

    return {
        "policy_id": f"sensitivity_{min_sensitivity}_policy",
        "name": f"Sensitivity Level {min_sensitivity}+ Access",
        "description": f"Access policy for sensitivity level {min_sensitivity} and above",
        "priority": 10,
        "conditions": conditions,
        "action": "ALLOW"
    }
```

## Conclusion

Zero Trust policies provide fine-grained, context-aware access control that:
- Verifies every access request
- Applies least privilege principles
- Adapts to risk dynamically
- Supports continuous monitoring and re-evaluation

These examples demonstrate how to implement comprehensive security policies in a Zero Trust architecture.
