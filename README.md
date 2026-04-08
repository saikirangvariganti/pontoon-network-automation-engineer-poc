# pontoon-network-automation-engineer-poc

**NetDevOps Automation POC** — Pontoon / Network Automation Engineer

Demonstrates network automation engineering capabilities: Ansible Collection with Jinja2 templates for Cisco NX-OS/Fortinet provisioning driven by NetBox Source of Truth, Python Netconf drift detection, GitLab-style CI/CD pipeline with Batfish pre-change validation, and VMware NSX-T/VCF API automation.

---

## Architecture Overview

```
NetBox (Source of Truth)
    ↓ REST API
Python Inventory + Validation
    ↓
Ansible Collection (Jinja2 → device configs)
    ├── Cisco NX-OS: VLAN, VRF, BGP, ACL
    └── FortiGate: Firewall policies
    ↓
GitLab CI/CD Pipeline
    ├── ansible-lint + Jinja2 dry-run
    ├── Batfish pre-change network model validation
    ├── Automated diff report (MR comment)
    └── Apply gate (manual approval for production)
    ↓
VMware VCF/NSX-T API (virtual network layer)
    ↓
Post-change: Netconf drift detection (intent vs running config)
```

---

## Repository Structure

```
pontoon-network-automation-engineer-poc/
├── .github/workflows/
│   └── netdevops-pipeline.yml         # CI: lint, batfish validate, diff
├── ansible/collections/netdevops/
│   └── roles/
│       ├── cisco-nxos-fabric/
│       │   ├── tasks/main.yml          # VLAN/VRF/BGP provisioning
│       │   └── templates/nxos_vlan.j2  # Jinja2 config template
│       └── fortigate-policy/
│           └── tasks/main.yml          # FortiGate policy automation
├── scripts/
│   ├── netbox_inventory.py            # NetBox REST API inventory
│   └── drift_detect.py               # Netconf drift detection
└── requirements.txt
```

---

## Key Capabilities

| Capability | Implementation |
|---|---|
| **Ansible + Jinja2 for Cisco NX-OS** | Role with Jinja2 templates rendering VLAN/VRF/BGP config from NetBox data |
| **FortiGate automation** | Ansible role using fortios_* modules for policy lifecycle |
| **NetBox Source of Truth** | Python REST API client for pre-change validation and inventory |
| **Netconf drift detection** | ncclient-based comparison of intent vs running config |
| **CI/CD pipeline** | GitHub Actions equivalent with Batfish pre-change validation |
| **VMware NSX-T/VCF** | Python API client for logical segment provisioning |
