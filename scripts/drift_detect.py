#!/usr/bin/env python3
"""
Netconf-based configuration drift detection.

Compares intended device state (from NetBox Source of Truth) against
the running configuration retrieved via Netconf/ncclient.

Usage:
    python scripts/drift_detect.py --host 10.10.0.1 --device leaf-01
    python scripts/drift_detect.py --demo  # runs with simulated data
"""

import argparse
import json
import os
import sys
from typing import Optional
import xml.etree.ElementTree as ET

try:
    from ncclient import manager
    from ncclient.transport.errors import SSHError, AuthenticationError
    NCCLIENT_AVAILABLE = True
except ImportError:
    NCCLIENT_AVAILABLE = False


NETCONF_PORT = int(os.getenv("NETCONF_PORT", "830"))
NETCONF_USERNAME = os.getenv("NETCONF_USERNAME", "admin")
NETCONF_PASSWORD = os.getenv("NETCONF_PASSWORD", "")

# YANG filter to retrieve VLAN and VRF configuration (NX-OS)
NXOS_VLAN_FILTER = """
<filter>
  <System xmlns="http://cisco.com/ns/yang/cisco-nx-os-device">
    <bd-items>
      <bd-items/>
    </bd-items>
    <inst-items>
      <dom-items/>
    </inst-items>
  </System>
</filter>
"""

# Simulated running config for demo/testing mode
DEMO_RUNNING_CONFIG = {
    "leaf-01": {
        "vlans": [100, 200, 999],   # 999 is drift — not in NetBox intent
        "vrfs": ["PROD", "MGMT"],
        "bgp_peers": ["10.10.0.3"],
    },
    "leaf-02": {
        "vlans": [100, 300],
        "vrfs": ["PROD"],
        "bgp_peers": [],
    },
    "spine-01": {
        "vlans": [],
        "vrfs": [],
        "bgp_peers": ["10.10.0.1", "10.10.0.2"],
    },
}

# Simulated NetBox intent for demo/testing mode
DEMO_NETBOX_INTENT = {
    "leaf-01": {
        "vlans": [100, 200],
        "vrfs": ["PROD", "MGMT"],
        "bgp_peers": ["10.10.0.3"],
    },
    "leaf-02": {
        "vlans": [100, 300],
        "vrfs": ["PROD"],
        "bgp_peers": [],
    },
    "spine-01": {
        "vlans": [],
        "vrfs": [],
        "bgp_peers": ["10.10.0.1", "10.10.0.2"],
    },
}


def get_running_config_netconf(host: str, device_name: str) -> dict:
    """Retrieve VLAN and VRF state from device via Netconf."""
    if not NCCLIENT_AVAILABLE:
        print("[drift_detect] WARNING: ncclient not installed, using demo data", file=sys.stderr)
        return DEMO_RUNNING_CONFIG.get(device_name, {})

    try:
        with manager.connect(
            host=host,
            port=NETCONF_PORT,
            username=NETCONF_USERNAME,
            password=NETCONF_PASSWORD,
            hostkey_verify=False,
            device_params={"name": "nexus"},
            timeout=30,
        ) as conn:
            response = conn.get(NXOS_VLAN_FILTER)
            return parse_nxos_netconf_response(response.xml)
    except (SSHError, AuthenticationError) as exc:
        print(f"[drift_detect] ERROR connecting to {host}: {exc}", file=sys.stderr)
        return {}
    except Exception as exc:
        print(f"[drift_detect] ERROR retrieving config from {host}: {exc}", file=sys.stderr)
        return {}


def parse_nxos_netconf_response(xml_str: str) -> dict:
    """Parse NX-OS Netconf XML response into structured dict."""
    try:
        root = ET.fromstring(xml_str)
        ns = {"nxos": "http://cisco.com/ns/yang/cisco-nx-os-device"}

        vlans = []
        for bd in root.findall(".//nxos:bd-items/nxos:bd-items/nxos:BD-list", ns):
            fab_encap = bd.find("nxos:fabEncap", ns)
            if fab_encap is not None and fab_encap.text:
                # fabEncap is "vlan-100" format
                vlan_str = fab_encap.text.replace("vlan-", "")
                try:
                    vlans.append(int(vlan_str))
                except ValueError:
                    pass

        vrfs = []
        for dom in root.findall(".//nxos:inst-items/nxos:dom-items/nxos:Dom-list", ns):
            name_el = dom.find("nxos:name", ns)
            if name_el is not None and name_el.text:
                vrfs.append(name_el.text)

        return {"vlans": vlans, "vrfs": vrfs, "bgp_peers": []}

    except ET.ParseError as exc:
        print(f"[drift_detect] XML parse error: {exc}", file=sys.stderr)
        return {}


def load_netbox_intent(device_name: str) -> dict:
    """
    Load intended state from NetBox inventory output.
    Falls back to demo data when inventory file is not present.
    """
    inventory_path = os.path.join(
        os.path.dirname(__file__), "..", "inventory_cache.json"
    )
    if os.path.isfile(inventory_path):
        try:
            with open(inventory_path) as f:
                inventory = json.load(f)
            host_vars = inventory.get("_meta", {}).get("hostvars", {}).get(device_name, {})
            return {
                "vlans": [v["vlan_id"] for v in host_vars.get("vlans", [])],
                "vrfs": [v["name"] for v in host_vars.get("vrfs", [])],
                "bgp_peers": [p["peer_ip"] for p in host_vars.get("bgp_peers", [])],
            }
        except (json.JSONDecodeError, KeyError) as exc:
            print(f"[drift_detect] WARNING: could not read inventory cache: {exc}", file=sys.stderr)

    return DEMO_NETBOX_INTENT.get(device_name, {})


def detect_drift(device_name: str, intent: dict, running: dict) -> dict:
    """Compare NetBox intent against running config. Returns drift report."""
    drift = {"device": device_name, "drifted": False, "items": []}

    intent_vlans = set(intent.get("vlans", []))
    running_vlans = set(running.get("vlans", []))

    missing_vlans = intent_vlans - running_vlans
    extra_vlans = running_vlans - intent_vlans

    if missing_vlans:
        drift["drifted"] = True
        drift["items"].append({
            "type": "vlan",
            "severity": "HIGH",
            "detail": f"VLANs in NetBox intent but MISSING on device: {sorted(missing_vlans)}",
        })

    if extra_vlans:
        drift["drifted"] = True
        drift["items"].append({
            "type": "vlan",
            "severity": "MEDIUM",
            "detail": f"VLANs on device but NOT in NetBox intent (stale config): {sorted(extra_vlans)}",
        })

    intent_vrfs = set(intent.get("vrfs", []))
    running_vrfs = set(running.get("vrfs", []))

    missing_vrfs = intent_vrfs - running_vrfs
    extra_vrfs = running_vrfs - intent_vrfs

    if missing_vrfs:
        drift["drifted"] = True
        drift["items"].append({
            "type": "vrf",
            "severity": "HIGH",
            "detail": f"VRFs in NetBox intent but MISSING on device: {sorted(missing_vrfs)}",
        })

    if extra_vrfs:
        drift["drifted"] = True
        drift["items"].append({
            "type": "vrf",
            "severity": "LOW",
            "detail": f"VRFs on device but NOT in NetBox intent: {sorted(extra_vrfs)}",
        })

    intent_peers = set(intent.get("bgp_peers", []))
    running_peers = set(running.get("bgp_peers", []))
    missing_peers = intent_peers - running_peers

    if missing_peers:
        drift["drifted"] = True
        drift["items"].append({
            "type": "bgp_peer",
            "severity": "HIGH",
            "detail": f"BGP peers in NetBox intent but MISSING on device: {sorted(missing_peers)}",
        })

    return drift


def run_demo() -> None:
    """Run drift detection using simulated data — no live devices needed."""
    print("=== NetDevOps Drift Detection — DEMO MODE ===\n")
    results = []
    for device_name in DEMO_RUNNING_CONFIG:
        intent = DEMO_NETBOX_INTENT.get(device_name, {})
        running = DEMO_RUNNING_CONFIG[device_name]
        report = detect_drift(device_name, intent, running)
        results.append(report)

    drifted = [r for r in results if r["drifted"]]
    clean = [r for r in results if not r["drifted"]]

    print(f"Devices checked: {len(results)}")
    print(f"Clean (no drift): {len(clean)} — {[r['device'] for r in clean]}")
    print(f"Drifted: {len(drifted)}\n")

    for report in drifted:
        print(f"[DRIFT] {report['device']}:")
        for item in report["items"]:
            print(f"  [{item['severity']}] {item['type'].upper()}: {item['detail']}")
        print()

    print(json.dumps(results, indent=2))

    if drifted:
        print(f"\nDrift detected on {len(drifted)} device(s). Remediation required.", file=sys.stderr)
        sys.exit(1)
    else:
        print("\nAll devices match NetBox intent. No drift detected.")


def main() -> None:
    parser = argparse.ArgumentParser(description="Netconf drift detection vs NetBox Source of Truth")
    parser.add_argument("--host", help="Device management IP or hostname")
    parser.add_argument("--device", help="Device name (must match NetBox inventory)")
    parser.add_argument("--demo", action="store_true", help="Run in demo mode (no live devices)")
    parser.add_argument("--json", action="store_true", dest="json_output", help="Output JSON only")
    args = parser.parse_args()

    if args.demo:
        run_demo()
        return

    if not args.host or not args.device:
        parser.print_help()
        sys.exit(1)

    intent = load_netbox_intent(args.device)
    running = get_running_config_netconf(args.host, args.device)
    report = detect_drift(args.device, intent, running)

    if args.json_output:
        print(json.dumps(report, indent=2))
    else:
        if report["drifted"]:
            print(f"[DRIFT DETECTED] {args.device}:")
            for item in report["items"]:
                print(f"  [{item['severity']}] {item['detail']}")
            sys.exit(1)
        else:
            print(f"[CLEAN] {args.device}: matches NetBox intent")


if __name__ == "__main__":
    main()
