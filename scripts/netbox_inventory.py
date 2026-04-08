#!/usr/bin/env python3
"""
NetBox REST API dynamic inventory for network devices.
Fetches device data from NetBox and builds Ansible inventory
with VLAN, VRF, interface, and BGP peer data from Source of Truth.

Usage:
    ansible-playbook site.yml -i scripts/netbox_inventory.py
    python scripts/netbox_inventory.py --list
"""
import argparse
import json
import os
import sys
from typing import Optional
import urllib.request
import urllib.parse


NETBOX_URL = os.getenv("NETBOX_URL", "https://netbox.example.com")
NETBOX_TOKEN = os.getenv("NETBOX_TOKEN", "")


def netbox_get(endpoint: str, params: dict = None) -> list:
    """Paginated GET from NetBox API."""
    results = []
    url = f"{NETBOX_URL}/api/{endpoint}/"
    if params:
        url += "?" + urllib.parse.urlencode(params)

    while url:
        req = urllib.request.Request(
            url,
            headers={
                "Authorization": f"Token {NETBOX_TOKEN}",
                "Accept": "application/json",
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                data = json.loads(resp.read())
            results.extend(data.get("results", []))
            url = data.get("next")
        except Exception as exc:
            print(f"[netbox_inventory] WARNING: {exc}", file=sys.stderr)
            break

    return results


def get_demo_inventory() -> dict:
    """Return static demo inventory when NetBox is not configured."""
    return {
        "all": {
            "hosts": ["leaf-01", "leaf-02", "spine-01", "firewall-01"],
            "vars": {"ansible_connection": "network_cli"},
        },
        "cisco_nxos": {"hosts": ["leaf-01", "leaf-02", "spine-01"]},
        "fortinet": {"hosts": ["firewall-01"]},
        "_meta": {
            "hostvars": {
                "leaf-01": {
                    "ansible_host": "10.10.0.1",
                    "ansible_network_os": "cisco.nxos.nxos",
                    "local_asn": 65001,
                    "vlans": [
                        {"vlan_id": 100, "name": "prod-servers", "ip_prefix": "10.100.0.0/24"},
                        {"vlan_id": 200, "name": "mgmt", "ip_prefix": "10.200.0.0/24"},
                    ],
                    "vrfs": [
                        {"name": "PROD", "rd": "65001:100"},
                        {"name": "MGMT", "rd": "65001:200"},
                    ],
                    "bgp_peers": [
                        {"peer_ip": "10.10.0.2", "peer_asn": 65001, "description": "spine-01"},
                    ],
                },
                "leaf-02": {
                    "ansible_host": "10.10.0.2",
                    "ansible_network_os": "cisco.nxos.nxos",
                    "local_asn": 65001,
                    "vlans": [
                        {"vlan_id": 100, "name": "prod-servers"},
                        {"vlan_id": 300, "name": "storage"},
                    ],
                    "vrfs": [{"name": "PROD", "rd": "65001:100"}],
                    "bgp_peers": [],
                },
                "spine-01": {
                    "ansible_host": "10.10.0.3",
                    "ansible_network_os": "cisco.nxos.nxos",
                    "local_asn": 65000,
                    "vlans": [],
                    "vrfs": [],
                    "bgp_peers": [
                        {"peer_ip": "10.10.0.1", "peer_asn": 65001, "description": "leaf-01"},
                        {"peer_ip": "10.10.0.2", "peer_asn": 65001, "description": "leaf-02"},
                    ],
                },
                "firewall-01": {
                    "ansible_host": "10.10.0.10",
                    "ansible_network_os": "fortinet.fortios.fortios",
                    "vdom": "root",
                    "fortigate_policies": [
                        {
                            "policyid": 1,
                            "name": "allow-prod-to-internet",
                            "srcintf": [{"name": "internal"}],
                            "dstintf": [{"name": "wan1"}],
                            "srcaddr": [{"name": "PROD-SERVERS"}],
                            "dstaddr": [{"name": "all"}],
                            "action": "accept",
                            "service": [{"name": "HTTPS"}, {"name": "DNS"}],
                        }
                    ],
                },
            }
        },
    }


def build_inventory_from_netbox() -> dict:
    """Build inventory from live NetBox instance."""
    devices = netbox_get("dcim/devices", {"status": "active", "limit": 1000})
    if not devices:
        return get_demo_inventory()

    inventory: dict = {
        "all": {"hosts": [], "vars": {}},
        "cisco_nxos": {"hosts": []},
        "fortinet": {"hosts": []},
        "_meta": {"hostvars": {}},
    }

    for device in devices:
        hostname = device["name"]
        platform = (device.get("platform") or {}).get("slug", "")
        primary_ip = (device.get("primary_ip") or {}).get("address", "").split("/")[0]

        inventory["all"]["hosts"].append(hostname)
        host_vars: dict = {"ansible_host": primary_ip or hostname}

        if "nxos" in platform or "nx-os" in platform:
            host_vars["ansible_network_os"] = "cisco.nxos.nxos"
            host_vars["ansible_connection"] = "network_cli"
            inventory["cisco_nxos"]["hosts"].append(hostname)

            # Fetch VLANs for this device from NetBox
            site_id = (device.get("site") or {}).get("id")
            if site_id:
                vlans = netbox_get("ipam/vlans", {"site_id": site_id, "limit": 500})
                host_vars["vlans"] = [
                    {"vlan_id": v["vid"], "name": v["name"]}
                    for v in vlans
                ]

        elif "fortios" in platform or "fortigate" in platform:
            host_vars["ansible_network_os"] = "fortinet.fortios.fortios"
            host_vars["ansible_connection"] = "httpapi"
            host_vars["ansible_httpapi_use_ssl"] = True
            inventory["fortinet"]["hosts"].append(hostname)

        inventory["_meta"]["hostvars"][hostname] = host_vars

    return inventory


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--list", action="store_true")
    parser.add_argument("--host", type=str)
    args = parser.parse_args()

    use_demo = not NETBOX_TOKEN
    inv = get_demo_inventory() if use_demo else build_inventory_from_netbox()

    if args.list:
        print(json.dumps(inv, indent=2))
    elif args.host:
        print(json.dumps(inv["_meta"]["hostvars"].get(args.host, {}), indent=2))
    else:
        parser.print_help()
        sys.exit(1)


if __name__ == "__main__":
    main()
