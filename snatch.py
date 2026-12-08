#!/usr/bin/env python3
"""Oracle Cloud Always Free A1.Flex snatcher for ap-tokyo-1.

Ensures the VCN/subnet exist, then loops LaunchInstance until capacity
appears. Writes status.json next to itself; on success records the
instance OCID and public IP and exits 0.
Run with --discover to only validate credentials and resolve parameters.
"""
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import oci
from oci.core.models import (
    CreateInternetGatewayDetails,
    CreateSubnetDetails,
    CreateVcnDetails,
    CreateVnicDetails,
    IngressSecurityRule,
    InstanceOptions,
    InstanceSourceViaImageDetails,
    LaunchInstanceDetails,
    LaunchInstanceShapeConfigDetails,
    PortRange,
    RouteRule,
    TcpOptions,
    UpdateRouteTableDetails,
    UpdateSecurityListDetails,
)

BASE = Path(__file__).resolve().parent
CONFIG_PATH = str(BASE / "config")
STATUS_PATH = BASE / "status.json"
LOG_PATH = BASE / "snatch.log"

DISPLAY_NAME = "japan-oracle"
SHAPE = "VM.Standard.A1.Flex"
SHAPE_CONFIGS = [(2.0, 12.0), (1.0, 6.0)]  # (ocpus, memory_gbs), rotated per attempt
VCN_NAME = "tokyo-vcn"
SUBNET_NAME = "tokyo-subnet"
VCN_CIDR = "10.0.0.0/16"
SUBNET_CIDR = "10.0.0.0/24"
IMAGE_PREFIX = "Canonical-Ubuntu-24.04-Minimal-aarch64"
RETRY_SLEEP = 60
RATE_LIMIT_SLEEP = 180


def log(msg):
    line = f"{datetime.now(timezone.utc).isoformat()} {msg}"
    print(line, flush=True)
    with LOG_PATH.open("a") as f:
        f.write(line + "\n")


def write_status(**kw):
    kw.setdefault("updated", datetime.now(timezone.utc).isoformat())
    STATUS_PATH.write_text(json.dumps(kw, indent=1))


def wait_for(getter, ocid, want="AVAILABLE", timeout=300):
    deadline = time.time() + timeout
    obj = getter(ocid).data
    while obj.lifecycle_state != want and time.time() < deadline:
        time.sleep(5)
        obj = getter(ocid).data
    return obj


def ensure_network(network, tenancy):
    """Create VCN + IGW + route + SSH rule + public subnet if missing."""
    vcn = None
    for v in network.list_vcns(tenancy).data:
        if v.display_name == VCN_NAME:
            vcn = v
            break
    if vcn is None:
        vcn = network.create_vcn(CreateVcnDetails(
            compartment_id=tenancy, cidr_block=VCN_CIDR,
            display_name=VCN_NAME, dns_label="tokyovcn")).data
        vcn = wait_for(network.get_vcn, vcn.id)
        log(f"created VCN {vcn.id}")
    else:
        log(f"found VCN {vcn.id}")

    igw = None
    for g in network.list_internet_gateways(tenancy, vcn_id=vcn.id).data:
        if g.lifecycle_state == "AVAILABLE":
            igw = g
            break
    if igw is None:
        igw = network.create_internet_gateway(CreateInternetGatewayDetails(
            compartment_id=tenancy, vcn_id=vcn.id, is_enabled=True,
            display_name="tokyo-igw")).data
        igw = wait_for(network.get_internet_gateway, igw.id)
        log(f"created IGW {igw.id}")

    rt = network.get_route_table(vcn.default_route_table_id).data
    if not any(r.destination == "0.0.0.0/0" for r in rt.route_rules):
        rules = list(rt.route_rules) + [RouteRule(
            network_entity_id=igw.id, destination="0.0.0.0/0",
            destination_type="CIDR_BLOCK")]
        network.update_route_table(rt.id, UpdateRouteTableDetails(
            route_rules=rules))
        log("added default route to IGW")

    sl = network.get_security_list(vcn.default_security_list_id).data
    has_ssh = any(
        r.protocol == "6" and r.source == "0.0.0.0/0"
        and r.tcp_options and r.tcp_options.destination_port_range
        and r.tcp_options.destination_port_range.min == 22
        for r in sl.ingress_security_rules)
    if not has_ssh:
        ingress = list(sl.ingress_security_rules) + [IngressSecurityRule(
            protocol="6", source="0.0.0.0/0",
            tcp_options=TcpOptions(destination_port_range=PortRange(
                min=22, max=22)))]
        network.update_security_list(sl.id, UpdateSecurityListDetails(
            egress_security_rules=list(sl.egress_security_rules),
            ingress_security_rules=ingress))
        log("added SSH ingress rule to default security list")

    subnet = None
    for s in network.list_subnets(tenancy, vcn_id=vcn.id).data:
        if s.display_name == SUBNET_NAME:
            subnet = s
            break
    if subnet is None:
        subnet = network.create_subnet(CreateSubnetDetails(
            compartment_id=tenancy, vcn_id=vcn.id, cidr_block=SUBNET_CIDR,
            display_name=SUBNET_NAME, dns_label="tokyosubnet",
            prohibit_public_ip_on_vnic=False)).data
        subnet = wait_for(network.get_subnet, subnet.id)
        log(f"created subnet {subnet.id}")
    else:
        log(f"found subnet {subnet.id}")
    return subnet.id


def resolve_ad_and_image(compute, identity, tenancy):
    ads = identity.list_availability_domains(tenancy).data
    ad_name = ads[0].name
    images = compute.list_images(tenancy, shape=SHAPE).data
    images = [i for i in images if i.display_name.startswith(IMAGE_PREFIX)]
    images.sort(key=lambda i: i.time_created, reverse=True)
    image_id = images[0].id if images else None
    return ad_name, image_id


def find_subnet(network, tenancy):
    for vcn in network.list_vcns(tenancy).data:
        if vcn.display_name != VCN_NAME:
            continue
        for sub in network.list_subnets(tenancy, vcn_id=vcn.id).data:
            if sub.display_name == SUBNET_NAME:
                return sub.id
    return None


def find_existing(compute, tenancy):
    for inst in compute.list_instances(tenancy).data:
        if (inst.display_name == DISPLAY_NAME
                and inst.lifecycle_state not in ("TERMINATED", "TERMINATING")):
            return inst
    return None


def get_public_ip(compute, network, instance_id, tenancy):
    for att in compute.list_vnic_attachments(tenancy, instance_id=instance_id).data:
        vnic = network.get_vnic(att.vnic_id).data
        if vnic.public_ip:
            return vnic.public_ip
    return None


def main():
    config = oci.config.from_file(CONFIG_PATH)
    tenancy = config["tenancy"]
    identity = oci.identity.IdentityClient(config)
    network = oci.core.VirtualNetworkClient(config)
    compute = oci.core.ComputeClient(config)

    if "--discover" in sys.argv:
        me = identity.get_user(config["user"]).data
        ad_name, image_id = resolve_ad_and_image(compute, identity, tenancy)
        print(json.dumps({
            "user_name": me.name,
            "ad": ad_name, "subnet_id": find_subnet(network, tenancy),
            "image_id": image_id,
        }, indent=1))
        return

    pubkey = (BASE / "ssh_pub_key.txt").read_text().strip()
    ad_name, image_id = resolve_ad_and_image(compute, identity, tenancy)
    if not image_id:
        log("FATAL no image found")
        write_status(state="fatal", error="no image")
        sys.exit(1)
    subnet_id = ensure_network(network, tenancy)
    log(f"start ad={ad_name} subnet={subnet_id} image={image_id}")

    existing = find_existing(compute, tenancy)
    if existing:
        ip = get_public_ip(compute, network, existing.id, tenancy)
        log(f"adopt existing instance {existing.id} "
            f"state={existing.lifecycle_state} ip={ip}")
        write_status(state="success", instance_id=existing.id,
                     public_ip=ip, adopted=True)
        return

    attempt = 0
    while True:
        attempt += 1
        fd = f"FAULT-DOMAIN-{(attempt - 1) % 3 + 1}"
        ocpus, mem = SHAPE_CONFIGS[(attempt - 1) % len(SHAPE_CONFIGS)]
        cfg = f"{ocpus:g}c/{mem:g}g"
        details = LaunchInstanceDetails(
            availability_domain=ad_name,
            compartment_id=tenancy,
            display_name=DISPLAY_NAME,
            shape=SHAPE,
            fault_domain=fd,
            shape_config=LaunchInstanceShapeConfigDetails(
                ocpus=ocpus, memory_in_gbs=mem),
            source_details=InstanceSourceViaImageDetails(image_id=image_id),
            create_vnic_details=CreateVnicDetails(
                subnet_id=subnet_id, assign_public_ip=True,
                display_name="tokyo-vnic"),
            metadata={"ssh_authorized_keys": pubkey},
            instance_options=InstanceOptions(
                are_legacy_imds_endpoints_disabled=True),
            is_pv_encryption_in_transit_enabled=True,
        )
        try:
            resp = compute.launch_instance(details)
            inst = resp.data
            log(f"SUCCESS launch accepted attempt={attempt} cfg={cfg} "
                f"id={inst.id} state={inst.lifecycle_state}")
            deadline = time.time() + 900
            while (inst.lifecycle_state not in ("RUNNING", "TERMINATED", "TERMINATING")
                   and time.time() < deadline):
                time.sleep(15)
                inst = compute.get_instance(inst.id).data
            ip = get_public_ip(compute, network, inst.id, tenancy)
            log(f"instance state={inst.lifecycle_state} public_ip={ip}")
            write_status(state="success", instance_id=inst.id, public_ip=ip,
                         lifecycle=inst.lifecycle_state, attempts=attempt,
                         ocpus=ocpus, memory_gbs=mem)
            return
        except oci.exceptions.ServiceError as e:
            msg = f"{e.code} {e.message}"[:300]
            if e.status == 429 or "TooManyRequests" in str(e.code):
                log(f"attempt={attempt} fd={fd} cfg={cfg} rate-limited; "
                    f"sleep {RATE_LIMIT_SLEEP}s")
                write_status(state="retrying", attempts=attempt, last_error=msg)
                time.sleep(RATE_LIMIT_SLEEP)
            elif "capacity" in e.message.lower() or "OutOfCapacity" in str(e.code):
                log(f"attempt={attempt} fd={fd} cfg={cfg} out-of-capacity")
                write_status(state="retrying", attempts=attempt, last_error=msg)
                time.sleep(RETRY_SLEEP)
            else:
                log(f"attempt={attempt} fd={fd} cfg={cfg} ERROR {e.status} {msg}; "
                    f"sleep {RETRY_SLEEP}s")
                write_status(state="retrying", attempts=attempt, last_error=msg)
                time.sleep(RETRY_SLEEP)


if __name__ == "__main__":
    main()
