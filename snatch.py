#!/usr/bin/env python3
"""Oracle Cloud Always Free A1.Flex snatcher for ap-tokyo-1.

Ensures the VCN/subnet exist, then loops LaunchInstance with adaptive
AIMD rate-limit backoff and jitter until capacity appears. Writes status.json
atomically next to itself; on success records the instance OCID and public IP
and exits 0. Run with --discover to validate credentials and resolve params.
"""
import json
import logging
from logging.handlers import RotatingFileHandler
import os
import random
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
STATUS_TMP_PATH = BASE / "status.json.tmp"
LOG_PATH = BASE / "snatch.log"

DISPLAY_NAME = "japan-oracle"
SHAPE = "VM.Standard.A1.Flex"
SHAPE_CONFIGS = [(1.0, 6.0), (2.0, 12.0)]  # (ocpus, memory_gbs), advance only on OOC
VCN_NAME = "tokyo-vcn"
SUBNET_NAME = "tokyo-subnet"
VCN_CIDR = "10.0.0.0/16"
SUBNET_CIDR = "10.0.0.0/24"
IMAGE_PREFIX = "Canonical-Ubuntu-24.04-Minimal-aarch64"

CLIENT_TIMEOUT = (10, 60)
MIN_SLEEP = 65.0
INIT_SLEEP = 85.0
MAX_SLEEP = 240.0
BACKOFF_STEP = 15.0
DECAY_STEP = 2.0
DECAY_AFTER_OK = 10
RATE_LIMIT_FLOOR = 150.0
FATAL_RETRY_SLEEP = 600.0


class UtcIsoFormatter(logging.Formatter):
    def format(self, record):
        ts = datetime.now(timezone.utc).isoformat()
        return f"{ts} {record.getMessage()}"


def setup_logger():
    logger = logging.getLogger("oracle-snatch")
    logger.setLevel(logging.INFO)
    logger.handlers.clear()
    logger.propagate = False

    formatter = UtcIsoFormatter()

    file_handler = RotatingFileHandler(
        LOG_PATH, maxBytes=5 * 1024 * 1024, backupCount=2, encoding="utf-8"
    )
    file_handler.setFormatter(formatter)

    stream_handler = logging.StreamHandler(sys.stdout)
    stream_handler.setFormatter(formatter)

    logger.addHandler(file_handler)
    logger.addHandler(stream_handler)
    return logger


LOGGER = setup_logger()


def log(msg):
    LOGGER.info(msg)


def write_status(**kw):
    kw.setdefault("updated", datetime.now(timezone.utc).isoformat())
    STATUS_TMP_PATH.write_text(json.dumps(kw, indent=1), encoding="utf-8")
    os.replace(STATUS_TMP_PATH, STATUS_PATH)


def parse_retry_after(headers):
    if not headers:
        return 0.0
    for key, val in headers.items():
        if str(key).lower() == "retry-after":
            try:
                parsed = float(val)
                return parsed if parsed > 0 else 0.0
            except (TypeError, ValueError):
                return 0.0
    return 0.0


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
    identity = oci.identity.IdentityClient(config, timeout=CLIENT_TIMEOUT)
    network = oci.core.VirtualNetworkClient(config, timeout=CLIENT_TIMEOUT)
    compute = oci.core.ComputeClient(config, timeout=CLIENT_TIMEOUT)

    if "--discover" in sys.argv:
        me = identity.get_user(config["user"]).data
        ad_name, image_id = resolve_ad_and_image(compute, identity, tenancy)
        print(json.dumps({
            "user_name": me.name,
            "ad": ad_name,
            "subnet_id": find_subnet(network, tenancy),
            "image_id": image_id,
        }, indent=1))
        return

    pubkey = (BASE / "ssh_pub_key.txt").read_text(encoding="utf-8").strip()
    ad_name, image_id = resolve_ad_and_image(compute, identity, tenancy)
    if not image_id:
        log("FATAL no image found")
        write_status(state="fatal", last_error="no image")
        sys.exit(1)
    subnet_id = ensure_network(network, tenancy)
    log(f"start ad={ad_name} subnet={subnet_id} image={image_id} "
        f"init_sleep={INIT_SLEEP:.1f}s")

    existing = find_existing(compute, tenancy)
    if existing:
        ip = get_public_ip(compute, network, existing.id, tenancy)
        log(f"adopt existing instance {existing.id} "
            f"state={existing.lifecycle_state} ip={ip}")
        write_status(state="success", instance_id=existing.id,
                     public_ip=ip, adopted=True)
        return

    attempt = 0
    cfg_idx = 0
    base_sleep = INIT_SLEEP
    ok_streak = 0
    ooc_count = 0
    rl_count = 0
    err_count = 0

    while True:
        attempt += 1
        ocpus, mem = SHAPE_CONFIGS[cfg_idx]
        cfg = f"{ocpus:g}c/{mem:g}g"
        details = LaunchInstanceDetails(
            availability_domain=ad_name,
            compartment_id=tenancy,
            display_name=DISPLAY_NAME,
            shape=SHAPE,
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
            write_status(
                state="success",
                instance_id=inst.id,
                public_ip=ip,
                lifecycle=inst.lifecycle_state,
                attempts=attempt,
                ooc_count=ooc_count,
                rl_count=rl_count,
                err_count=err_count,
                base_sleep=round(base_sleep, 1),
                last_cfg=cfg,
                ocpus=ocpus,
                memory_gbs=mem,
            )
            return
        except oci.exceptions.ServiceError as e:
            msg = f"{e.code} {e.message}"[:300]
            if e.status == 429 or "TooManyRequests" in str(e.code):
                rl_count += 1
                ok_streak = 0
                base_sleep = min(MAX_SLEEP, base_sleep + BACKOFF_STEP)
                retry_after = parse_retry_after(getattr(e, "headers", None))
                sleep_s = max(base_sleep, RATE_LIMIT_FLOOR, retry_after) + random.uniform(10.0, 30.0)
                log(f"attempt={attempt} cfg={cfg} rate-limited "
                    f"(rl={rl_count}, base={base_sleep:.1f}s, retry_after={retry_after:.0f}s); "
                    f"sleep {sleep_s:.1f}s")
                write_status(
                    state="retrying",
                    attempts=attempt,
                    ooc_count=ooc_count,
                    rl_count=rl_count,
                    err_count=err_count,
                    base_sleep=round(base_sleep, 1),
                    last_cfg=cfg,
                    last_error=msg,
                )
                time.sleep(sleep_s)
            elif "capacity" in str(e.message).lower() or "OutOfCapacity" in str(e.code) or "OutOfHostCapacity" in str(e.code):
                ooc_count += 1
                ok_streak += 1
                if ok_streak >= DECAY_AFTER_OK:
                    base_sleep = max(MIN_SLEEP, base_sleep - DECAY_STEP)
                    ok_streak = 0
                sleep_s = base_sleep + random.uniform(3.0, 12.0)
                log(f"attempt={attempt} cfg={cfg} out-of-capacity "
                    f"(ooc={ooc_count}, streak={ok_streak}, base={base_sleep:.1f}s); "
                    f"sleep {sleep_s:.1f}s")
                write_status(
                    state="retrying",
                    attempts=attempt,
                    ooc_count=ooc_count,
                    rl_count=rl_count,
                    err_count=err_count,
                    base_sleep=round(base_sleep, 1),
                    last_cfg=cfg,
                    last_error=msg,
                )
                cfg_idx = (cfg_idx + 1) % len(SHAPE_CONFIGS)
                time.sleep(sleep_s)
            elif e.status in (401, 403, 404):
                err_count += 1
                ok_streak = 0
                log(f"attempt={attempt} cfg={cfg} ERROR {e.status} {msg}; "
                    f"sleep {FATAL_RETRY_SLEEP:.0f}s")
                write_status(
                    state="retrying",
                    attempts=attempt,
                    ooc_count=ooc_count,
                    rl_count=rl_count,
                    err_count=err_count,
                    base_sleep=round(base_sleep, 1),
                    last_cfg=cfg,
                    last_error=msg,
                )
                time.sleep(FATAL_RETRY_SLEEP)
            else:
                err_count += 1
                ok_streak = 0
                sleep_s = base_sleep + random.uniform(5.0, 15.0)
                log(f"attempt={attempt} cfg={cfg} ERROR {e.status} {msg}; "
                    f"sleep {sleep_s:.1f}s")
                write_status(
                    state="retrying",
                    attempts=attempt,
                    ooc_count=ooc_count,
                    rl_count=rl_count,
                    err_count=err_count,
                    base_sleep=round(base_sleep, 1),
                    last_cfg=cfg,
                    last_error=msg,
                )
                time.sleep(sleep_s)
        except oci.exceptions.RequestException as e:
            err_count += 1
            ok_streak = 0
            msg = f"RequestException {e}"[:300]
            sleep_s = base_sleep + random.uniform(5.0, 15.0)
            log(f"attempt={attempt} cfg={cfg} NET_ERROR {msg}; sleep {sleep_s:.1f}s")
            write_status(
                state="retrying",
                attempts=attempt,
                ooc_count=ooc_count,
                rl_count=rl_count,
                err_count=err_count,
                base_sleep=round(base_sleep, 1),
                last_cfg=cfg,
                last_error=msg,
            )
            time.sleep(sleep_s)
        except Exception as e:
            err_count += 1
            ok_streak = 0
            msg = f"{type(e).__name__}: {e}"[:300]
            sleep_s = base_sleep + random.uniform(5.0, 15.0)
            log(f"attempt={attempt} cfg={cfg} UNEXPECTED_ERROR {msg}; sleep {sleep_s:.1f}s")
            write_status(
                state="retrying",
                attempts=attempt,
                ooc_count=ooc_count,
                rl_count=rl_count,
                err_count=err_count,
                base_sleep=round(base_sleep, 1),
                last_cfg=cfg,
                last_error=msg,
            )
            time.sleep(sleep_s)


if __name__ == "__main__":
    main()
