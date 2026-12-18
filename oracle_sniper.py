
"""
OCI Always Free A1 Sniper
GitHub Actions / Linux / Termux compatible.

Features:
- Secure OCI authentication using PEM private key content.
- Verifies the PEM fingerprint against OCI_FINGERPRINT.
- Supports encrypted and unencrypted RSA PEM keys.
- Automatically detects availability domain, subnet and image.
- Retries when A1 capacity is unavailable.
- Tries 2 OCPU / 12 GB, then 1 OCPU / 6 GB.
- Detects existing instances.
- Sends instance details by email.
- Redacts sensitive information from GitHub logs.

Required environment variables:
OCI_USER_OCID
OCI_TENANCY_OCID
OCI_FINGERPRINT
OCI_PRIVATE_KEY
SSH_PUBLIC_KEY

Optional:
OCI_KEY_PASSPHRASE
OCI_COMPARTMENT_OCID
OCI_REGION
OCI_SUBNET_OCID
OCI_IMAGE_OCID
OCI_AVAILABILITY_DOMAIN
SMTP_USER
SMTP_PASS
EMAIL_TO
"""

import os
import re
import sys
import time
import hashlib
import smtplib
import tempfile

from email.message import EmailMessage

import oci

from cryptography.hazmat.primitives.serialization import (
    load_pem_private_key,
    Encoding,
    PublicFormat,
)

IN_GITHUB = os.environ.get("GITHUB_ACTIONS") == "true"


# ============================================================
# LOGGING AND REDACTION
# ============================================================

def redact(value):
    text = str(value)

    patterns = [
        (r"ocid1\.[A-Za-z0-9._-]+", "ocid1.***"),
        (r"\b\d{1,3}(?:\.\d{1,3}){3}\b", "x.x.x.x"),
        (r"[\w.+-]+@[\w-]+\.[\w.-]+", "***@***"),
        (r"(?:[0-9a-f]{2}:){15}[0-9a-f]{2}", "**:**"),
        (r"-----BEGIN[\s\S]*?-----END[^-]*-----", "[PRIVATE KEY]"),
        (r"https?://\S+", "[URL]"),
    ]

    for pattern, replacement in patterns:
        text = re.sub(pattern, replacement, text, flags=re.I)

    return text


def mask(value):
    if IN_GITHUB and value:
        print(f"::add-mask::{value}", flush=True)


def log(message):
    print(
        f"[{time.strftime('%H:%M:%S')}] {redact(message)}",
        flush=True,
    )


def fail(message):
    log(f"ERROR: {message}")
    sys.exit(1)


# ============================================================
# ENVIRONMENT VARIABLES
# ============================================================

def env(name, default=None, required=False):
    value = os.environ.get(name, "").strip()

    if not value:
        if required:
            fail(f"Missing required environment variable: {name}")

        return default

    return value


TENANCY = env("OCI_TENANCY_OCID", required=True)
USER_OCID = env("OCI_USER_OCID", required=True)
FINGERPRINT = env("OCI_FINGERPRINT", required=True)

PRIVATE_KEY = env("OCI_PRIVATE_KEY", required=True)
PASSPHRASE = env("OCI_KEY_PASSPHRASE")

REGION = env("OCI_REGION", "af-johannesburg-1")

COMPARTMENT = env("OCI_COMPARTMENT_OCID", TENANCY)

SSH_PUBLIC_KEY = env("SSH_PUBLIC_KEY", required=True)

SUBNET_OCID = env("OCI_SUBNET_OCID")
IMAGE_OCID = env("OCI_IMAGE_OCID")
AVAILABILITY_DOMAIN = env("OCI_AVAILABILITY_DOMAIN")

SHAPE = env("SHAPE", "VM.Standard.A1.Flex")

BOOT_VOLUME_GB = int(env("BOOT_VOLUME_GB", "100"))

DISPLAY_NAME = env("DISPLAY_NAME", "free-arm-server")

OS_NAME = env("OS_NAME", "Canonical Ubuntu")
OS_VERSION = env("OS_VERSION", "24.04")

RETRY_INTERVAL = int(env("RETRY_INTERVAL_SECONDS", "60"))
RUN_MINUTES = float(env("RUN_MINUTES", "25"))

SMTP_HOST = env("SMTP_HOST", "smtp.gmail.com")
SMTP_PORT = int(env("SMTP_PORT", "465"))

SMTP_USER = env("SMTP_USER")
SMTP_PASS = env("SMTP_PASS")
EMAIL_TO = env("EMAIL_TO", SMTP_USER)


# ============================================================
# SHAPE CONFIGURATION
# ============================================================

def parse_shapes(raw):
    result = []

    try:
        for item in raw.split(","):
            if not item.strip():
                continue

            cpu, memory = item.strip().split(":")

            cpu = float(cpu)
            memory = float(memory)

            if cpu <= 0 or memory <= 0:
                raise ValueError

            result.append((cpu, memory))

    except ValueError:
        fail("SHAPE_CONFIGS must look like 2:12,1:6")

    if not result:
        fail("No valid shapes configured.")

    return result


IS_FLEX = SHAPE.endswith(".Flex")

SHAPE_CONFIGS = (
    parse_shapes(env("SHAPE_CONFIGS", "2:12,1:6"))
    if IS_FLEX
    else [(0, 0)]
)


# ============================================================
# SSH KEY VALIDATION
# ============================================================

if (
    "PRIVATE KEY" in SSH_PUBLIC_KEY
    or not SSH_PUBLIC_KEY.startswith(
        ("ssh-rsa ", "ssh-ed25519 ", "ecdsa-sha2-")
    )
):
    fail(
        "SSH_PUBLIC_KEY must contain your public .pub key, "
        "not your private PEM key."
    )


# ============================================================
# PRIVATE KEY VALIDATION AND OCI SIGNER
# ============================================================

def create_oci_signer():

    log("Validating OCI private key...")

    try:
        password = (
            PASSPHRASE.encode("utf-8")
            if PASSPHRASE
            else None
        )

        private_key_obj = load_pem_private_key(
            PRIVATE_KEY.encode("utf-8"),
            password=password,
        )

    except Exception:
        fail(
            "Unable to load OCI private key. "
            "Check that OCI_PRIVATE_KEY contains the complete PEM "
            "and OCI_KEY_PASSPHRASE is correct."
        )

    if private_key_obj.key_size < 2048:
        fail("OCI signing key must be at least 2048 bits.")

    public_der = private_key_obj.public_key().public_bytes(
        Encoding.DER,
        PublicFormat.SubjectPublicKeyInfo,
    )

    actual_fingerprint = hashlib.md5(public_der).hexdigest()

    actual_fingerprint = ":".join(
        actual_fingerprint[i:i + 2]
        for i in range(0, len(actual_fingerprint), 2)
    )

    if actual_fingerprint.lower() != FINGERPRINT.lower():
        fail(
            "PRIVATE KEY FINGERPRINT MISMATCH. "
            "The PEM does not match OCI_FINGERPRINT. "
            "Check that you uploaded the correct API signing key."
        )

    log("Private key fingerprint verified.")

    # OCI Python SDK Signer expects a key-file location. The GitHub
    # secret contains the PEM contents, so write them briefly to a
    # permission-restricted temporary file and remove it after loading.
    key_path = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", prefix="oci_api_key_",
            suffix=".pem", delete=False
        ) as key_file:
            os.chmod(key_file.name, 0o600)
            key_file.write(PRIVATE_KEY)
            key_file.flush()
            key_path = key_file.name

        signer = oci.signer.Signer(
            tenancy=TENANCY,
            user=USER_OCID,
            fingerprint=FINGERPRINT,
            private_key_file_location=key_path,
            pass_phrase=PASSPHRASE or None,
        )

    except Exception as error:
        fail(
            "Could not initialize OCI signer: "
            f"{type(error).__name__}: {error}"
        )
    finally:
        if key_path:
            try:
                os.remove(key_path)
            except OSError:
                log("WARNING: Could not remove temporary OCI key file.")

    return signer


# ============================================================
# OCI CLIENTS
# ============================================================

def create_clients():

    signer = create_oci_signer()

    config = {
        "region": REGION,
    }

    identity = oci.identity.IdentityClient(
        config,
        signer=signer,
    )

    compute = oci.core.ComputeClient(
        config,
        signer=signer,
    )

    network = oci.core.VirtualNetworkClient(
        config,
        signer=signer,
    )

    return identity, compute, network


# ============================================================
# GITHUB OUTPUT
# ============================================================

def set_github_output(key, value):

    path = os.environ.get("GITHUB_OUTPUT")

    if not path:
        return

    with open(path, "a", encoding="utf-8") as file:
        file.write(f"{key}={value}\n")


# ============================================================
# EMAIL
# ============================================================

def send_email(subject, body):

    if not (SMTP_USER and SMTP_PASS and EMAIL_TO):
        log("Email settings missing. Skipping notification.")
        return

    message = EmailMessage()

    message["Subject"] = subject
    message["From"] = SMTP_USER
    message["To"] = EMAIL_TO

    message.set_content(body)

    try:

        if SMTP_PORT == 465:

            with smtplib.SMTP_SSL(
                SMTP_HOST,
                SMTP_PORT,
                timeout=30,
            ) as server:

                server.login(SMTP_USER, SMTP_PASS)
                server.send_message(message)

        else:

            with smtplib.SMTP(
                SMTP_HOST,
                SMTP_PORT,
                timeout=30,
            ) as server:

                server.starttls()
                server.login(SMTP_USER, SMTP_PASS)
                server.send_message(message)

        log("Email notification sent.")

    except Exception as error:

        log(
            f"Email failed: {type(error).__name__}: "
            f"{error}"
        )


# ============================================================
# OCI HELPERS
# ============================================================

NO_RETRY = oci.retry.NoneRetryStrategy()


def is_capacity_error(error):

    message = f"{error.code} {error.message}".lower()

    return "capacity" in message


def find_existing_instance(compute):

    instances = oci.pagination.list_call_get_all_results(
        compute.list_instances,
        compartment_id=COMPARTMENT,
        display_name=DISPLAY_NAME,
    ).data

    for instance in instances:

        if instance.lifecycle_state not in (
            "TERMINATED",
            "TERMINATING",
        ):
            return instance

    return None


def pick_availability_domain(identity):

    if AVAILABILITY_DOMAIN:
        return AVAILABILITY_DOMAIN

    domains = identity.list_availability_domains(
        compartment_id=TENANCY,
    ).data

    if not domains:
        fail("No availability domains found.")

    mask(domains[0].name)

    return domains[0].name


def has_internet_route(network, route_table_id):

    try:

        rules = network.get_route_table(
            route_table_id
        ).data.route_rules or []

    except oci.exceptions.ServiceError:
        return False

    return any(
        rule.network_entity_id
        and rule.network_entity_id.startswith(
            "ocid1.internetgateway"
        )
        and rule.destination == "0.0.0.0/0"
        for rule in rules
    )


def pick_subnet(network):

    if SUBNET_OCID:
        return SUBNET_OCID

    subnets = oci.pagination.list_call_get_all_results(
        network.list_subnets,
        compartment_id=COMPARTMENT,
        lifecycle_state="AVAILABLE",
    ).data

    public_subnets = [
        subnet
        for subnet in subnets
        if not subnet.prohibit_public_ip_on_vnic
    ]

    usable = [
        subnet
        for subnet in public_subnets
        if has_internet_route(
            network,
            subnet.route_table_id,
        )
    ]

    if not usable:

        fail(
            "No public subnet with internet connectivity found. "
            "Create a VCN with Internet Connectivity in OCI."
        )

    log(
        f"Found {len(usable)} internet-connected public subnet(s)."
    )

    return usable[0].id


def pick_image(compute):

    if IMAGE_OCID:
        return IMAGE_OCID

    images = compute.list_images(
        compartment_id=COMPARTMENT,
        operating_system=OS_NAME,
        operating_system_version=OS_VERSION,
        shape=SHAPE,
        sort_by="TIMECREATED",
        sort_order="DESC",
    ).data

    preferred = [
        image
        for image in images
        if "minimal" not in image.display_name.lower()
        and "gpu" not in image.display_name.lower()
    ]

    chosen = (preferred or images or [None])[0]

    if chosen is None:

        fail(
            f"No compatible image found for {OS_NAME} "
            f"{OS_VERSION}. Set OCI_IMAGE_OCID manually."
        )

    log(f"Selected image: {chosen.display_name}")

    return chosen.id


def public_ip_of(compute, network, instance_id):

    attachments = compute.list_vnic_attachments(
        compartment_id=COMPARTMENT,
        instance_id=instance_id,
    ).data

    for attachment in attachments:

        if attachment.lifecycle_state != "ATTACHED":
            continue

        vnic = network.get_vnic(
            attachment.vnic_id
        ).data

        if vnic.public_ip:
            return vnic.public_ip

    return None


def wait_until_running(compute, instance_id, timeout=600):

    deadline = time.time() + timeout

    state = None

    while time.time() < deadline:

        state = compute.get_instance(
            instance_id
        ).data.lifecycle_state

        if state in (
            "RUNNING",
            "TERMINATED",
            "TERMINATING",
        ):
            return state

        time.sleep(10)

    return state


# ============================================================
# MAIN
# ============================================================

def run():

    log("Starting OCI A1 Sniper.")
    log(f"Region: {REGION}")

    identity, compute, network = create_clients()

    # Authentication check.

    identity.get_user(USER_OCID)

    log("Oracle authentication successful.")

    # Existing instance check.

    existing = find_existing_instance(compute)

    if existing:

        log("An existing instance was found. No new instance needed.")

        set_github_output("done", "true")

        return

    # Detect infrastructure.

    log("Detecting availability domain...")

    availability_domain = pick_availability_domain(identity)

    log("Detecting public subnet...")

    subnet_id = pick_subnet(network)

    log("Detecting compatible Ubuntu image...")

    image_id = pick_image(compute)

    sizes = (
        ", ".join(
            f"{cpu:g} OCPU/{memory:g} GB"
            for cpu, memory in SHAPE_CONFIGS
        )
        if IS_FLEX
        else "fixed size"
    )

    log(f"Shape: {SHAPE}")
    log(f"Trying configurations: {sizes}")

    deadline = time.time() + RUN_MINUTES * 60

    attempt = 0

    while time.time() < deadline:

        attempt += 1

        wait = RETRY_INTERVAL

        limit_hits = 0

        for ocpus, memory in SHAPE_CONFIGS:

            if time.time() >= deadline:
                break

            size = (
                f"{ocpus:g} OCPU/{memory:g} GB"
                if IS_FLEX
                else "fixed size"
            )

            log(f"Attempt #{attempt}: Trying {size}...")

            details = oci.core.models.LaunchInstanceDetails(

                compartment_id=COMPARTMENT,

                availability_domain=availability_domain,

                display_name=DISPLAY_NAME,

                shape=SHAPE,

                shape_config=(
                    oci.core.models.LaunchInstanceShapeConfigDetails(
                        ocpus=ocpus,
                        memory_in_gbs=memory,
                    )
                    if IS_FLEX
                    else None
                ),

                source_details=(
                    oci.core.models.InstanceSourceViaImageDetails(
                        image_id=image_id,
                        boot_volume_size_in_gbs=BOOT_VOLUME_GB,
                    )
                ),

                create_vnic_details=(
                    oci.core.models.CreateVnicDetails(
                        subnet_id=subnet_id,
                        assign_public_ip=True,
                    )
                ),

                metadata={
                    "ssh_authorized_keys": SSH_PUBLIC_KEY,
                },
            )

            try:

                instance = compute.launch_instance(
                    details,
                    retry_strategy=NO_RETRY,
                ).data

            except oci.exceptions.ServiceError as error:

                if is_capacity_error(error):

                    log(f"{size}: No capacity currently available.")

                    time.sleep(3)

                    continue

                if error.status == 429:

                    log("OCI rate limit reached. Backing off.")

                    wait = RETRY_INTERVAL * 3

                    break

                if (
                    error.code == "LimitExceeded"
                    or "limit" in (error.message or "").lower()
                ):

                    log(f"{size}: OCI service limit exceeded.")

                    limit_hits += 1

                    if limit_hits == len(SHAPE_CONFIGS):

                        send_email(
                            "OCI Sniper stopped: quota limit",
                            "All configured instance sizes were "
                            "rejected because of OCI limits.\n\n"
                            "Check your Always Free quota and "
                            "existing instances.",
                        )

                        set_github_output("done", "true")

                        return

                    continue

                raise

            # Launch accepted.

            mask(instance.id)

            log(
                f"Launch accepted with {size}. "
                "Waiting for instance startup..."
            )

            state = wait_until_running(
                compute,
                instance.id,
            )

            if state in ("TERMINATED", "TERMINATING"):

                log(
                    f"Instance entered {state}. "
                    "Trying again."
                )

                continue

            ip = public_ip_of(
                compute,
                network,
                instance.id,
            )

            mask(ip)

            ip_text = ip or (
                "Not assigned yet. Check OCI Console."
            )

            log(
                f"SUCCESS: Instance state is {state}. "
                "Sending details by email."
            )

            send_email(
                "OCI Always Free Instance Created",

                f"""
Your Oracle Cloud instance has been created.

Name: {DISPLAY_NAME}

Shape: {SHAPE}

Configuration: {size}

Region: {REGION}

State: {state}

Public IP: {ip_text}

Instance OCID: {instance.id}

SSH connection:

ssh -i <your-private-key> ubuntu@{ip_text}

For Oracle Linux, use opc instead of ubuntu.

Remember to keep your private SSH key secure.
""",
            )

            set_github_output("done", "true")

            return

        if time.time() + wait > deadline:

            break

        log(
            f"Attempt #{attempt} finished. "
            f"Retrying in {wait} seconds."
        )

        time.sleep(wait)

    log(
        "No capacity found during this run. "
        "The next scheduled GitHub Actions run will retry."
    )


# ============================================================
# ENTRY POINT
# ============================================================

def main():

    try:

        run()

    except oci.exceptions.ServiceError as error:

        hint = ""

        if error.status == 401:

            hint = (
                " Check OCI_USER_OCID, OCI_TENANCY_OCID, "
                "OCI_FINGERPRINT, OCI_PRIVATE_KEY, "
                "API signing key registration and IAM policies."
            )

        elif error.status == 404:

            hint = (
                " Check the OCIDs, region and resource permissions."
            )

        elif error.status == 429:

            hint = " OCI rate limit reached."

        fail(
            f"HTTP {error.status} {error.code}: "
            f"{error.message}.{hint}"
        )

    except oci.exceptions.InvalidConfig:

        fail(
            "Invalid OCI configuration. "
            "Check your credentials and region."
        )

    except KeyboardInterrupt:

        log("Execution interrupted.")

        sys.exit(130)

    except Exception as error:

        fail(
            f"{type(error).__name__}: {error}"
        )


if __name__ == "__main__":
    main()
            
