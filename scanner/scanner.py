
import ipaddress
import nmap

from analyzer.windows_inventory import collect_local_windows_inventory

# ==========================================================
# AUTHORIZED SCANNING PROFILES
# ==========================================================

SMB_SCRIPTS = "smb-protocols,smb2-security-mode"

SCAN_PROFILES = {
    "quick": {
        "name": "Quick Scan",
        "description": "Fast reconnaissance using the top 100 TCP ports.",
        "arguments": (
            "-sT --top-ports 100 -T3 --reason"
        )
    },

    "standard": {
        "name": "Standard Scan",
        "description": "Service detection with SMB security assessment.",
        "arguments": (
            "-sT -sV --version-intensity 7 "
            "--top-ports 100 -T3 --reason "
            f"--script {SMB_SCRIPTS}"
        )
    },

"comprehensive": {
    "name": "Comprehensive Scan",
    "description": "Extended service detection, OS fingerprinting and SMB assessment.",
    "arguments": (
        "-sT -sV -O --osscan-limit "
        "--version-intensity 9 "
        "--top-ports 1000 -T3 --reason "
        f"--script {SMB_SCRIPTS}"
    )
}
}


# ==========================================================
# TARGET VALIDATION
# ==========================================================

def validate_target(target):

    try:
        network = ipaddress.ip_network(
            target,
            strict=False
        )

        if network.version != 4:
            raise ValueError(
                "Only IPv4 targets are supported."
            )

        allowed_networks = [
            ipaddress.ip_network("10.0.0.0/8"),
            ipaddress.ip_network("172.16.0.0/12"),
            ipaddress.ip_network("192.168.0.0/16"),
            ipaddress.ip_network("127.0.0.0/8")
        ]

        if not any(
            network.subnet_of(allowed)
            for allowed in allowed_networks
        ):
            raise ValueError(
                "Only RFC1918 private or localhost targets are allowed."
            )

        if network.num_addresses > 256:
            raise ValueError(
                "Network range must not exceed /24."
            )

        return str(network)

    except ValueError as error:
        raise ValueError(str(error))

# ==========================================================
# FINGERPRINT STATUS
# ==========================================================

def get_fingerprint_status(product, version, cpe):

    if product and version and cpe:
        return "HIGH"

    if product and version:
        return "MEDIUM"

    if product or cpe:
        return "PARTIAL"

    return "UNKNOWN"


# ==========================================================
# PROCESS PORT INFORMATION
# ==========================================================

def process_port(port, details):

    product = details.get("product", "").strip()
    version = details.get("version", "").strip()
    extra = details.get("extrainfo", "").strip()

    cpe = details.get("cpe", "")

    if isinstance(cpe, list):
        cpe = cpe[0] if cpe else ""

    return {
        "port": port,
        "state": details.get("state", "unknown"),
        "service": details.get("name", "unknown"),
        "product": product,
        "version": version,
        "extra": extra,

        # Fingerprint information
        "cpe": cpe,
        "method": details.get("method", ""),
        "confidence": details.get("conf", ""),
        "tunnel": details.get("tunnel", ""),

        # Fingerprint classification
        "fingerprint_status": get_fingerprint_status(
            product,
            version,
            cpe
        )
    }


# ==========================================================
# HOST SCRIPT COLLECTION
# ==========================================================

def collect_host_scripts(host_data):

    scripts = {}

    try:

        # Correct Python-Nmap hostscript extraction
        results = host_data.get("hostscript", [])

        for result in results:

            script_id = result.get("id", "")
            output = result.get("output", "")

            if script_id:

                scripts[script_id] = output

    except Exception as error:

        print(
            "Host script collection warning:",
            error
        )

    return scripts


# ==========================================================
# SMB EVIDENCE EXTRACTION
# ==========================================================

def extract_smb_evidence(scripts):

    protocols_output = scripts.get(
        "smb-protocols", ""
    )

    security_output = scripts.get(
        "smb2-security-mode", ""
    )

    dialects = []

    supported_dialects = [
        "2.0.2",
        "2.1",
        "3.0",
        "3.0.2",
        "3.1.1"
    ]

    for dialect in supported_dialects:

        if dialect in protocols_output:
            dialects.append(dialect)

    signing_status = "UNKNOWN"

    if "Message signing enabled and required" in security_output:

        signing_status = "ENABLED_REQUIRED"

    elif "Message signing enabled but not required" in security_output:

        signing_status = "ENABLED_NOT_REQUIRED"

    elif "Message signing disabled" in security_output:

        signing_status = "DISABLED"

    return {
        "protocols": dialects,
        "smb1_observed": (
            "NT LM 0.12" in protocols_output
            or "SMBv1" in protocols_output
        ),
        "signing_status": signing_status,
        "protocol_evidence": protocols_output,
        "security_evidence": security_output
    }


# ==========================================================
# HOST OS FINGERPRINT EXTRACTION
# ==========================================================

def extract_os_evidence(host_data):

    os_matches = host_data.get("osmatch", [])

    if not os_matches:
        return {
            "os_name": "Unknown",
            "os_accuracy": 0,
            "os_family": "Unknown",
            "os_generation": "Unknown",
            "os_type": "Unknown",
            "os_vendor": "Unknown",
            "os_cpe": "",
            "os_fingerprint_status": "UNKNOWN"
        }

    # Select the highest-accuracy OS match
    best_match = max(
        os_matches,
        key=lambda item: int(item.get("accuracy", 0))
    )

    os_classes = best_match.get("osclass", [])

    best_class = {}

    if os_classes:
        best_class = max(
            os_classes,
            key=lambda item: int(item.get("accuracy", 0))
        )

    cpe_values = best_class.get("cpe", [])

    if isinstance(cpe_values, list):
        os_cpe = cpe_values[0] if cpe_values else ""
    else:
        os_cpe = cpe_values or ""

    return {
        "os_name": best_match.get("name", "Unknown"),
        "os_accuracy": int(best_match.get("accuracy", 0)),
        "os_family": best_class.get("osfamily", "Unknown"),
        "os_generation": best_class.get("osgen", "Unknown"),
        "os_type": best_class.get("type", "Unknown"),
        "os_vendor": best_class.get("vendor", "Unknown"),
        "os_cpe": os_cpe,
        "os_fingerprint_status": "MATCHED"
    }

# ==========================================================
# NETWORK SCANNER
# ==========================================================


def scan_network(target, profile="standard"):

    # Validate target
    target = validate_target(target)

    # Validate scan profile
    if profile not in SCAN_PROFILES:

        raise ValueError(
            "Invalid scan profile. "
            "Choose quick, standard or comprehensive."
        )

    scan_arguments = SCAN_PROFILES[profile]["arguments"]

    # Initialize Nmap
    try:

        scanner = nmap.PortScanner()

        scanner.scan(
            hosts=target,
            arguments=scan_arguments,
            timeout=600
        )

    except nmap.PortScannerError as error:

        raise RuntimeError(
            f"Nmap scanning error: {error}"
        )

    except Exception as error:

        raise RuntimeError(
            f"Unable to complete network scan: {error}"
        )

    # Process discovered hosts
    hosts = []

    for host_ip in scanner.all_hosts():

        host_data = scanner[host_ip]

        # Collect host-level scripts
        scripts = collect_host_scripts(host_data)

        # Build host record with original Nmap evidence
        host = {
            "ip": host_ip,
            "hostname": host_data.hostname(),
            "state": host_data.state(),
            "ports": [],

            # Preserve Nmap OS fingerprint
            **extract_os_evidence(host_data),

            # Raw script evidence
            "scripts": scripts,

            # Structured SMB evidence
            "smb": extract_smb_evidence(scripts)
        }

        # Collect local Windows inventory only
        # when the discovered IP exactly matches this machine.
        try:

            local_inventory = collect_local_windows_inventory(
                host_ip
            )

            if local_inventory:

                host.update(local_inventory)

                print(
                    f"LOCAL WINDOWS INVENTORY: {host_ip} "
                    f"[{local_inventory['os_inventory_collection_status']}]"
                )

            else:

                host["os_inventory_collection_status"] = (
                    "NOT_LOCAL_TARGET"
                )

        except Exception as inventory_error:

            host["os_inventory_collection_status"] = (
                "COLLECTION_ERROR"
            )

            host["os_inventory_error"] = str(
                inventory_error
            )

            print(
                f"Windows inventory warning for {host_ip}: "
                f"{inventory_error}"
            )

        # Process TCP ports
        if "tcp" in host_data:

            for port, details in host_data["tcp"].items():

                port_data = process_port(
                    port,
                    details
                )

                host["ports"].append(port_data)

        hosts.append(host)

    return hosts
