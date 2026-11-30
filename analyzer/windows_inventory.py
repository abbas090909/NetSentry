
import ipaddress
import json
import re
import subprocess
from functools import lru_cache


def normalize_windows_inventory(raw_inventory):
    """Normalize Windows CIM identity and registry evidence."""

    raw_inventory = raw_inventory or {}

    registry_product = str(
        raw_inventory.get("ProductName") or ""
    ).strip()

    cim_caption = str(
        raw_inventory.get("OsCaption") or ""
    ).strip()

    # CIM provides the primary Windows identity.
    if cim_caption.lower().startswith("microsoft "):
        product_name = cim_caption[len("Microsoft "):].strip()
    else:
        product_name = cim_caption

    if not product_name:
        product_name = registry_product or "Unknown"

    display_version = str(
        raw_inventory.get("DisplayVersion") or ""
    ).strip()

    current_build = str(
        raw_inventory.get("OsBuildNumber") or
        raw_inventory.get("CurrentBuild") or ""
    ).strip()

    ubr = str(raw_inventory.get("UBR") or "").strip()

    edition_id = str(
        raw_inventory.get("EditionID") or ""
    ).strip()

    architecture = str(
        raw_inventory.get("OsArchitecture") or ""
    ).strip()

    os_version = str(
        raw_inventory.get("OsVersion") or ""
    ).strip()

    if not re.fullmatch(r"\d{4,6}", current_build):
        current_build = "Unknown"

    if ubr and not ubr.isdigit():
        ubr = "Unknown"

    if display_version and not re.fullmatch(
        r"\d{2}H[12]", display_version, re.IGNORECASE
    ):
        display_version = "Unknown"

    if current_build != "Unknown" and ubr.isdigit():
        full_build = f"10.0.{current_build}.{ubr}"
    elif current_build != "Unknown":
        full_build = f"10.0.{current_build}"
    else:
        full_build = "Unknown"

    cim_confirmed = bool(cim_caption)

    inventory = {
        "os_product": product_name or "Unknown",
        "os_registry_product": registry_product or "Unknown",
        "os_cim_caption": cim_caption or "Unknown",
        "os_version": os_version or "Unknown",
        "os_edition": edition_id or "Unknown",
        "os_display_version": display_version or "Unknown",
        "os_build": current_build,
        "os_ubr": ubr or "Unknown",
        "os_full_build": full_build,
        "os_architecture": architecture or "Unknown",
        "os_evidence_source": "LOCAL_WINDOWS_CIM_AND_REGISTRY",
        "os_identity_source": (
            "WIN32_OPERATING_SYSTEM_CIM"
            if cim_confirmed
            else "REGISTRY_FALLBACK"
        ),
        "os_identity_status": (
            "CIM_CONFIRMED"
            if cim_confirmed
            else "NOT_INDEPENDENTLY_CONFIRMED"
        ),
        "os_verification_status": "PARTIAL"
    }

    if (
        current_build != "Unknown"
        and display_version != "Unknown"
        and edition_id
    ):
        inventory["os_verification_status"] = "VERSION_VERIFIED"

    warning = ""

    if (
        cim_caption
        and registry_product
        and cim_caption.lower().replace("microsoft ", "", 1)
        != registry_product.lower()
    ):
        warning = (
            f"Registry ProductName reports {registry_product}, "
            f"while Win32_OperatingSystem identifies {product_name}."
        )

    elif (
        not cim_caption
        and registry_product.lower().startswith("windows 10")
        and current_build != "Unknown"
        and int(current_build) >= 22000
    ):
        warning = (
            "Registry ProductName conflicts with the Windows "
            "build family. CIM identity was unavailable."
        )

    inventory["os_metadata_warning"] = warning

    return inventory


@lru_cache(maxsize=1)
def _collect_local_windows_data():
    """
    Collect local Windows CIM and registry evidence once
    per Python process.
    """

    powershell_script = r"""
    $addresses = @(
        Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Select-Object -ExpandProperty IPAddress
    )

    $registry = Get-ItemProperty `
        "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion"

    $os = Get-CimInstance Win32_OperatingSystem

    $result = @{
        LocalIPv4 = $addresses
        ProductName = $registry.ProductName
        DisplayVersion = $registry.DisplayVersion
        CurrentBuild = $registry.CurrentBuild
        UBR = [string]$registry.UBR
        EditionID = $registry.EditionID

        OsCaption = $os.Caption
        OsVersion = $os.Version
        OsBuildNumber = $os.BuildNumber
        OsArchitecture = $os.OSArchitecture

        Hostname = $env:COMPUTERNAME
    }

    $result | ConvertTo-Json -Compress -Depth 3
    """

    try:
        process = subprocess.run(
            [
                "powershell.exe",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                powershell_script
            ],
            capture_output=True,
            text=True,
            timeout=25,
            check=True
        )

        collected = json.loads(process.stdout.strip())

        if not isinstance(collected, dict):
            return None

        return collected

    except (
        OSError,
        subprocess.SubprocessError,
        json.JSONDecodeError,
        TypeError
    ):
        return None


def collect_local_windows_inventory(target_ip):
    """
    Return local inventory only for an exact local IPv4 match.
    Never assign local inventory to a remote host.
    """

    try:
        target_ip = str(ipaddress.ip_address(target_ip))

        if ipaddress.ip_address(target_ip).version != 4:
            return None

    except ValueError:
        return None

    collected = _collect_local_windows_data()

    if not collected:
        return None

    local_addresses = collected.get("LocalIPv4", [])

    if isinstance(local_addresses, str):
        local_addresses = [local_addresses]

    if target_ip not in local_addresses:
        return None

    inventory = normalize_windows_inventory(collected)

    inventory["os_local_hostname"] = (
        collected.get("Hostname") or "Unknown"
    )

    inventory["os_local_ip"] = target_ip
    inventory["os_inventory_collection_status"] = "COLLECTED"

    return inventory
