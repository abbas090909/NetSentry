
import re
import requests


# ==========================================================
# NETSENTRY - CVE INTELLIGENCE ENGINE
# Data Source: NIST National Vulnerability Database (NVD)
# ==========================================================

NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

REQUEST_TIMEOUT = (10, 60)
MAX_QUERIES_PER_SCAN = 4
MAX_OS_QUERIES_PER_SCAN = 1
MAX_RESULTS_PER_QUERY = 10

UNKNOWN_VERSIONS = ("", "unknown", "n/a", "none", "null")

MATCH = "MATCH"
NO_MATCH = "NO_MATCH"
UNKNOWN = "UNKNOWN"


# ==========================================================
# 1. CVSS METRICS
# ==========================================================

def get_cvss_metrics(metrics):
    metric_versions = [
        "cvssMetricV40",
        "cvssMetricV31",
        "cvssMetricV30",
        "cvssMetricV2"
    ]

    for metric_version in metric_versions:
        entries = metrics.get(metric_version, [])

        if not entries:
            continue

        metric = entries[0]
        cvss_data = metric.get("cvssData", {})

        return {
            "version": metric_version.replace(
                "cvssMetricV", "CVSS "
            ),
            "score": cvss_data.get("baseScore"),
            "severity": str(
                cvss_data.get("baseSeverity")
                or metric.get("baseSeverity")
                or "UNKNOWN"
            ).upper(),
            "vector": cvss_data.get("vectorString", "")
        }

    return {
        "version": "Unavailable",
        "score": None,
        "severity": "UNKNOWN",
        "vector": ""
    }


# ==========================================================
# 2. CVE INFORMATION EXTRACTION
# ==========================================================

def extract_description(cve):
    for item in cve.get("descriptions", []):
        if item.get("lang") == "en":
            return item.get("value", "")

    return "No English description available."


def extract_references(cve):
    references = []

    for item in cve.get("references", [])[:5]:
        url = item.get("url")

        if url and url not in references:
            references.append(url)

    return references


# ==========================================================
# 3. NVD API REQUEST
# ==========================================================

def nvd_request(params):
    try:
        response = requests.get(
            NVD_API_URL,
            params=params,
            timeout=REQUEST_TIMEOUT,
            headers={
                "User-Agent": "NetSentry-Security-Assessment/3.2"
            }
        )

        response.raise_for_status()

        return response.json()

    except requests.exceptions.Timeout:
        raise RuntimeError(
            "NVD API request timed out."
        )

    except requests.exceptions.HTTPError as error:
        status = (
            error.response.status_code
            if error.response is not None
            else "unknown"
        )

        if status == 429:
            raise RuntimeError(
                "NVD API rate limit reached. Try again later."
            )

        raise RuntimeError(
            f"NVD API HTTP error: {status}"
        )

    except requests.exceptions.RequestException as error:
        raise RuntimeError(
            f"NVD connection error: {error}"
        )

    except ValueError:
        raise RuntimeError(
            "NVD API returned invalid JSON."
        )


def format_cve_record(cve, product="", version="Unknown"):
    cvss = get_cvss_metrics(
        cve.get("metrics", {})
    )

    return {
        "cve_id": cve.get("id", "Unknown"),
        "description": extract_description(cve),

        "cvss_score": cvss["score"],
        "cvss_severity": cvss["severity"],
        "cvss_version": cvss["version"],
        "cvss_vector": cvss["vector"],

        "product": product,
        "detected_version": version or "Unknown",

        "references": extract_references(cve),
        "configurations": cve.get("configurations", []),

        "match_status": "UNVERIFIED",
        "confidence": "KEYWORD_ONLY",

        "source": "NIST NVD API 2.0"
    }






# ==========================================================
# 4. NVD CVE SEARCH
# ==========================================================





def search_cves(product, version="Unknown"):
    """
    Discover candidate CVEs using product keyword.

    Keyword search does not prove vulnerability applicability.
    """

    if not product:
        return []

    product = str(product).strip()

    if not product:
        return []

    version = str(version or "Unknown").strip()

    if version.lower() in UNKNOWN_VERSIONS:
        version = "Unknown"

    data = nvd_request({
        "keywordSearch": product,
        "resultsPerPage": MAX_RESULTS_PER_QUERY
    })

    vulnerabilities = []

    for item in data.get("vulnerabilities", []):
        cve = item.get("cve", {})

        vulnerabilities.append(
            format_cve_record(
                cve,
                product,
                version
            )
        )

    return vulnerabilities

def search_os_cves(os_cpe):
    """
    Discover operating system CVEs using NVD CPE
    virtualMatchString instead of broad keywords.
    """

    if not os_cpe:
        return []

    parsed = parse_cpe(os_cpe)

    if not parsed or parsed.get("part") != "o":
        return []

    vendor = parsed.get("vendor")
    product = parsed.get("product")

    if not vendor or not product:
        return []

    # Build a CPE 2.3 match string.
    virtual_match_string = (
        f"cpe:2.3:o:{vendor}:{product}:"
        "*:*:*:*:*:*:*:*"
    )

    data = nvd_request({
        "virtualMatchString": virtual_match_string,
        "resultsPerPage": MAX_RESULTS_PER_QUERY
    })

    vulnerabilities = []

    for item in data.get("vulnerabilities", []):

        cve = item.get("cve", {})

        record = format_cve_record(
            cve,
            product=vendor + " " + product,
            version="Unknown"
        )

        record["source"] = "NVD CPE MATCH"
        record["search_method"] = "virtualMatchString"
        record["matched_cpe"] = virtual_match_string

        vulnerabilities.append(record)

    return vulnerabilities
# ==========================================================
# 5. PRODUCT NORMALIZATION
# ==========================================================

def normalize_product(value):
    return re.sub(
        r"[^a-z0-9]",
        "",
        str(value or "").lower()
    )


def product_matches(
    detected_product,
    cpe_vendor,
    cpe_product
):
    """
    Strict product identity comparison.

    Exact normalized product identity is required.
    Substring matching is intentionally avoided.
    """

    detected = normalize_product(
        detected_product
    )

    vendor = normalize_product(
        cpe_vendor
    )

    product = normalize_product(
        cpe_product
    )

    if not detected or not product:
        return False

    if product in ("*", "-"):
        return False

    # Exact product identity.
    if detected == product:
        return True

    # Exact vendor + product identity.
    combined = vendor + product

    if combined and detected == combined:
        return True

    return False


def same_vendor_detected(detected_product, cpe_vendor):
    """
    Identify a possible vendor relationship.

    This does not establish exact software identity.
    """

    detected = normalize_product(
        detected_product
    )

    vendor = normalize_product(
        cpe_vendor
    )

    return bool(
        detected
        and vendor
        and vendor in detected
    )


# ==========================================================
# 6. VERSION PARSING
# ==========================================================

def parse_numeric_version(version):
    version = str(version).strip()

    if not re.fullmatch(
        r"\d+(?:\.\d+)*",
        version
    ):
        return None

    return tuple(
        int(part)
        for part in version.split(".")
    )


def compare_versions(first, second):
    """
    Compare numeric software versions.

    Returns:
        1  first > second
        0  equal
       -1  first < second
       None if versions cannot be compared safely.
    """

    a = parse_numeric_version(first)
    b = parse_numeric_version(second)

    if a is None or b is None:
        return None

    length = max(len(a), len(b))

    a += (0,) * (length - len(a))
    b += (0,) * (length - len(b))

    return (a > b) - (a < b)


# ==========================================================
# 7. CPE MATCH COLLECTION AND PARSING
# ==========================================================

def collect_cpe_matches(data):
    matches = []

    if isinstance(data, list):

        for item in data:
            matches.extend(
                collect_cpe_matches(item)
            )

    elif isinstance(data, dict):

        entries = data.get("cpeMatch", [])

        if isinstance(entries, list):
            matches.extend(entries)

        for key, value in data.items():

            if key != "cpeMatch":
                matches.extend(
                    collect_cpe_matches(value)
                )

    return matches


def split_cpe_components(criteria):
    """
    Split CPE 2.3 components while respecting escaped colons.
    """

    components = []
    current = []
    escaped = False

    for character in str(criteria):

        if escaped:
            current.append(character)
            escaped = False
            continue

        if character == "\\":
            escaped = True
            current.append(character)
            continue

        if character == ":":
            components.append(
                "".join(current)
            )
            current = []
            continue

        current.append(character)

    if escaped:
        current.append("\\")

    components.append(
        "".join(current)
    )

    return components



def parse_cpe(criteria):
    """
    Parse both CPE 2.2 URI and CPE 2.3 formatted strings.

    Supported examples:

    CPE 2.2:
    cpe:/o:microsoft:windows_11

    CPE 2.3:
    cpe:2.3:o:microsoft:windows_11:*:*:*:*:*:*:*:*
    """

    if not criteria:
        return None

    criteria = str(criteria).strip()

    parts = split_cpe_components(criteria)

    # ==============================================
    # CPE 2.3 FORMATTED STRING
    # ==============================================

    if (
        len(parts) == 13
        and parts[0] == "cpe"
        and parts[1] == "2.3"
    ):

        return {
            "part": parts[2],
            "vendor": parts[3],
            "product": parts[4],
            "version": parts[5],
            "raw": criteria
        }

    # ==============================================
    # CPE 2.2 URI FORMAT
    # ==============================================

    if (
        len(parts) >= 4
        and parts[0] == "cpe"
        and parts[1].startswith("/")
    ):

        part = parts[1][1:]

        if part not in ("a", "o", "h"):
            return None

        vendor = parts[2]
        product = parts[3]

        version = (
            parts[4]
            if len(parts) > 4
            else "*"
        )

        if not vendor or not product:
            return None

        return {
            "part": part,
            "vendor": vendor,
            "product": product,
            "version": version,
            "raw": criteria
        }

    return None


# ==========================================================
# 8. INDIVIDUAL CPE VERSION EVALUATION
# ==========================================================


def check_version_range(version, item):
    """
    Evaluate one NVD CPE version criterion.

    Returns only:
    MATCH, NO_MATCH, UNKNOWN.

    Unknown or insufficient version evidence
    never produces a confirmed match.
    """

    if (
        not version
        or str(version).strip().lower() in UNKNOWN_VERSIONS
    ):
        return UNKNOWN

    parsed = parse_cpe(
        item.get("criteria", "")
    )

    if not parsed:
        return UNKNOWN

    cpe_version = parsed["version"]

    # Exact CPE version.
    if cpe_version not in ("*", "-"):

        comparison = compare_versions(
            version,
            cpe_version
        )

        if comparison is None:
            return UNKNOWN

        return MATCH if comparison == 0 else NO_MATCH

    boundaries = [
        "versionStartIncluding",
        "versionStartExcluding",
        "versionEndIncluding",
        "versionEndExcluding"
    ]

    has_boundaries = any(
        item.get(key)
        for key in boundaries
    )

    # Wildcard without version boundaries:
    # Product identity alone is insufficient to
    # establish version applicability.
    if not has_boundaries:
        return UNKNOWN

    for key in boundaries:

        boundary = item.get(key)

        if not boundary:
            continue

        comparison = compare_versions(
            version,
            boundary
        )

        if comparison is None:
            return UNKNOWN

        if (
            key == "versionStartIncluding"
            and comparison < 0
        ):
            return NO_MATCH

        if (
            key == "versionStartExcluding"
            and comparison <= 0
        ):
            return NO_MATCH

        if (
            key == "versionEndIncluding"
            and comparison > 0
        ):
            return NO_MATCH

        if (
            key == "versionEndExcluding"
            and comparison >= 0
        ):
            return NO_MATCH

    return MATCH


# ==========================================================
# 9. TRI-STATE LOGIC
# ==========================================================

def combine_results(operator, results):
    """
    Three-valued logical evaluation.
    """

    if not results:
        return UNKNOWN

    operator = str(operator).upper()

    if operator == "AND":

        if NO_MATCH in results:
            return NO_MATCH

        if all(
            result == MATCH
            for result in results
        ):
            return MATCH

        return UNKNOWN

    if operator == "OR":

        if MATCH in results:
            return MATCH

        if all(
            result == NO_MATCH
            for result in results
        ):
            return NO_MATCH

        return UNKNOWN

    return UNKNOWN


def negate_result(result):
    if result == MATCH:
        return NO_MATCH

    if result == NO_MATCH:
        return MATCH

    return UNKNOWN


# ==========================================================
# 10. INVENTORY MATCHING
# ==========================================================



def find_inventory_match(cpe, inventory):
    """
    Find matching inventory evidence using exact
    product identity and CPE part classification.

    OS evidence and application evidence must
    never be mixed.
    """

    exact_product_seen = False
    uncertain_version = False

    for software in inventory:

        product = software.get("product", "")
        version = software.get("version", "")

        if not product:
            continue

        # Enforce CPE part separation.
        inventory_part = software.get("part")

        if (
            inventory_part
            and inventory_part != cpe.get("part")
        ):
            continue

        if not product_matches(
            product,
            cpe["vendor"],
            cpe["product"]
        ):
            continue

        exact_product_seen = True

        if (
            not version
            or str(version).strip().lower() in UNKNOWN_VERSIONS
        ):
            uncertain_version = True
            continue

        result = check_version_range(
            version,
            {
                "criteria": cpe["raw"],
                "versionStartIncluding": software.get(
                    "versionStartIncluding"
                ),
                "versionStartExcluding": software.get(
                    "versionStartExcluding"
                ),
                "versionEndIncluding": software.get(
                    "versionEndIncluding"
                ),
                "versionEndExcluding": software.get(
                    "versionEndExcluding"
                )
            }
        )

        if result == MATCH:
            return MATCH

        if result == UNKNOWN:
            uncertain_version = True

    if uncertain_version:
        return UNKNOWN

    if exact_product_seen:
        return NO_MATCH

    return UNKNOWN



# ==========================================================
# 11. EVALUATE ONE CPE CONDITION
# ==========================================================

def evaluate_cpe_condition(
    item,
    product,
    version,
    inventory=None
):
    """
    Evaluate one NVD CPE condition conservatively.

    Exact product identity is required for version matching.
    Same-vendor but uncertain product identity returns UNKNOWN.
    """

    parsed = parse_cpe(
        item.get("criteria", "")
    )

    if not parsed:
        return UNKNOWN

    vulnerable = item.get("vulnerable")

    exact_product_match = product_matches(
        product,
        parsed["vendor"],
        parsed["product"]
    )

    same_vendor = same_vendor_detected(
        product,
        parsed["vendor"]
    )

   
    if vulnerable is True:

        if exact_product_match:

            result = check_version_range(
                version,
                item
            )

            if result == MATCH:
                return MATCH

            if result == NO_MATCH:
                return NO_MATCH

            return UNKNOWN

        # Check other typed inventory evidence,
        # including host operating system evidence.
        if inventory:

            inventory_result = find_inventory_match(
                parsed,
                inventory
            )

            if inventory_result == MATCH:
                return MATCH

            if inventory_result == NO_MATCH:
                return NO_MATCH

        if same_vendor:
            return UNKNOWN

        return NO_MATCH


    if vulnerable is False:

        if inventory:

            inventory_result = find_inventory_match(
                parsed,
                inventory
            )

            if inventory_result == MATCH:
                return MATCH

            if inventory_result == NO_MATCH:
                return NO_MATCH

            if same_vendor:
                return UNKNOWN

            return UNKNOWN

        if exact_product_match:

            result = check_version_range(
                version,
                item
            )

            if result == "MATCH":
                return MATCH

            if result == "NO_MATCH":
                return NO_MATCH

            return UNKNOWN

        if same_vendor:
            return UNKNOWN

        return NO_MATCH

    return UNKNOWN


# ==========================================================
# 12. RECURSIVE NODE EVALUATION
# ==========================================================

def evaluate_node(
    node,
    product,
    version,
    inventory=None,
    details=None
):
    """
    Recursively evaluate NVD node structures.

    Supports:
    - AND
    - OR
    - Nested nodes
    - Negation
    """

    if not isinstance(node, dict):
        return UNKNOWN

    operator = str(
        node.get("operator", "OR")
    ).upper()

    results = []

    for item in node.get("cpeMatch", []):

        result = evaluate_cpe_condition(
            item,
            product,
            version,
            inventory
        )

        results.append(result)

        if details is not None:

            details.append({
                "criteria": item.get(
                    "criteria", ""
                ),
                "vulnerable": item.get(
                    "vulnerable"
                ),
                "result": result
            })

    for child in node.get("nodes", []):

        results.append(
            evaluate_node(
                child,
                product,
                version,
                inventory,
                details
            )
        )

    result = combine_results(
        operator,
        results
    )

    if node.get("negate") is True:
        result = negate_result(result)

    return result


# ==========================================================
# 13. RECURSIVE CONFIGURATION EVALUATION
# ==========================================================

def evaluate_configuration_tree(
    configurations,
    product,
    version,
    inventory=None
):
    """
    Evaluate NVD configuration alternatives.
    """

    if not configurations:

        return {
            "result": UNKNOWN,
            "details": [],
            "reason": "No NVD configuration data available."
        }

    configuration_results = []
    all_details = []

    for configuration in configurations:

        nodes = configuration.get(
            "nodes", []
        )

        if not nodes and (
            "cpeMatch" in configuration
            or "operator" in configuration
        ):
            nodes = [configuration]

        if not nodes:

            configuration_results.append(
                UNKNOWN
            )

            continue

        node_results = []

        for node in nodes:

            node_results.append(
                evaluate_node(
                    node,
                    product,
                    version,
                    inventory,
                    all_details
                )
            )

        configuration_results.append(
            combine_results(
                "OR",
                node_results
            )
        )

    final_result = combine_results(
        "OR",
        configuration_results
    )

    return {
        "result": final_result,
        "details": all_details,
        "reason": "NVD configuration tree evaluated."
    }


# ==========================================================
# 14. CVE APPLICABILITY ASSESSMENT
# ==========================================================


def evaluate_cve_applicability(
    cve,
    product,
    version,
    inventory=None
):
    """
    Conservative applicability assessment.

    Product identity is evaluated even when the
    detected software version is unavailable.

    A potential match is never a confirmed vulnerability.
    """

    if not product or not str(product).strip():

        return {
            "status": "REVIEW_REQUIRED",
            "configuration_result": UNKNOWN,
            "reason": (
                "Software product identity is unavailable. "
                "Manual product identification is required."
            ),
            "details": [],
            "confidence": "INSUFFICIENT_PRODUCT_EVIDENCE"
        }

    version = str(version or "Unknown").strip()

    if version.lower() in UNKNOWN_VERSIONS:
        version = "Unknown"

    configurations = cve.get(
        "configurations", []
    )

    evaluation = evaluate_configuration_tree(
        configurations,
        product,
        version,
        inventory
    )

    result = evaluation["result"]
    details = evaluation["details"]

    related_vendor_product = False
    exact_product_seen = False

    for detail in details:

        parsed = parse_cpe(
            detail.get("criteria", "")
        )

        if not parsed:
            continue

        exact_match = product_matches(
            product,
            parsed.get("vendor", ""),
            parsed.get("product", "")
        )

        if exact_match:
            exact_product_seen = True

        elif same_vendor_detected(
            product,
            parsed.get("vendor", "")
        ):
            related_vendor_product = True

    if result == MATCH:

        status = "POTENTIAL_MATCH"

        reason = (
            "NVD configuration conditions match the available "
            "software evidence. Manual validation is still required."
        )

    elif result == NO_MATCH:

        status = "NOT_MATCHED"

        reason = (
            "The available software evidence does not satisfy "
            "the NVD configuration conditions."
        )

    else:

        status = "REVIEW_REQUIRED"

        if not configurations:

            reason = (
                "NVD configuration data is unavailable. "
                "Manual applicability verification is required."
            )

        elif related_vendor_product and not exact_product_seen:

            reason = (
                "Related vendor identified, but exact product "
                "identity could not be established. "
                "Manual verification is required."
            )

        elif version == "Unknown" and exact_product_seen:

            reason = (
                "Exact product identity was identified, but "
                "software version is unavailable. "
                "Manual version verification is required."
            )

        else:

            reason = (
                "NVD configuration contains unknown or insufficient "
                "environmental, product identity, or version evidence."
            )

    confidence = (
        "INSUFFICIENT_VERSION_EVIDENCE"
        if version == "Unknown"
        else "PRELIMINARY_CPE_ASSESSMENT"
    )

    return {
        "status": status,
        "configuration_result": result,
        "reason": reason,
        "details": details,
        "confidence": confidence
    }

# ==========================================================
# 15. HOST-LEVEL CVE INTELLIGENCE
# ==========================================================


def analyze_host_cves(hosts):
    """
    Search candidate CVEs for detected services and host operating systems.

    Features:
    - Maximum 3 service/software searches per scan.
    - Maximum 1 host OS search per scan.
    - Maximum 4 total NVD searches per scan.
    - Service and OS evidence remain separated.
    - Search results are evaluated against typed inventory.
    - Missing versions remain UNKNOWN.
    - Potential matches require manual validation.

    Results are preliminary intelligence,
    not confirmed vulnerabilities.
    """

    results = []
    errors = []

    search_cache = {}

    query_count = 0
    os_query_count = 0
    service_query_count = 0

    max_service_queries = (
        MAX_QUERIES_PER_SCAN -
        MAX_OS_QUERIES_PER_SCAN
    )

    for host in hosts:

        ports = host.get("ports", [])

        inventory = []

        # ==================================================
        # 1. APPLICATION AND SERVICE INVENTORY
        # ==================================================

        for port in ports:

            detected_product = str(
                port.get("product") or ""
            ).strip()

            detected_version = str(
                port.get("version") or ""
            ).strip()

            if not detected_product:
                continue

            if (
                not detected_version
                or detected_version.lower() in UNKNOWN_VERSIONS
            ):
                detected_version = "Unknown"

            inventory.append({
                "product": detected_product,
                "version": detected_version,
                "part": "a",
                "source": "service_detection"
            })

        # ==================================================
        # 2. HOST OPERATING SYSTEM INVENTORY
        # ==================================================


        os_cpe = str(
            host.get("os_cpe") or ""
        ).strip()

        os_status = host.get(
            "os_fingerprint_status",
            "UNKNOWN"
        )

        # ==================================================
        # LOCAL WINDOWS VERSION / BUILD EVIDENCE
        # ==================================================

        windows_inventory_status = host.get(
            "os_inventory_collection_status",
            "NOT_COLLECTED"
        )

        
        windows_inventory = {
            "product": host.get("os_product"),
            "registry_product": host.get("os_registry_product"),
            "cim_caption": host.get("os_cim_caption"),
            "version": host.get("os_version"),
            "identity_source": host.get("os_identity_source"),
            "identity_status": host.get("os_identity_status"),
            "edition": host.get("os_edition"),
            "display_version": host.get("os_display_version"),
            "build": host.get("os_build"),
            "ubr": host.get("os_ubr"),
            "full_build": host.get("os_full_build"),
            "architecture": host.get("os_architecture"),
            "evidence_source": host.get("os_evidence_source"),
            "verification_status": host.get(
                "os_verification_status"
            ),
            "metadata_warning": host.get(
                "os_metadata_warning"
            ),
            "collection_status": windows_inventory_status,
            "hostname": host.get("os_local_hostname"),
            "local_ip": host.get("os_local_ip")
        }


        parsed_os = None

        if os_cpe and os_status == "MATCHED":

            parsed_os = parse_cpe(os_cpe)

            if parsed_os and parsed_os["part"] == "o":

                os_vendor = parsed_os["vendor"]
                os_product = parsed_os["product"]

                os_detected_product = (
                    os_vendor + os_product
                )

                inventory.append({
                    "product": os_detected_product,
                    "version": "Unknown",
                    "part": "o",
                    "source": "nmap_os_detection",
                    "os_name": host.get(
                        "os_name",
                        "Unknown"
                    ),
                    "accuracy": host.get(
                        "os_accuracy",
                        0
                    ),
                    "cpe": os_cpe
                })


        # ==================================================
        # 3. HOST OPERATING SYSTEM CVE DISCOVERY
        # ==================================================

        
        if (
            parsed_os
            and parsed_os["part"] == "o"
            and os_status == "MATCHED"
            and os_query_count < MAX_OS_QUERIES_PER_SCAN
        ):

            os_vendor = parsed_os["vendor"]
            os_product = parsed_os["product"]

            os_detected_product = (
                os_vendor + os_product
            )

            os_name = str(
                host.get("os_name") or ""
            ).strip()

            # Prefer Nmap OS name for keyword discovery.
            if (
                os_name
                and os_name.lower() not in UNKNOWN_VERSIONS
            ):
                os_search_term = os_name

            else:
                os_search_term = (
                    os_vendor + " " +
                    os_product.replace("_", " ")
                )

            query_count += 1
            os_query_count += 1

            try:

                os_cves = search_os_cves(
                    os_cpe
                )

            except RuntimeError as error:

                errors.append({
                    "product": os_search_term,
                    "version": "Unknown",
                    "source": "host_os",
                    "error": str(error)
                })

                os_cves = []

            # Evaluate OS candidates separately.
            for cve in os_cves:

                applicability = evaluate_cve_applicability(
                    cve,
                    os_detected_product,
                    "Unknown",
                    inventory=inventory
                )

                record = dict(cve)

                record["product"] = os_name or os_search_term

                record["detected_product"] = (
                    os_detected_product
                )

                # Preserve Nmap version uncertainty.
                record["detected_version"] = "Unknown"

                # Preserve local Windows inventory separately.
                
                # Preserve local Windows inventory separately.
                record["os_inventory_source"] = (
                    windows_inventory.get("evidence_source")
                )

                record["os_inventory_status"] = (
                    windows_inventory.get("collection_status")
                )

                record["os_verification_status"] = (
                    windows_inventory.get("verification_status")
                )

                record["os_product_label"] = (
                    windows_inventory.get("product")
                )

                record["os_registry_product"] = (
                    windows_inventory.get("registry_product")
                )

                record["os_cim_caption"] = (
                    windows_inventory.get("cim_caption")
                )

                record["os_version"] = (
                    windows_inventory.get("version")
                )

                record["os_identity_source"] = (
                    windows_inventory.get("identity_source")
                )

                record["os_identity_status"] = (
                    windows_inventory.get("identity_status")
                )

                record["os_edition"] = (
                    windows_inventory.get("edition")
                )

                record["os_display_version"] = (
                    windows_inventory.get("display_version")
                )

                record["os_build"] = (
                    windows_inventory.get("build")
                )

                record["os_ubr"] = (
                    windows_inventory.get("ubr")
                )

                record["os_full_build"] = (
                    windows_inventory.get("full_build")
                )

                record["os_architecture"] = (
                    windows_inventory.get("architecture")
                )

                record["os_metadata_warning"] = (
                    windows_inventory.get("metadata_warning")
                )

                record["os_local_hostname"] = (
                    windows_inventory.get("hostname")
                )

                record["os_local_ip"] = (
                    windows_inventory.get("local_ip")
                )


                record["ip"] = host.get(
                    "ip",
                    "unknown"
                )

                record["port"] = "HOST"

                record["service"] = "operating_system"

                record["source"] = "host_os"

                record["os_cpe"] = os_cpe

                record["os_accuracy"] = host.get(
                    "os_accuracy",
                    0
                )

                record["applicability"] = applicability

                record["match_status"] = applicability[
                    "status"
                ]

                record["confidence"] = applicability[
                    "confidence"
                ]

                results.append(record)


        # ==================================================
        # 4. PROCESS DETECTED SERVICE INSTANCES
        # ==================================================

        processed_instances = set()

        for port in ports:

            product = str(
                port.get("product") or ""
            ).strip()

            version = str(
                port.get("version") or ""
            ).strip()

            if not product:
                continue

            if (
                not version
                or version.lower() in UNKNOWN_VERSIONS
            ):
                version = "Unknown"

            port_number = port.get(
                "port",
                "unknown"
            )

            instance_key = (
                str(port_number),
                normalize_product(product),
                version
            )

            if instance_key in processed_instances:
                continue

            processed_instances.add(instance_key)

            search_key = normalize_product(product)

            # ==============================================
            # 5. REUSE OR SEARCH SERVICE CVES
            # ==============================================

            if search_key in search_cache:

                cves = search_cache[search_key]

            else:

                if service_query_count >= max_service_queries:
                    continue

                service_query_count += 1
                query_count += 1

                try:

                    cves = search_cves(
                        product,
                        version
                    )

                    search_cache[search_key] = cves

                except RuntimeError as error:

                    errors.append({
                        "product": product,
                        "version": version,
                        "source": "service",
                        "error": str(error)
                    })

                    search_cache[search_key] = []

                    continue

            # ==============================================
            # 6. EVALUATE SERVICE CVE APPLICABILITY
            # ==============================================

            for cve in cves:

                applicability = evaluate_cve_applicability(
                    cve,
                    product,
                    version,
                    inventory=inventory
                )

                record = dict(cve)

                record["product"] = product

                record["detected_version"] = version

                record["ip"] = host.get(
                    "ip",
                    "unknown"
                )

                record["port"] = port_number

                record["service"] = port.get(
                    "service",
                    "unknown"
                )

                record["source"] = "service"

                record["applicability"] = applicability

                record["match_status"] = applicability[
                    "status"
                ]

                record["confidence"] = applicability[
                    "confidence"
                ]

                results.append(record)

    # ==================================================
    # 7. RETURN ASSESSMENT RESULTS
    # ==================================================

    return {
        "vulnerabilities": results,
        "errors": errors,
        "queries_performed": query_count,
        "query_limit": MAX_QUERIES_PER_SCAN,
        "service_queries_performed": service_query_count,
        "os_queries_performed": os_query_count
    }
# ==========================================================
# 16. DIRECT CVE LOOKUP
# ==========================================================

def get_cve_by_id(cve_id):
    """
    Retrieve one specific CVE directly from NVD.
    """

    if not cve_id:
        return None

    cve_id = str(cve_id).strip()

    if not cve_id:
        return None

    data = nvd_request({
        "cveId": cve_id
    })

    vulnerabilities = data.get(
        "vulnerabilities", []
    )

    if not vulnerabilities:
        return None

    cve = vulnerabilities[0].get(
        "cve", {}
    )

    return format_cve_record(cve)
