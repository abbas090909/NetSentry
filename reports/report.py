
import os
from datetime import datetime
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.units import mm
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
    PageBreak,
    KeepTogether
)


# ==========================================================
# 1. GENERAL HELPERS
# ==========================================================

def safe_text(value):
    """Safely convert dynamic values into ReportLab text."""

    if value is None or value == "":
        return "Not Available"

    return escape(str(value))


def get_value(data, *keys, default=None):
    """Return the first available non-empty dictionary value."""

    if not isinstance(data, dict):
        return default

    for key in keys:
        value = data.get(key)

        if value is not None and value != "":
            return value

    return default


def make_paragraph(value, style):
    """Create a wrapped paragraph."""

    return Paragraph(safe_text(value), style)


def make_table(data, widths=None, font_size=8):
    """Create a consistently styled PDF table."""

    table = Table(
        data,
        colWidths=widths,
        repeatRows=1,
        hAlign="LEFT"
    )

    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#172554")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
        ("FONTSIZE", (0, 0), (-1, -1), font_size),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 6),
        ("RIGHTPADDING", (0, 0), (-1, -1), 6),
        ("TOPPADDING", (0, 0), (-1, -1), 6),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [
            colors.white,
            colors.HexColor("#F1F5F9")
        ])
    ]))

    return table


def add_heading(content, text, styles):
    content.append(Spacer(1, 12))
    content.append(Paragraph(text, styles["SectionTitle"]))
    content.append(Spacer(1, 6))


def add_evidence(content, label, value, styles):
    if value:
        content.append(
            Paragraph(
                "<b>" + safe_text(label) + ":</b>",
                styles["Normal"]
            )
        )

        content.append(
            Paragraph(
                safe_text(value).replace("\n", "<br/>"),
                styles["Evidence"]
            )
        )

        content.append(Spacer(1, 6))


def normalize_cve_analysis(cve_analysis):
    """Normalize CVE data into a consistent structure."""

    if isinstance(cve_analysis, list):
        return cve_analysis, [], 0

    if not isinstance(cve_analysis, dict):
        return [], [], 0

    results = cve_analysis.get("vulnerabilities", [])
    errors = cve_analysis.get("errors", [])
    queries = cve_analysis.get("queries_performed", 0)

    if not isinstance(results, list):
        results = []

    if not isinstance(errors, list):
        errors = []

    return results, errors, queries


def get_unique_cve_count(cve_results):
    """Count unique CVE IDs, ignoring repeated endpoint records."""

    unique_ids = set()

    for item in cve_results:
        cve_id = item.get("cve_id")

        if cve_id:
            unique_ids.add(str(cve_id).upper())

    return len(unique_ids)


def get_cve_status_counts(cve_results):
    """Count CVE records by applicability status."""

    counts = {
        "MATCH": 0,
        "REVIEW_REQUIRED": 0,
        "NO_MATCH": 0,
        "UNKNOWN": 0
    }

    for item in cve_results:
        status = str(
            item.get("match_status", "UNKNOWN")
        ).upper()

        if status not in counts:
            status = "UNKNOWN"

        counts[status] += 1

    return counts

def format_cve_endpoint(item):
    """Format service and operating system endpoints."""

    ip = get_value(
        item,
        "ip",
        default="Unknown host"
    )

    source = get_value(
        item,
        "source",
        default="service"
    )

    port = get_value(
        item,
        "port",
        default="Unknown port"
    )

    if source == "host_os" or str(port).upper() == "HOST":
        return str(ip) + " (Operating System)"

    return str(ip) + ":" + str(port)

def format_cve_product(item):
    """Format detected product and version."""

    product = get_value(
        item,
        "detected_product",
        "product",
        "matched_product",
        default="Unknown product"
    )

    version = get_value(
        item,
        "detected_version",
        "version",
        default="Unknown version"
    )

    return str(product) + " / " + str(version)


def format_cve_reason(item):
    """Extract a readable applicability explanation."""

    applicability = item.get("applicability")

    if isinstance(applicability, dict):

        reason = applicability.get("reason")

        if reason:
            return str(reason)

    elif isinstance(applicability, str) and applicability:
        return applicability

    reason = get_value(
        item,
        "reason",
        "applicability_reason",
        default=None
    )

    if reason:
        return str(reason)

    status = str(
        item.get("match_status", "UNKNOWN")
    ).upper()

    if status == "REVIEW_REQUIRED":
        return (
            "Manual verification is required because available "
            "product or version evidence is insufficient."
        )

    if status == "MATCH":
        return (
            "Available configuration evidence indicates "
            "a potential applicability match."
        )

    if status == "NO_MATCH":
        return (
            "Available configuration evidence indicates "
            "no applicability match."
        )

    return (
        "Applicability could not be determined "
        "from the available evidence."
    )


# ==========================================================
# 2. MAIN REPORT GENERATOR
# ==========================================================

def generate_report(target, hosts, findings, cve_analysis=None):

    os.makedirs("reports", exist_ok=True)

    filename = (
        "NetSentry_Report_"
        + datetime.now().strftime("%Y%m%d_%H%M%S")
        + ".pdf"
    )

    filepath = os.path.join("reports", filename)

    document = SimpleDocTemplate(
        filepath,
        pagesize=A4,
        rightMargin=17 * mm,
        leftMargin=17 * mm,
        topMargin=18 * mm,
        bottomMargin=18 * mm
    )

    styles = getSampleStyleSheet()

    styles.add(ParagraphStyle(
        name="SectionTitle",
        parent=styles["Heading2"],
        textColor=colors.HexColor("#166534"),
        spaceBefore=12,
        spaceAfter=8
    ))

    styles.add(ParagraphStyle(
        name="Evidence",
        parent=styles["Code"],
        fontSize=7,
        leading=9,
        backColor=colors.HexColor("#F1F5F9"),
        borderPadding=6,
        spaceAfter=5,
        wordWrap="CJK"
    ))

    styles.add(ParagraphStyle(
        name="SmallText",
        parent=styles["Normal"],
        fontSize=8,
        leading=11,
        spaceAfter=3
    ))

    styles.add(ParagraphStyle(
        name="TinyText",
        parent=styles["Normal"],
        fontSize=7,
        leading=9,
        wordWrap="CJK"
    ))

    styles.add(ParagraphStyle(
        name="CoverTitle",
        parent=styles["Title"],
        fontSize=22,
        leading=28,
        textColor=colors.HexColor("#14532D"),
        alignment=TA_CENTER
    ))

    styles.add(ParagraphStyle(
        name="CVEDetail",
        parent=styles["Normal"],
        fontSize=8,
        leading=11,
        spaceAfter=5
    ))

    content = []

    hosts = hosts if isinstance(hosts, list) else []
    findings = findings if isinstance(findings, list) else []

    cve_results, cve_errors, queries_performed = (
        normalize_cve_analysis(cve_analysis)
    )

    total_ports = sum(
        len(host.get("ports", []))
        for host in hosts
        if isinstance(host, dict)
    )

    total_findings = len(findings)

    unique_cve_count = get_unique_cve_count(cve_results)
    cve_status_counts = get_cve_status_counts(cve_results)

    # ==================================================
    # 3. REPORT COVER
    # ==================================================

    content.append(Spacer(1, 35))

    content.append(
        Paragraph(
            "NetSentry Security Assessment Report",
            styles["CoverTitle"]
        )
    )

    content.append(Spacer(1, 18))

    content.append(
        Paragraph(
            "<b>Network Penetration Testing &amp; "
            "Vulnerability Assessment Framework</b>",
            styles["Normal"]
        )
    )

    content.append(Spacer(1, 20))

    content.append(
        Paragraph(
            "<b>Target:</b> " + safe_text(target),
            styles["Normal"]
        )
    )

    content.append(
        Paragraph(
            "<b>Assessment Date:</b> "
            + datetime.now().strftime("%Y-%m-%d %H:%M"),
            styles["Normal"]
        )
    )

    content.append(
        Paragraph(
            "<b>Assessment Type:</b> Automated Network "
            "Security Assessment",
            styles["Normal"]
        )
    )

    content.append(Spacer(1, 20))

    # ==================================================
    # 4. EXECUTIVE SUMMARY
    # ==================================================

    add_heading(content, "1. Executive Summary", styles)

    summary = [
        ["Assessment Metric", "Result"],
        ["Target Network", safe_text(target)],
        ["Discovered Hosts", str(len(hosts))],
        ["Open TCP Ports", str(total_ports)],
        ["Potential Exposure Indicators", str(total_findings)],
        ["CVE Assessment Records", str(len(cve_results))],
        ["Unique CVE IDs", str(unique_cve_count)],
        ["CVE Queries Performed", str(queries_performed)]
    ]

    content.append(
        make_table(summary, [105 * mm, 65 * mm])
    )

    content.append(Spacer(1, 10))

    content.append(
        Paragraph(
            "This report summarizes discovered network hosts, "
            "open TCP ports, service information, SMB security "
            "observations, potential exposure indicators and "
            "CVE intelligence results.",
            styles["Normal"]
        )
    )

    content.append(Spacer(1, 6))

    content.append(
        Paragraph(
            "<b>CVE record note:</b> A CVE assessment record "
            "represents a CVE evaluated against a particular "
            "host and port. The same CVE ID may therefore appear "
            "in multiple records when multiple services are assessed.",
            styles["SmallText"]
        )
    )

    # ==================================================
    # 5. DISCOVERED HOSTS AND PORTS
    # ==================================================

    add_heading(
        content,
        "2. Discovered Hosts and Open Ports",
        styles
    )

    if not hosts:
        content.append(
            Paragraph("No hosts were discovered.", styles["Normal"])
        )

    for host in hosts:

        host_title = (
            "<b>Host:</b> " + safe_text(host.get("ip"))
            + " | <b>State:</b> " + safe_text(host.get("state"))
        )

        content.append(
            Paragraph(host_title, styles["Heading3"])
        )

        port_rows = [[
            "Port",
            "Service",
            "Product",
            "Version"
        ]]

        for port in host.get("ports", []):

            port_rows.append([
                make_paragraph(port.get("port"), styles["TinyText"]),
                make_paragraph(port.get("service"), styles["TinyText"]),
                make_paragraph(port.get("product"), styles["TinyText"]),
                make_paragraph(port.get("version"), styles["TinyText"])
            ])

        if len(port_rows) > 1:

            content.append(
                make_table(
                    port_rows,
                    [20 * mm, 35 * mm, 65 * mm, 50 * mm]
                )
            )

        else:
            content.append(
                Paragraph(
                    "No open TCP ports detected.",
                    styles["Normal"]
                )
            )

        content.append(Spacer(1, 12))


    # ==================================================
    # 5.1 WINDOWS HOST EVIDENCE
    # ==================================================

   
    # ==================================================
    # 5.1 WINDOWS HOST EVIDENCE
    # ==================================================

    windows_hosts = [
        host for host in hosts
        if isinstance(host, dict)
        and (
            host.get("os_inventory_collection_status") == "COLLECTED"
            or host.get("os_product")
            or host.get("os_full_build")
        )
    ]

    if windows_hosts:

        add_heading(
            content,
            "2.1 Windows Host Evidence",
            styles
        )

        content.append(
            Paragraph(
                "The following information was collected from "
                "the local Windows system using CIM and Registry "
                "sources. It is presented separately from "
                "network-based Nmap fingerprinting.",
                styles["SmallText"]
            )
        )

        content.append(Spacer(1, 6))

        for host in windows_hosts:

            content.append(
                Paragraph(
                    "<b>Host:</b> " + safe_text(host.get("ip")),
                    styles["Heading3"]
                )
            )

            windows_details = [
                ["Evidence Field", "Observed Value"],

                ["OS Product (CIM Identity)", safe_text(
                    host.get("os_product") or "Not available"
                )],

                ["Registry ProductName", safe_text(
                    host.get("os_registry_product") or "Not available"
                )],

                ["CIM Caption", safe_text(
                    host.get("os_cim_caption") or "Not available"
                )],

                ["OS Version", safe_text(
                    host.get("os_version") or "Not available"
                )],

                ["Edition", safe_text(
                    host.get("os_edition") or "Not available"
                )],

                ["Display Version", safe_text(
                    host.get("os_display_version") or "Not available"
                )],

                ["Build Number", safe_text(
                    host.get("os_build") or "Not available"
                )],

                ["UBR", safe_text(
                    host.get("os_ubr") or "Not available"
                )],

                ["Full Build", safe_text(
                    host.get("os_full_build") or "Not available"
                )],

                ["Architecture", safe_text(
                    host.get("os_architecture") or "Not available"
                )],

                ["Identity Source", safe_text(
                    host.get("os_identity_source") or "Not available"
                )],

                ["Identity Status", safe_text(
                    host.get("os_identity_status") or "Not available"
                )],

                ["Evidence Source", safe_text(
                    host.get("os_evidence_source") or "Not available"
                )],

                ["Verification Status", safe_text(
                    host.get("os_verification_status") or "Not available"
                )],

                ["Collection Status", safe_text(
                    host.get("os_inventory_collection_status")
                    or "Not available"
                )],

                ["Local Hostname", safe_text(
                    host.get("os_local_hostname") or "Not available"
                )],

                ["Metadata Warning", safe_text(
                    host.get("os_metadata_warning") or "None reported"
                )]
            ]

            content.append(
                make_table(
                    windows_details,
                    [55 * mm, 115 * mm]
                )
            )

            content.append(Spacer(1, 10))

        content.append(
            Paragraph(
                "<b>Evidence interpretation:</b> The CIM caption "
                "is used as the local Windows product identity. "
                "Registry ProductName is preserved as a separate "
                "metadata field and may contain a legacy or "
                "inconsistent product label. Identity status "
                "describes the source used for identification. "
                "VERSION_VERIFIED indicates that collected version "
                "fields passed validation; it does not independently "
                "authenticate the Windows product identity. "
                "Nmap fingerprinting remains a separate network-based "
                "observation. Metadata warnings must be considered "
                "during analysis.",
                styles["SmallText"]
            )
        )

        content.append(Spacer(1, 8))




    # ==================================================
    # 6. SERVICE ENUMERATION
    # ==================================================

    add_heading(
        content,
        "3. Service Enumeration",
        styles
    )

    for host in hosts:

        content.append(
            Paragraph(
                "<b>Host:</b> " + safe_text(host.get("ip")),
                styles["Heading3"]
            )
        )

        for port in host.get("ports", []):

            service_details = [
                ["Field", "Observed Value"],
                ["Port", safe_text(port.get("port"))],
                ["Service", safe_text(port.get("service"))],
                ["Product", safe_text(port.get("product"))],
                ["Version", safe_text(port.get("version"))],
                ["CPE", safe_text(port.get("cpe"))],
                ["Fingerprint Status", safe_text(
                    port.get("fingerprint_status")
                )],
                ["Detection Confidence", safe_text(
                    port.get("confidence")
                )]
            ]

            content.append(
                make_table(
                    service_details,
                    [55 * mm, 115 * mm]
                )
            )

            content.append(Spacer(1, 8))

    # ==================================================
    # 7. SMB SECURITY ASSESSMENT
    # ==================================================

    add_heading(
        content,
        "4. SMB Security Assessment",
        styles
    )

    smb_hosts = [
        host for host in hosts
        if host.get("smb")
    ]

    if smb_hosts:

        for host in smb_hosts:

            smb = host.get("smb", {})

            content.append(
                Paragraph(
                    "<b>Host:</b> " + safe_text(host.get("ip")),
                    styles["Heading3"]
                )
            )

            protocols = smb.get("protocols", [])

            if isinstance(protocols, list):
                protocol_text = ", ".join(
                    str(item) for item in protocols
                )
            else:
                protocol_text = str(protocols)

            smb_rows = [
                ["SMB Security Check", "Observed Result"],
                ["Supported Protocols", safe_text(protocol_text)],
                ["SMBv1 Observed", safe_text(
                    smb.get("smb1_observed", "UNKNOWN")
                )],
                ["Message Signing", safe_text(
                    smb.get("signing_status", "UNKNOWN")
                )]
            ]

            content.append(
                make_table(
                    smb_rows,
                    [65 * mm, 105 * mm]
                )
            )

            add_evidence(
                content,
                "Protocol Evidence",
                smb.get("protocol_evidence"),
                styles
            )

            add_evidence(
                content,
                "Security Evidence",
                smb.get("security_evidence"),
                styles
            )

            content.append(Spacer(1, 10))

    else:
        content.append(
            Paragraph(
                "No SMB security evidence was collected "
                "during this assessment.",
                styles["Normal"]
            )
        )

    content.append(
        Paragraph(
            "Note: SMB observations are based on available Nmap "
            "script output. A protocol marked as not observed is "
            "not proof that it is disabled. Findings should be "
            "validated against the target configuration.",
            styles["SmallText"]
        )
    )

    # ==================================================
    # 8. SECURITY FINDINGS
    # ==================================================

    add_heading(
        content,
        "5. Security Findings and Severity",
        styles
    )

    if findings:

        finding_rows = [[
            "Severity",
            "Finding",
            "Host",
            "Port"
        ]]

        for finding in findings:

            finding_rows.append([
                make_paragraph(finding.get("severity"), styles["TinyText"]),
                make_paragraph(finding.get("description"), styles["TinyText"]),
                make_paragraph(finding.get("ip"), styles["TinyText"]),
                make_paragraph(finding.get("port"), styles["TinyText"])
            ])

        content.append(
            make_table(
                finding_rows,
                [25 * mm, 85 * mm, 35 * mm, 25 * mm]
            )
        )

        content.append(Spacer(1, 10))

        for index, finding in enumerate(findings, start=1):

            finding_detail = [
                Paragraph(
                    "<b>Finding " + str(index) + ": "
                    + safe_text(finding.get("description"))
                    + "</b>",
                    styles["Heading3"]
                ),
                Paragraph(
                    "<b>Severity:</b> "
                    + safe_text(finding.get("severity")),
                    styles["Normal"]
                ),
                Paragraph(
                    "<b>Host:</b> "
                    + safe_text(finding.get("ip"))
                    + " | <b>Port:</b> "
                    + safe_text(finding.get("port")),
                    styles["Normal"]
                ),
                Paragraph(
                    "<b>Recommendation:</b> "
                    + safe_text(finding.get("recommendation")),
                    styles["Normal"]
                ),
                Spacer(1, 8)
            ]

            content.append(KeepTogether(finding_detail))

    else:
        content.append(
            Paragraph(
                "No configured exposure indicators were detected.",
                styles["Normal"]
            )
        )

    # ==================================================
    # 9. CVE INTELLIGENCE
    # ==================================================

    add_heading(
        content,
        "6. CVE Intelligence and Applicability",
        styles
    )

    if cve_results:

        cve_summary = [
            ["CVE Assessment Metric", "Count"],
            ["Total Assessment Records", str(len(cve_results))],
            ["Unique CVE IDs", str(unique_cve_count)],
            ["Confirmed Applicability Matches", str(
                cve_status_counts["MATCH"]
            )],
            ["Review Required", str(
                cve_status_counts["REVIEW_REQUIRED"]
            )],
            ["No Match", str(
                cve_status_counts["NO_MATCH"]
            )],
            ["Unknown Status", str(
                cve_status_counts["UNKNOWN"]
            )]
        ]

        content.append(
            make_table(
                cve_summary,
                [115 * mm, 55 * mm]
            )
        )

        content.append(Spacer(1, 12))

        content.append(
            Paragraph(
                "<b>Interpretation:</b> Assessment records include "
                "both operating system-level and service-level CVE "
                "candidates. Operating system records are associated "
                "with the detected host OS, while service records are "
                "associated with individual network ports. Repeated "
                "CVE IDs may appear across multiple endpoints.",
                styles["SmallText"]
            )
        )

        content.append(Spacer(1, 10))

        cve_rows = [[
            "CVE ID",
            "CVSS",
            "Severity",
            "Status",
            "Endpoint",
            "Detected Product / Version"
        ]]

        for item in cve_results:

            cve_rows.append([
                make_paragraph(item.get("cve_id"), styles["TinyText"]),
                make_paragraph(item.get("cvss_score"), styles["TinyText"]),
                make_paragraph(item.get("cvss_severity"), styles["TinyText"]),
                make_paragraph(item.get("match_status"), styles["TinyText"]),
                make_paragraph(format_cve_endpoint(item), styles["TinyText"]),
                make_paragraph(format_cve_product(item), styles["TinyText"])
            ])

        content.append(
            make_table(
                cve_rows,
                [
                    28 * mm,
                    14 * mm,
                    21 * mm,
                    31 * mm,
                    27 * mm,
                    49 * mm
                ],
                font_size=7
            )
        )

        content.append(Spacer(1, 12))

        add_heading(
            content,
            "CVE Record Details",
            styles
        )

        for index, item in enumerate(cve_results, start=1):

            cve_id = get_value(
                item,
                "cve_id",
                default="Unknown CVE"
            )

            product_version = format_cve_product(item)
            endpoint = format_cve_endpoint(item)

            status = get_value(
                item,
                "match_status",
                default="UNKNOWN"
            )

            severity = get_value(
                item,
                "cvss_severity",
                default="Not Available"
            )

            score = get_value(
                item,
                "cvss_score",
                default="Not Available"
            )

            description = get_value(
                item,
                "description",
                default="No description available."
            )

            reason = format_cve_reason(item)

            detail = [
                Paragraph(
                    "<b>" + str(index) + ". "
                    + safe_text(cve_id)
                    + "</b>",
                    styles["Heading3"]
                ),

                Paragraph(
                    "<b>Severity:</b> "
                    + safe_text(severity)
                    + " | <b>CVSS:</b> "
                    + safe_text(score)
                    + " | <b>Status:</b> "
                    + safe_text(status),
                    styles["CVEDetail"]
                ),

                Paragraph(
                    "<b>Endpoint:</b> "
                    + safe_text(endpoint),
                    styles["CVEDetail"]
                ),

                Paragraph(
                    "<b>Detected Product / Version:</b> "
                    + safe_text(product_version),
                    styles["CVEDetail"]
                ),

                Paragraph(
                    "<b>Description:</b> "
                    + safe_text(description),
                    styles["CVEDetail"]
                ),

                Paragraph(
                    "<b>Applicability Assessment:</b> "
                    + safe_text(reason),
                    styles["CVEDetail"]
                ),

                Spacer(1, 8)
            ]

            content.append(KeepTogether(detail))

    else:
        content.append(
            Paragraph(
                "No CVE candidates were returned by the "
                "CVE intelligence engine.",
                styles["Normal"]
            )
        )

    # ==================================================
    # 10. CVE ANALYSIS WARNINGS
    # ==================================================

    if cve_errors:

        content.append(Spacer(1, 8))

        content.append(
            Paragraph(
                "<b>CVE Analysis Warnings:</b>",
                styles["Normal"]
            )
        )

        for error in cve_errors:

            content.append(
                Paragraph(
                    "- " + safe_text(error),
                    styles["SmallText"]
                )
            )

    content.append(Spacer(1, 8))

    content.append(
        Paragraph(
            "<b>Important:</b> CVE search results are candidate "
            "matches, not confirmed vulnerabilities. Unknown or "
            "incomplete product versions may require manual "
            "verification. A REVIEW_REQUIRED status must not be "
            "treated as a confirmed vulnerability.",
            styles["SmallText"]
        )
    )

    # ==================================================
    # 11. CPE CONFIGURATION EVIDENCE APPENDIX
    # ==================================================

    cpe_records = []

    for item in cve_results:

        applicability = item.get("applicability", {})

        if not isinstance(applicability, dict):
            continue

        evidence = applicability.get("details", [])

        if not isinstance(evidence, list) or not evidence:
            continue

        cpe_lines = []

        for detail in evidence:

            if not isinstance(detail, dict):
                continue

            criteria = detail.get(
                "criteria",
                "Unknown CPE"
            )

            result = detail.get(
                "result",
                "UNKNOWN"
            )

            vulnerable = detail.get(
                "vulnerable",
                "Unknown"
            )

            cpe_lines.append(
                str(criteria)
                + " | Result: "
                + str(result)
                + " | Vulnerable Flag: "
                + str(vulnerable)
            )

        if cpe_lines:

            cpe_records.append({
                "cve_id": item.get("cve_id", "Unknown CVE"),
                "endpoint": format_cve_endpoint(item),
                "evidence": cpe_lines
            })

    if cpe_records:

        content.append(PageBreak())

        add_heading(
            content,
            "Appendix A: CPE Configuration Evidence",
            styles
        )

        content.append(
            Paragraph(
                "This appendix contains CPE configuration criteria "
                "returned by the CVE intelligence engine. UNKNOWN "
                "results indicate insufficient evidence to determine "
                "applicability. A vulnerable flag describes the NVD "
                "criterion and does not confirm that the detected "
                "endpoint is vulnerable.",
                styles["SmallText"]
            )
        )

        content.append(Spacer(1, 10))

        for index, record in enumerate(cpe_records, start=1):

            appendix_detail = [
                Paragraph(
                    "<b>" + str(index) + ". "
                    + safe_text(record["cve_id"])
                    + "</b>",
                    styles["Heading3"]
                ),

                Paragraph(
                    "<b>Endpoint:</b> "
                    + safe_text(record["endpoint"]),
                    styles["SmallText"]
                )
            ]

            for evidence_line in record["evidence"]:

                appendix_detail.append(
                    Paragraph(
                        safe_text(evidence_line),
                        styles["TinyText"]
                    )
                )

            appendix_detail.append(Spacer(1, 10))

            content.append(KeepTogether(appendix_detail))

    # ==================================================
    # 12. REMEDIATION RECOMMENDATIONS
    # ==================================================

    add_heading(
        content,
        "7. Remediation Recommendations",
        styles
    )

    recommendations = []

    for finding in findings:

        recommendation = finding.get("recommendation")

        if recommendation and recommendation not in recommendations:
            recommendations.append(recommendation)

    if recommendations:

        for index, recommendation in enumerate(
            recommendations,
            start=1
        ):

            content.append(
                Paragraph(
                    str(index) + ". " + safe_text(recommendation),
                    styles["Normal"]
                )
            )

            content.append(Spacer(1, 5))

    else:
        content.append(
            Paragraph(
                "No specific remediation recommendations were "
                "generated. Continue routine security monitoring "
                "and verify exposed services.",
                styles["Normal"]
            )
        )

    # ==================================================
    # 13. FINAL DISCLAIMER
    # ==================================================

    add_heading(
        content,
        "8. Assessment Limitations and Disclaimer",
        styles
    )

    content.append(
        Paragraph(
            "This report contains preliminary automated network "
            "assessment results generated by NetSentry. Service "
            "fingerprints, security observations and CVE candidates "
            "may be incomplete or require manual validation. "
            "An exposed port does not automatically indicate a "
            "vulnerability. CVE candidates are not proof of "
            "exploitation or confirmed security impact. Absence "
            "of findings does not guarantee that a network is "
            "secure. Assessment activities should only be "
            "performed on systems for which authorization has "
            "been obtained.",
            styles["SmallText"]
        )
    )

    # ==================================================
    # 14. PAGE FOOTER
    # ==================================================

    def add_page_number(canvas, doc):

        canvas.saveState()

        canvas.setFont("Helvetica", 8)
        canvas.setFillColor(colors.HexColor("#64748B"))

        canvas.drawString(
            17 * mm,
            10 * mm,
            "NetSentry Security Assessment"
        )

        canvas.drawRightString(
            A4[0] - 17 * mm,
            10 * mm,
            "Page " + str(doc.page)
        )

        canvas.restoreState()

    # ==================================================
    # 15. BUILD PDF
    # ==================================================

    document.build(
        content,
        onFirstPage=add_page_number,
        onLaterPages=add_page_number
    )

    return filepath
