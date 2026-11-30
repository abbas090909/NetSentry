
from flask import Flask, render_template, request, send_file
import os

from database import (
    initialize_db,
    save_scan,
    get_history,
    get_latest_scan
)

from scanner.scanner import scan_network, SCAN_PROFILES
from analyzer.analyzer import analyze_hosts
from analyzer.cve_intelligence import analyze_host_cves
from reports.report import generate_report


app = Flask(__name__)

initialize_db()


# ==================================================
# GLOBAL APPLICATION STATE
# ==================================================

last_results = []
last_findings = []

last_cve_analysis = {
    "vulnerabilities": [],
    "errors": [],
    "queries_performed": 0
}

last_report = None
last_target = ""
selected_profile = "standard"


# ==================================================
# CVE DATA NORMALIZATION
# ==================================================

def normalize_cve_analysis(data):
    """Normalize CVE engine output for dashboard and reports."""

    if isinstance(data, list):
        data = {
            "vulnerabilities": data,
            "errors": [],
            "queries_performed": 0
        }

    if not isinstance(data, dict):
        data = {}

    vulnerabilities = data.get("vulnerabilities", [])

    if not isinstance(vulnerabilities, list):
        vulnerabilities = []

    errors = data.get("errors", [])

    if not isinstance(errors, list):
        errors = [str(errors)] if errors else []

    try:
        queries = int(data.get("queries_performed", 0))
    except (ValueError, TypeError):
        queries = 0

    return {
        "vulnerabilities": vulnerabilities,
        "errors": errors,
        "queries_performed": queries
    }


# ==================================================
# CVE STATISTICS
# ==================================================

def get_cve_statistics(analysis):
    """Calculate CVE severity and applicability statistics."""

    analysis = normalize_cve_analysis(analysis)

    vulnerabilities = analysis["vulnerabilities"]

    stats = {
        "total": len(vulnerabilities),
        "critical": 0,
        "high": 0,
        "medium": 0,
        "low": 0,
        "potential_matches": 0,
        "review_required": 0,
        "not_matched": 0
    }

    for item in vulnerabilities:

        severity = str(
            item.get("cvss_severity", "UNKNOWN")
        ).upper()

        if severity in (
            "CRITICAL",
            "HIGH",
            "MEDIUM",
            "LOW"
        ):
            stats[severity.lower()] += 1

        status = str(
            item.get("match_status", "UNKNOWN")
        ).upper()

        if status == "POTENTIAL_MATCH":
            stats["potential_matches"] += 1

        elif status == "REVIEW_REQUIRED":
            stats["review_required"] += 1

        elif status == "NOT_MATCHED":
            stats["not_matched"] += 1

    return stats


# ==================================================
# PDF REPORT GENERATION
# ==================================================

def create_assessment_report(target, hosts, findings, cve_analysis):
    """Generate PDF containing complete assessment results."""

    return generate_report(
        target,
        hosts,
        findings,
        cve_analysis
    )


# ==================================================
# DASHBOARD RENDERING
# ==================================================

def render_dashboard(target=None, error=None):
    """Render dashboard with current assessment data."""

    normalized_cve = normalize_cve_analysis(
        last_cve_analysis
    )

    return render_template(
        "index.html",

        hosts=last_results,
        findings=last_findings,

        cve_results=normalized_cve["vulnerabilities"],
        cve_errors=normalized_cve["errors"],
        cve_queries=normalized_cve["queries_performed"],
        cve_stats=get_cve_statistics(normalized_cve),

        history=get_history(),

        target=target if target is not None else "",

        report_ready=bool(
            last_report and os.path.isfile(last_report)
        ),

        scan_profiles=SCAN_PROFILES,
        selected_profile=selected_profile,

        error=error
    )


# ==================================================
# RESTORE LATEST ASSESSMENT
# ==================================================

latest_scan = get_latest_scan()

if latest_scan:

    last_target = latest_scan.get("target", "")

    last_results = latest_scan.get("hosts", [])

    last_findings = latest_scan.get("findings", [])

    last_cve_analysis = normalize_cve_analysis(
        latest_scan.get("cve_results", {})
    )

    try:

        last_report = create_assessment_report(
            last_target,
            last_results,
            last_findings,
            last_cve_analysis
        )

        print("LATEST ASSESSMENT RESTORED")
        print("TARGET:", last_target)
        print("HOSTS:", len(last_results))
        print("FINDINGS:", len(last_findings))
        print(
            "CVE CANDIDATES:",
            len(last_cve_analysis["vulnerabilities"])
        )

    except Exception as report_error:

        last_report = None

        print(
            "Report restoration warning:",
            report_error
        )


# ==================================================
# HOME ROUTE
# ==================================================

@app.route("/", methods=["GET"])
def home():

    return render_dashboard()


# ==================================================
# NETWORK SCAN ROUTE
# ==================================================

@app.route("/scan", methods=["POST"])
def start_scan():

    global last_results
    global last_findings
    global last_cve_analysis
    global last_report
    global last_target
    global selected_profile

    target = request.form.get(
        "target",
        ""
    ).strip()

    profile = request.form.get(
        "profile",
        "standard"
    ).strip()

    try:
	        # ------------------------------------------
        # STEP 0: AUTHORIZATION CONFIRMATION
        # ------------------------------------------

        authorization = request.form.get(
            "authorization",
            ""
        )

        if authorization != "confirmed":

            raise ValueError(
                "Please confirm that you are authorized "
                "to scan this target."
            )

        # ------------------------------------------
        # STEP 1: VALIDATE SCAN PROFILE
        # ------------------------------------------

        if profile not in SCAN_PROFILES:

            raise ValueError(
                "Invalid scanning profile selected."
            )

        # ------------------------------------------
        # STEP 2: NETWORK SCANNING
        # ------------------------------------------

        print("\n[1/6] Starting network scan...")

        hosts = scan_network(
            target,
            profile
        )

        print(
            "Discovered hosts:",
            len(hosts)
        )

        # ------------------------------------------
        # STEP 3: SECURITY ANALYSIS
        # ------------------------------------------

        print("\n[2/6] Analyzing security exposure...")

        findings = analyze_hosts(hosts)

        print(
            "Potential exposure indicators:",
            len(findings)
        )

        # ------------------------------------------
        # STEP 4: CVE INTELLIGENCE
        # ------------------------------------------

        print("\n[3/6] Running CVE intelligence...")

        try:

            cve_data = analyze_host_cves(hosts)

            cve_analysis = normalize_cve_analysis(
                cve_data
            )

        except Exception as cve_error:

            print(
                "CVE analysis warning:",
                cve_error
            )

            cve_analysis = {
                "vulnerabilities": [],
                "errors": [str(cve_error)],
                "queries_performed": 0
            }

        print(
            "CVE candidates:",
            len(cve_analysis["vulnerabilities"])
        )

        print(
            "CVE queries:",
            cve_analysis["queries_performed"]
        )

        # ------------------------------------------
        # STEP 5: SAVE COMPLETE ASSESSMENT
        # ------------------------------------------

        print("\n[4/6] Saving assessment to database...")

        save_scan(
            target,
            hosts,
            findings,
            cve_analysis
        )

        print("DATABASE: SAVED")

        # ------------------------------------------
        # STEP 6: GENERATE COMPLETE PDF REPORT
        # ------------------------------------------

        print("\n[5/6] Generating PDF report...")

        report_path = create_assessment_report(
            target,
            hosts,
            findings,
            cve_analysis
        )

        print(
            "PDF REPORT:",
            report_path
        )

        # ------------------------------------------
        # STEP 7: UPDATE APPLICATION STATE
        # ------------------------------------------

        last_results = hosts

        last_findings = findings

        last_cve_analysis = cve_analysis

        last_report = report_path

        last_target = target

        selected_profile = profile

        print("\n[6/6] ASSESSMENT COMPLETED")

        return render_dashboard()

    except Exception as error:

        print(
            "SCAN ERROR:",
            error
        )

        return render_dashboard(
            target=target,
            error=str(error)
        )


# ==================================================
# PDF DOWNLOAD ROUTE
# ==================================================

@app.route("/download", methods=["GET"])
def download_report():

    global last_report

    try:

        # ------------------------------------------
        # CHECK ASSESSMENT DATA
        # ------------------------------------------

        if not last_results:

            return (
                "No assessment data available. "
                "Run a network scan first.",
                404
            )

        # ------------------------------------------
        # REGENERATE REPORT IF MISSING
        # ------------------------------------------

        if (
            not last_report
            or not os.path.isfile(last_report)
        ):

            print(
                "PDF missing. Regenerating report..."
            )

            last_report = create_assessment_report(
                last_target,
                last_results,
                last_findings,
                last_cve_analysis
            )

        # ------------------------------------------
        # SEND PDF
        # ------------------------------------------

        return send_file(
            last_report,
            as_attachment=True,
            download_name=os.path.basename(last_report),
            mimetype="application/pdf"
        )

    except Exception as error:

        print(
            "DOWNLOAD ERROR:",
            error
        )

        return (
            f"Report generation failed: {error}",
            500
        )


# ==================================================
# APPLICATION ENTRY POINT
# ==================================================

if __name__ == "__main__":

    print("\n===================================")
    print("       NETSENTRY FRAMEWORK")
    print("===================================")
    print("Dashboard: http://127.0.0.1:5000")
    print("Status: Starting...")
    print("===================================\n")

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False
    )
