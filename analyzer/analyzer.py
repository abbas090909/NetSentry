
# ==========================================================
# NETSENTRY SECURITY ANALYZER
# Port Exposure + SMB Security Assessment
# ==========================================================


def analyze_hosts(hosts):

    findings = []

    # ------------------------------------------------------
    # PORT RISK DATABASE
    # ------------------------------------------------------

    risk_ports = {
        21: (
            "FTP service exposed",
            "Medium"
        ),

        23: (
            "Telnet service exposed",
            "High"
        ),

        445: (
            "SMB service exposed",
            "Medium"
        ),

        3389: (
            "RDP service exposed",
            "Medium"
        ),

        3306: (
            "MySQL service exposed",
            "Medium"
        ),

        5432: (
            "PostgreSQL service exposed",
            "Medium"
        ),

        5900: (
            "VNC service exposed",
            "Medium"
        ),

        6379: (
            "Redis service exposed",
            "High"
        ),

        27017: (
            "MongoDB service exposed",
            "High"
        )
    }

    # ------------------------------------------------------
    # HOST ANALYSIS
    # ------------------------------------------------------

    for host in hosts:

        host_ip = host.get("ip", "Unknown")

        # --------------------------------------------------
        # PORT EXPOSURE ANALYSIS
        # --------------------------------------------------

        for port_info in host.get("ports", []):

            port = port_info.get("port")

            if port not in risk_ports:
                continue

            description, severity = risk_ports[port]

            finding = {
                "ip": host_ip,
                "port": port,
                "service": port_info.get(
                    "service", "unknown"
                ),
                "description": description,
                "severity": severity,
                "finding_type": "PORT_EXPOSURE",
                "recommendation": (
                    "Verify whether this service needs "
                    "network access. Restrict access using "
                    "firewall rules and secure authentication."
                )
            }

            # Attach SMB evidence to the port finding
            if port == 445:

                smb = host.get("smb", {})

                finding["smb_signing_status"] = smb.get(
                    "signing_status", "UNKNOWN"
                )

                finding["smb_protocols"] = smb.get(
                    "protocols", []
                )

            findings.append(finding)

        # --------------------------------------------------
        # SMB SECURITY ASSESSMENT
        # --------------------------------------------------

        smb_port_detected = any(
            str(port_info.get("port", "")) == "445"
            for port_info in host.get("ports", [])
        )

        if not smb_port_detected:
            continue

        smb = host.get("smb", {})

        if not smb:
            continue

        signing_status = smb.get(
            "signing_status", "UNKNOWN"
        )

        protocols = smb.get(
            "protocols", []
        )

        # --------------------------------------------------
        # SMB SIGNING: DISABLED
        # --------------------------------------------------

        if signing_status == "DISABLED":

            findings.append({
                "ip": host_ip,
                "port": 445,
                "service": "SMB",
                "description": (
                    "SMB message signing is disabled"
                ),
                "severity": "High",
                "finding_type": "SMB_SECURITY",
                "evidence": smb.get(
                    "security_evidence", ""
                ),
                "recommendation": (
                    "Enable SMB message signing through "
                    "the operating system security policy. "
                    "Verify that signing is enforced on "
                    "all relevant SMB connections."
                )
            })

        # --------------------------------------------------
        # SMB SIGNING: ENABLED BUT NOT REQUIRED
        # --------------------------------------------------

        elif signing_status == "ENABLED_NOT_REQUIRED":

            findings.append({
                "ip": host_ip,
                "port": 445,
                "service": "SMB",
                "description": (
                    "SMB signing is enabled but not required"
                ),
                "severity": "Medium",
                "finding_type": "SMB_SECURITY",
                "evidence": smb.get(
                    "security_evidence", ""
                ),
                "recommendation": (
                    "Consider enforcing SMB message signing "
                    "where compatible with the environment."
                )
            })

        # --------------------------------------------------
        # SMB SIGNING: ENABLED AND REQUIRED
        # --------------------------------------------------

        elif signing_status == "ENABLED_REQUIRED":

            findings.append({
                "ip": host_ip,
                "port": 445,
                "service": "SMB",
                "description": (
                    "SMB message signing is enabled and required"
                ),
                "severity": "Info",
                "finding_type": "SMB_SECURITY_CONTROL",
                "evidence": smb.get(
                    "security_evidence", ""
                ),
                "recommendation": (
                    "Maintain the current SMB signing policy "
                    "and periodically verify its enforcement."
                )
            })

        # --------------------------------------------------
        # SMB SIGNING: UNKNOWN
        # --------------------------------------------------

        else:

            findings.append({
                "ip": host_ip,
                "port": 445,
                "service": "SMB",
                "description": (
                    "SMB signing status could not be verified"
                ),
                "severity": "Low",
                "finding_type": "REVIEW_REQUIRED",
                "evidence": smb.get(
                    "security_evidence", ""
                ),
                "recommendation": (
                    "Manually verify SMB signing configuration. "
                    "Do not classify the service as vulnerable "
                    "without additional evidence."
                )
            })

        # --------------------------------------------------
        # SMBv1 OBSERVATION
        # --------------------------------------------------

        if smb.get("smb1_observed") is True:

            findings.append({
                "ip": host_ip,
                "port": 445,
                "service": "SMB",
                "description": (
                    "SMBv1 protocol support observed"
                ),
                "severity": "High",
                "finding_type": "SMB_LEGACY_PROTOCOL",
                "evidence": smb.get(
                    "protocol_evidence", ""
                ),
                "recommendation": (
                    "Verify whether SMBv1 is required. "
                    "Disable legacy SMBv1 support where "
                    "it is not needed and validate compatibility."
                )
            })

    return findings
