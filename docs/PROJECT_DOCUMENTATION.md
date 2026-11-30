\# NetSentry

\## Project Documentation



\### 1. Introduction



NetSentry is a Python-based Network Security Assessment and Vulnerability Analysis Framework. It is designed to help assess authorized private networks by discovering active hosts, identifying exposed TCP services, examining selected security configurations, evaluating potential CVE matches, and generating structured assessment reports.



The application provides a web-based dashboard through which users can initiate scans, review findings, access scan history, and generate PDF reports.



\### 2. Problem Statement



Network administrators and security students need accessible tools to understand the security posture of network-connected systems.



Manually identifying active hosts, exposed services, security configuration issues, and potentially relevant vulnerabilities can be time-consuming.



NetSentry addresses this challenge by combining several network assessment and reporting capabilities into one application.



\### 3. Project Objectives



The primary objectives are:



1\. Discover active hosts within authorized private IPv4 networks.

2\. Identify open TCP ports and exposed network services.

3\. Collect service and operating-system fingerprint information where available.

4\. Examine selected SMB security configurations.

5\. Evaluate potential CVE matches using available technical evidence.

6\. Categorize security findings according to severity.

7\. Store assessment results for historical review.

8\. Generate structured PDF security reports.

9\. Provide an accessible web-based dashboard.



\### 4. Scope



NetSentry focuses on network discovery, service enumeration, selected security configuration checks, vulnerability intelligence, and assessment reporting.



The current implementation supports private IPv4 and localhost targets, with network ranges restricted to a maximum of 256 addresses.



The application is intended for authorized security assessment and educational use.



\### 5. System Requirements



\#### Software Requirements



\- Python

\- Nmap

\- Flask

\- python-nmap

\- ReportLab

\- Requests

\- SQLite

\- Modern web browser

\- Windows environment for the documented setup



\#### Hardware Requirements



A computer capable of running Python and Nmap is required. Available memory, processor performance, and network conditions may affect scan duration.



\### 6. Technology Stack



| Technology | Role |

|---|---|

| Python | Application logic and processing |

| Flask | Web application |

| Nmap | Network scanning |

| python-nmap | Nmap integration |

| SQLite | Data storage |

| HTML | Dashboard structure |

| CSS | Dashboard styling |

| JavaScript | Client-side interactions |

| ReportLab | PDF report generation |

| Requests | HTTP communication for CVE intelligence |



\### 7. System Modules



\#### 7.1 Web Application Module: app.py



The main application entry point.



Responsibilities include:

\- Initializing the Flask application.

\- Handling dashboard requests.

\- Processing scan submissions.

\- Enforcing authorization confirmation.

\- Coordinating scanning, analysis, storage, and reporting operations.

\- Displaying assessment results.



\#### 7.2 Network Scanner Module: scanner/scanner.py



Responsible for network discovery and scanning operations.



Responsibilities include:

\- Validating target addresses.

\- Restricting targets to permitted private IPv4 and localhost ranges.

\- Enforcing the maximum network size.

\- Executing Nmap scanning profiles.

\- Collecting discovered hosts, ports, and service information.

\- Attempting operating-system detection.



\#### 7.3 Security Analyzer Module: analyzer/analyzer.py



Processes collected scanning results and identifies security observations.



Responsibilities include:

\- Evaluating exposed network services.

\- Identifying selected port exposure indicators.

\- Examining available SMB security evidence.

\- Assessing SMB message-signing observations.

\- Categorizing findings by severity and type.



\#### 7.4 CVE Intelligence Module: analyzer/cve\_intelligence.py



Evaluates potentially relevant CVE records using available service and operating-system evidence.



Responsibilities include:

\- Processing available software and operating-system identification data.

\- Preparing vulnerability intelligence queries.

\- Retrieving relevant CVE information.

\- Evaluating candidate matches.

\- Assigning review-oriented assessment statuses.



CVE candidates must not be treated as confirmed vulnerabilities without further validation.



\#### 7.5 Windows Inventory Module: analyzer/windows\_inventory.py



Supports the collection and processing of available Windows operating-system inventory evidence.



The usefulness of this information depends on the evidence accessible during an assessment.



\#### 7.6 Database Module: database.py



Provides persistent storage for assessment information.



Responsibilities include:

\- Saving scan results.

\- Maintaining assessment history.

\- Retrieving previous assessments.

\- Supporting dashboard and reporting operations.



\#### 7.7 Reporting Module: reports/report.py



Generates PDF assessment reports containing relevant scan information and security findings.



\#### 7.8 Dashboard Interface



The dashboard is implemented using:



\- templates/index.html

\- static/style.css



It provides the interface for initiating scans, reviewing discovered hosts, examining findings, and accessing assessment history and reports.



\### 8. Scanning Profiles



NetSentry provides three scanning profiles.



\*\*Quick Profile\*\*



Designed for basic host discovery and common TCP port checks.



\*\*Standard Profile\*\*



Performs service detection and selected additional security checks.



\*\*Comprehensive Profile\*\*



Performs extended port scanning, service detection, operating-system fingerprinting, and additional security checks.



The actual scan results depend on target accessibility, network conditions, and available Nmap evidence.



\### 9. Assessment Workflow



The general processing workflow is:



1\. User enters an authorized target.

2\. User confirms authorization.

3\. Target validation checks the permitted network scope.

4\. The selected Nmap scanning profile executes.

5\. Discovered host and service information is collected.

6\. The security analyzer evaluates available evidence.

7\. CVE intelligence evaluates potential candidate matches.

8\. Assessment results are stored in the database.

9\. Results are displayed on the dashboard.

10\. A PDF report can be generated.



\### 10. Security Controls



The current implementation includes the following safeguards:



\- Private IPv4 and localhost target restrictions.

\- Maximum network range of 256 addresses.

\- Authorization confirmation before scan initiation.

\- Validation of submitted scan targets.

\- Conservative interpretation of CVE candidate matches.



These controls reduce unintended scanning but do not replace organizational authorization, network policies, or responsible testing practices.



\### 11. Testing and Validation



Testing should cover:



\- Valid private IPv4 target acceptance.

\- Public IPv4 target rejection.

\- IPv6 target rejection.

\- Oversized subnet rejection.

\- Authorization confirmation enforcement.

\- Host discovery.

\- Port and service detection.

\- SMB assessment when relevant evidence exists.

\- CVE candidate handling.

\- Database storage and retrieval.

\- Dashboard response.

\- PDF report generation.



Test results should be recorded with the relevant environment, target scope, scan profile, and observed output.



\### 12. Limitations



\- Network scanning results depend on connectivity and target configuration.

\- Firewalls may prevent host or service detection.

\- Operating-system fingerprinting may be incomplete.

\- CVE candidate matching depends on available identification evidence.

\- Unknown configuration values do not establish that a security control is disabled.

\- The framework is not a substitute for a complete professional penetration test.



\### 13. Future Enhancements



Potential future improvements include:



\- Additional network protocols and security checks.

\- Improved service fingerprinting.

\- Expanded vulnerability intelligence correlation.

\- More detailed historical comparisons.

\- Enhanced PDF reporting.

\- Additional asset inventory capabilities.

\- Improved dashboard filtering and visualization.

\- Automated assessment scheduling.



\### 14. Conclusion



NetSentry combines network discovery, port and service assessment, selected security configuration analysis, CVE intelligence, database storage, and PDF reporting in a unified web-based framework.



The project demonstrates the practical integration of Python, Nmap, Flask, SQLite, and vulnerability intelligence concepts to support authorized network security assessments.



\### 15. Disclaimer



NetSentry is intended for educational purposes and authorized security assessments only. Users are responsible for obtaining permission before scanning any system or network.

