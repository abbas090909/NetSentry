@'

\# NetSentry



\### Network Security Assessment \& Vulnerability Analysis Framework



NetSentry is a Python-based network security assessment framework designed to discover network hosts, identify exposed services, evaluate security configurations, analyze potential CVE matches, and generate structured security reports.



It provides a web-based dashboard that combines network scanning, security analysis, vulnerability intelligence, scan history, and PDF reporting.



\## Key Features



\- \*\*Network Host Discovery:\*\* Identify active hosts on authorized private IPv4 networks.

\- \*\*Port Scanning:\*\* Detect open TCP ports and potential network exposure.

\- \*\*Service Detection:\*\* Identify network services and available version information.

\- \*\*Operating System Fingerprinting:\*\* Attempt to identify target operating systems.

\- \*\*SMB Security Assessment:\*\* Examine SMB protocols, SMBv1 observations, and SMB message-signing configuration.

\- \*\*Windows Inventory:\*\* Collect and process available Windows operating-system inventory evidence.

\- \*\*CVE Intelligence:\*\* Evaluate potential CVE matches using available service and operating-system evidence.

\- \*\*Security Findings:\*\* Categorize assessment observations by severity and finding type.

\- \*\*PDF Reporting:\*\* Generate structured security assessment reports.

\- \*\*Scan History:\*\* Store and review previous assessments.

\- \*\*Web Dashboard:\*\* View scan results and manage assessments through a graphical interface.



\## Scanning Profiles



NetSentry provides three scanning profiles:



| Profile | Description |

|---|---|

| Quick | Basic host and port discovery |

| Standard | Service detection and selected security checks |

| Comprehensive | Extended port scanning, service detection, OS fingerprinting, and additional checks |



\## Technology Stack



| Technology | Purpose |

|---|---|

| Python | Core application and analysis logic |

| Flask | Web application and dashboard |

| Nmap | Network discovery and scanning |

| python-nmap | Python integration with Nmap |

| SQLite | Assessment data storage |

| HTML, CSS, JavaScript | Dashboard interface |

| ReportLab | PDF report generation |

| Requests | HTTP requests for external CVE intelligence |



\## Project Structure



```text

NetSentry/

│

├── analyzer/

│   ├── analyzer.py

│   ├── cve\_intelligence.py

│   └── windows\_inventory.py

│

├── reports/

│   └── report.py

│

├── scanner/

│   └── scanner.py

│

├── static/

│   └── style.css

│

├── templates/

│   └── index.html

│

├── app.py

├── database.py

├── qa\_profiles.py

├── qa\_validation.py

├── requirements.txt

├── .gitignore

└── README.md

