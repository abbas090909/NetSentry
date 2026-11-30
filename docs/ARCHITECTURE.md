\# NetSentry

\## System Architecture and Technical Workflow



\### 1. Architecture Overview



NetSentry follows a modular architecture in which the web application coordinates network scanning, security analysis, vulnerability intelligence, database operations, and PDF report generation.



The architecture separates scanning operations from security analysis and presentation, making the application easier to maintain and extend.



\### 2. High-Level Architecture



```text

&#x20;            USER

&#x20;              |

&#x20;              v

&#x20;      WEB DASHBOARD

&#x20;      (HTML / CSS / JS)

&#x20;              |

&#x20;              v

&#x20;         FLASK APP

&#x20;           app.py

&#x20;              |

&#x20;       TARGET VALIDATION

&#x20;              |

&#x20;              v

&#x20;       NETWORK SCANNER

&#x20;      scanner/scanner.py

&#x20;              |

&#x20;              v

&#x20;         NMAP ENGINE

&#x20;              |

&#x20;              v

&#x20;      DISCOVERED HOST DATA

&#x20;              |

&#x20;       +------+------+

&#x20;       |             |

&#x20;       v             v

&#x20;SECURITY ANALYSIS   CVE INTELLIGENCE

&#x20;analyzer.py         cve\_intelligence.py

&#x20;       |             |

&#x20;       +------+------+

&#x20;              |

&#x20;              v

&#x20;      ASSESSMENT RESULTS

&#x20;              |

&#x20;       +------+------+

&#x20;       |             |

&#x20;       v             v

&#x20;    DATABASE       PDF REPORT

&#x20;  database.py      report.py

&#x20;       |             |

&#x20;       v             v

&#x20;  SCAN HISTORY    REPORT OUTPUT

&#x20;       |

&#x20;       v

&#x20;    DASHBOARD

```



\### 3. Module Interaction



\#### 3.1 User Interface Layer



Files:

\- templates/index.html

\- static/style.css



The presentation layer provides the dashboard and scan submission interface.



Users can:

\- Enter a target address.

\- Select a scanning profile.

\- Confirm authorization.

\- Initiate assessments.

\- Review discovered hosts and findings.

\- Access historical assessments and reports.



\#### 3.2 Application Layer



File:

\- app.py



The Flask application acts as the central coordinator.



It receives user requests, validates submitted information, invokes the required modules, and prepares results for dashboard presentation.



\#### 3.3 Scanning Layer



File:

\- scanner/scanner.py



The scanning layer validates target scope and uses Nmap to collect network information.



Its output may include:

\- Active host information.

\- IP addresses and hostnames.

\- Open TCP ports.

\- Service identification.

\- Operating-system fingerprint information.

\- Available protocol-related evidence.



\#### 3.4 Analysis Layer



Files:

\- analyzer/analyzer.py

\- analyzer/cve\_intelligence.py

\- analyzer/windows\_inventory.py



The analysis layer processes collected information.



The security analyzer evaluates available evidence and creates structured findings.



The CVE intelligence component evaluates candidate vulnerability matches.



The Windows inventory component supports the processing of available Windows-specific inventory evidence.



\#### 3.5 Storage Layer



File:

\- database.py



The storage layer maintains assessment records using SQLite.



Stored information supports scan history and the retrieval of previously completed assessments.



\#### 3.6 Reporting Layer



File:

\- reports/report.py



The reporting layer generates PDF documents from available assessment information.



\### 4. Data Processing Workflow



The following sequence describes the general assessment process:



\*\*Phase 1: Target Submission\*\*



The user enters a target address, selects a scanning profile, and confirms authorization.



\*\*Phase 2: Target Validation\*\*



The application validates the target against permitted IPv4 network ranges and size restrictions.



\*\*Phase 3: Network Discovery\*\*



Nmap performs the selected scanning operations to identify active hosts and accessible services.



\*\*Phase 4: Evidence Collection\*\*



Available port, service, operating-system, and security-related information is collected.



\*\*Phase 5: Security Analysis\*\*



The analyzer evaluates the collected information and creates findings based on available evidence.



\*\*Phase 6: Vulnerability Intelligence\*\*



The CVE intelligence component evaluates potential matches using available service and operating-system information.



\*\*Phase 7: Result Storage\*\*



Assessment information is saved in the SQLite database.



\*\*Phase 8: Result Presentation\*\*



The dashboard displays assessment information, while the reporting component generates PDF output when requested.



\### 5. Security Finding Classification



Findings are categorized to communicate their significance.



| Category | Meaning |

|---|---|

| High | A security condition requiring significant attention |

| Medium | A condition requiring investigation or remediation |

| Low | A lower-priority observation or review requirement |

| Info | An informational security observation |



Severity should be interpreted alongside the evidence and context of each finding.



\### 6. CVE Assessment Approach



The CVE intelligence component uses available identification evidence to evaluate candidate records.



The assessment process distinguishes between:

\- Potential candidate matches.

\- Records requiring further review.

\- Verified vulnerability status, where independently established.



A CVE match alone does not establish exploitability or confirm that a vulnerability exists on the target.



\### 7. Data Integrity and Reliability Considerations



NetSentry relies on collected evidence rather than assuming that missing information represents an insecure configuration.



Examples:

\- An inaccessible port does not establish that a service is vulnerable.

\- Unknown SMB signing status does not prove signing is disabled.

\- An incomplete OS fingerprint should not be treated as a definitive operating-system identification.

\- CVE candidates require additional validation.



\### 8. Design Principles



The architecture follows these principles:



1\. \*\*Modularity:\*\* Different responsibilities are separated into dedicated modules.

2\. \*\*Evidence-Based Analysis:\*\* Findings depend on collected technical evidence.

3\. \*\*Scope Restriction:\*\* Scanning is limited to permitted target ranges.

4\. \*\*Traceability:\*\* Assessment history supports reviewing previous results.

5\. \*\*Extensibility:\*\* Individual modules can be enhanced independently.

6\. \*\*Usability:\*\* A web dashboard provides a centralized interface.



\### 9. Conclusion



NetSentry uses a modular architecture to integrate network scanning, security analysis, vulnerability intelligence, persistent storage, and PDF reporting.



This design provides a foundation for future improvements in network assessment capabilities and security evidence processing.

