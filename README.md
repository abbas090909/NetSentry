# NetSentry

### Network Security Assessment & Vulnerability Analysis Framework

NetSentry is a Python-based network security assessment framework designed to discover network hosts, identify exposed services, evaluate security configurations, analyze potential CVE matches, and generate structured security reports.

It provides a web-based dashboard that combines network scanning, security analysis, vulnerability intelligence, scan history, and PDF reporting.

## Key Features

- **Network Host Discovery:** Identify active hosts on authorized private IPv4 networks.
- **Port Scanning:** Detect open TCP ports and potential network exposure.
- **Service Detection:** Identify network services and available version information.
- **Operating System Fingerprinting:** Attempt to identify target operating systems.
- **SMB Security Assessment:** Examine SMB protocols, SMBv1 observations, and SMB message-signing configuration.
- **Windows Inventory:** Collect and process available Windows operating-system inventory evidence.
- **CVE Intelligence:** Evaluate potential CVE matches using available service and operating-system evidence.
- **Security Findings:** Categorize assessment observations by severity and finding type.
- **PDF Reporting:** Generate structured security assessment reports.
- **Scan History:** Store and review previous assessments.
- **Web Dashboard:** View scan results and manage assessments through a graphical interface.

## Scanning Profiles

| Profile | Description |
|---|---|
| Quick | Basic host and port discovery |
| Standard | Service detection and selected security checks |
| Comprehensive | Extended port scanning, service detection, OS fingerprinting, and additional checks |

## Technology Stack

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

## Project Structure

```text
NetSentry/
â”œâ”€â”€ analyzer/
â”‚   â”œâ”€â”€ analyzer.py
â”‚   â”œâ”€â”€ cve_intelligence.py
â”‚   â””â”€â”€ windows_inventory.py
â”œâ”€â”€ reports/
â”‚   â””â”€â”€ report.py
â”œâ”€â”€ scanner/
â”‚   â””â”€â”€ scanner.py
â”œâ”€â”€ static/
â”‚   â””â”€â”€ style.css
â”œâ”€â”€ templates/
â”‚   â””â”€â”€ index.html
â”œâ”€â”€ docs/
â”‚   â”œâ”€â”€ ARCHITECTURE.md
â”‚   â””â”€â”€ PROJECT_DOCUMENTATION.md
â”œâ”€â”€ app.py
â”œâ”€â”€ database.py
â”œâ”€â”€ qa_profiles.py
â”œâ”€â”€ qa_validation.py
â”œâ”€â”€ requirements.txt
â”œâ”€â”€ .gitignore
â””â”€â”€ README.md
```

## Installation

### 1. Clone the Repository

```bash
git clone https://github.com/abbas090909/NetSentry.git
cd NetSentry
```

### 2. Create a Virtual Environment

```bash
python -m venv venv
```

### 3. Activate the Virtual Environment

For Windows PowerShell:

```powershell
..\venv\Scripts\Activate.ps1
```

### 4. Install Dependencies

```bash
pip install -r requirements.txt
```

### 5. Install Nmap

Install Nmap separately and ensure it is accessible through your system PATH.

### 6. Run NetSentry

```bash
python app.py
```

Open the local dashboard in your browser using the address displayed by Flask.

## Security Scope

NetSentry is designed for authorized security assessments of private IPv4 networks and localhost.

- Public IPv4 targets are not accepted.
- IPv6 targets are not supported.
- Target ranges are limited to a maximum of /24.
- Users must confirm authorization before starting a scan.

## CVE Intelligence Disclaimer

CVE intelligence results represent potential matches based on available service and operating-system evidence.

A potential CVE match does not confirm that a system is vulnerable. Further manual verification is required before treating any candidate as an actual vulnerability.

## Limitations

- Detection accuracy depends on available network and service information.
- OS fingerprinting may require elevated privileges and sufficient network responses.
- CVE matching depends on the quality of detected product, version, and operating-system evidence.
- Some security checks may not return results when target services are unavailable or filtered.

## Documentation

Detailed project documentation is available in the `docs/` directory.

- [Project Documentation](docs/PROJECT_DOCUMENTATION.md)
- [System Architecture](docs/ARCHITECTURE.md)

## Disclaimer

NetSentry is intended for educational purposes and authorized security assessments only. Users are responsible for obtaining proper authorization before scanning any network or system.

---

**NetSentry | Network Security Assessment & Vulnerability Analysis Framework**
