# System Architecture, Flowchart, Data Flow Diagrams & Database Schema

## 1. System Architecture Diagram

```mermaid
flowchart TB
    User(["User / Student / Auditor"]) --> GUI

    subgraph GUI["Presentation Layer (CustomTkinter Dark UI)"]
        App["app.py (Sidebar Controller)"]
        Dash["Dashboard (KPIs + Matplotlib)"]
        ScanUI["Scan Page (Picker + Progress + Stop)"]
        ResUI["Scan Results (Search + Filter + Sort)"]
        DetUI["Permission Details (ACEs + 4-Part Risk)"]
        RemUI["Remediation (Preview + Confirm + Restore)"]
        HistUI["Scan History (Compare Scans)"]
        RepUI["Reports (CSV / PDF Export)"]
        EduUI["About & Security Education"]
    end

    subgraph Core["Application & Security Analysis Layer"]
        Scanner["scanner.py (os.scandir + Exclusions + Stop Event)"]
        Analyzer["permission_analyzer.py (Win32 advapi32 ACL / POSIX stat)"]
        Risk["risk_engine.py (Context-Aware 5-Tier Classifier)"]
        Remed["remediation.py (System Guard + Backup + icacls/chmod + SDDL Restore)"]
        Report["report_generator.py (CSV + ReportLab PDF)"]
        Sandbox["test_sandbox.py (Safe Demo Environment)"]
    end

    subgraph Data["Persistence & OS Layer"]
        DB[("SQLite: scan_history.db")]
        Backups[("JSON + SDDL Backups")]
        OS["Windows NTFS / Linux POSIX Filesystem"]
    end

    App --> Dash & ScanUI & ResUI & DetUI & RemUI & HistUI & RepUI & EduUI
    ScanUI --> Scanner
    ScanUI --> Sandbox
    Scanner --> Analyzer
    Analyzer --> Risk
    RemUI --> Remed
    RepUI --> Report
    App --> DB
    Remed --> DB
    Remed --> Backups
    Analyzer --> OS
    Remed --> OS
```

---

## 2. Project Flowchart

```mermaid
flowchart TD
    Start(["Start Application: python main.py"]) --> DepCheck{"Required Packages Installed?"}
    DepCheck -- No --> ShowInstall["Print pip install instructions & Exit"]
    DepCheck -- Yes --> LoadDB["Load Latest Scan from SQLite"]
    LoadDB --> Dashboard["Display Dashboard KPIs & Charts"]

    Dashboard --> Choose{"User Action"}
    Choose -- "Select Folder / Demo Sandbox" --> ExcludeCheck["Apply System Directory Exclusions"]
    ExcludeCheck --> ScanLoop["Traverse Entries via os.scandir"]
    ScanLoop --> StopChk{"Stop Requested?"}
    StopChk -- Yes --> SaveDB["Save Partial Results to SQLite"]
    StopChk -- No --> ReadPerm["Inspect Permissions (Win32 DACL or POSIX stat)"]
    ReadPerm --> AccessChk{"Accessible?"}
    AccessChk -- No --> MarkInacc["Log Access Denied Safely (Low Risk)"]
    AccessChk -- Yes --> EvalRisk["Classify Risk (Critical/High/Medium/Low/Secure)"]
    MarkInacc --> MoreFiles{"More Entries?"}
    EvalRisk --> MoreFiles
    MoreFiles -- Yes --> ScanLoop
    MoreFiles -- No --> SaveDB

    SaveDB --> ViewResults["View Results, Details & Charts"]
    ViewResults --> RemChoice{"Remediate Selected?"}
    RemChoice -- Yes --> Guard{"Protected System Path?"}
    Guard -- Yes --> BlockRem["Block & Warn User"]
    Guard -- No --> Preview["Show Before -> After Preview"]
    Preview --> Confirm{"Explicit User Confirmation?"}
    Confirm -- No --> ViewResults
    Confirm -- Yes --> Backup["Save JSON + SDDL/POSIX Backup"]
    Backup --> ApplyFix["Apply Least Privilege (icacls / chmod)"]
    ApplyFix --> ReEval["Re-scan Item & Update SQLite Log"]
    ReEval --> ViewResults

    ViewResults --> ExportChoice{"Export Report?"}
    ExportChoice -- CSV/PDF --> GenReport["Generate Report in reports/"]
```

---

## 3. Data Flow Diagram (DFD)

### Level 0 (Context Diagram)

```mermaid
flowchart LR
    User(["User"]) -- "Folder Selection, Confirmation, Export Request" --> System["File Permission Auditor System"]
    System -- "Dashboard Metrics, Risk Findings, Explanations, CSV/PDF Reports" --> User
    OS(["Operating System Filesystem"]) -- "Metadata, NTFS DACLs / POSIX Mode Bits" --> System
    System -- "Confirmed Least-Privilege ACL/Mode Updates" --> OS
```

### Level 1 (Detailed Data Flow)

```mermaid
flowchart LR
    U(["User"]) --> P1["1.0 Folder Traversal & Filtering"]
    FS(["Target Filesystem"]) --> P1
    P1 -- "File/Folder Paths & stat metadata" --> P2["2.0 Platform Permission Inspection"]
    FS -- "Win32 Security Descriptor / POSIX stat" --> P2
    P2 -- "Normalized PermissionInfo & ACEs" --> P3["3.0 Context-Aware Risk Classification"]
    P3 -- "Scored ScanFindings" --> D1[("D1: SQLite scans & scan_findings")]
    D1 --> P4["4.0 GUI Visualization & History Comparison"]
    P4 --> U
    D1 --> P5["5.0 Safe Remediation & Backup"]
    U -- "Selection & Manual Confirmation" --> P5
    P5 -- "Original SDDL/POSIX JSON" --> D2[("D2: Backup Files & remediation_logs")]
    P5 -- "Hardened Permissions / SDDL Restore" --> FS
    D1 & D2 --> P6["6.0 CSV / PDF Report Generator"]
    P6 -- "Audit Reports" --> U
```

---

## 4. Database Schema (SQLite)

### Entity-Relationship Diagram

```mermaid
erDiagram
    SCANS ||--o{ SCAN_FINDINGS : "contains"
    SCANS ||--o{ REMEDIATION_LOGS : "records"

    SCANS {
        int id PK
        text scan_date
        text target_folder
        int total_files
        int total_folders
        int secure_files
        int risky_files
        int critical_count
        int high_count
        int medium_count
        int low_count
        int inaccessible_count
        int applied_corrections
        text status
        real duration_seconds
        int is_demo_scan
    }

    SCAN_FINDINGS {
        int id PK
        int scan_id FK
        text name
        text full_path
        int is_dir
        text file_type
        int size_bytes
        text created_at
        text modified_at
        text owner
        text current_permissions
        text risk_level
        int risk_score
        text issue_description
        text recommended_action
        text recommended_config
        text issues_json
        text permission_info_json
        int inaccessible
        int remediated
    }

    REMEDIATION_LOGS {
        int id PK
        int scan_id FK
        text file_path
        text timestamp
        text action_type
        text original_permissions
        text original_sddl
        text original_posix_mode
        text new_permissions
        text backup_file
        text status
        text notes
        int restored
    }
```
