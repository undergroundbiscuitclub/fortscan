# FortiOS Configuration Security Scanner (FortiScan)

A comprehensive Python-based security assessment tool for FortiOS firewall configurations. This scanner analyzes FortiOS configuration files for security weaknesses, misconfigurations, and compliance with CIS Benchmarks.

## Table of Contents

- [Features](#features)
- [Installation](#installation)
- [Usage](#usage)
  - [Security Assessment](#security-assessment)
  - [Firewall Rule Table Extraction](#firewall-rule-table-extraction)
  - [Platform Integration](#platform-integration)
  - [Command Line Options](#command-line-options)
- [Security Check Categories](#security-check-categories)
- [Obtaining FortiOS Configuration](#obtaining-fortios-configuration)
- [Report Interpretation](#report-interpretation)
- [Output Formats](#output-formats)
- [Common Findings and Remediation](#common-findings-and-remediation)
- [Advanced Usage Examples](#advanced-usage-examples)
- [Best Practices](#best-practices)
- [Limitations](#limitations)
- [License](#license)

## Features

### Firewall Rule Analysis
- **Cleartext Protocol Detection**: Identifies rules allowing unencrypted protocols (HTTP, FTP, Telnet, TFTP, SNMP, DNS, POP3, IMAP)
- **Admin Service Exposure**: Detects administrative services accessible from untrusted sources
- **Any-to-Any Rules**: Flags overly permissive firewall rules
- **Any Port to Host**: Identifies rules allowing all services to specific destinations
- **Subnet Analysis**: Detects overly broad subnet rules (e.g., /8, /16 networks)
- **Logging & UTM**: Checks for disabled logging and missing security profiles

### Protocol & Cipher Security
- **Weak Protocols**: Detects SSLv2, SSLv3, TLSv1.0, TLSv1.1
- **Weak Ciphers**: Identifies DES, 3DES, RC4, MD5, SHA1, NULL ciphers
- **IKE Version**: Flags use of IKEv1 (recommends IKEv2)
- **VPN Security**: Analyzes IPsec Phase 1/2 configurations
- **PFS Settings**: Validates Perfect Forward Secrecy configurations
- **PSK vs Certificate**: Recommends certificate-based authentication

### Authentication & Access Control
- **Insecure Usernames**: Detects default admin accounts (admin, root, administrator)
- **Named User Checks**: Identifies users with "admin" in their names
- **Trusted Host Restrictions**: Verifies admin account IP restrictions
- **Timeout Settings**: Validates admin console, idle, and SSH timeouts
- **Password Policy**: Checks for password policy configuration

### System Configuration
- **Logon Banner**: Checks for pre-login and post-login banners
- **Logging Configuration**: Verifies FortiAnalyzer/Syslog setup
- **NTP Time Sync**: Validates time synchronization configuration
- **ICMP Redirects**: Detects insecure ICMP redirect settings
- **SNMP Security**: Identifies weak community strings and SNMPv1/v2c usage

### Network Security
- **BGP Flap Dampening**: Checks BGP route flap prevention
- **BGP Authentication**: Verifies BGP neighbor MD5 authentication
- **Routing Configuration**: Analyzes static routes and default gateways
- **Interface Security**: Validates allowaccess settings on interfaces

### Service Security
- **Unencrypted Services**: Detects Telnet, FTP, HTTP access
- **Management Access**: Validates interface allowaccess settings
- **WAN Exposure**: Detects management services on WAN interfaces
- **Anti-Replay Protection**: Verifies IPsec anti-replay is enabled
- **IPS Configuration**: Checks for Intrusion Prevention System setup

## Installation

### Requirements
- Python 3.7 or higher
- No external dependencies (uses Python standard library only)

### Setup

```bash
# Clone the repository
git clone https://github.com/yourusername/fortscan.git
cd fortscan

# Make the script executable (optional)
chmod +x fortscan.py
```

## Usage

### Security Assessment

Run comprehensive security analysis on FortiOS configurations:

```bash
# Basic scan - display results in terminal
python3 fortscan.py config.conf

# Save text report to file
python3 fortscan.py config.conf -o report.txt

# Generate JSON report
python3 fortscan.py config.conf -f json -o report.json

# Generate CSV report
python3 fortscan.py config.conf -f csv -o report.csv
```

### Firewall Rule Table Extraction

Extract and view firewall policy tables without running security scans:

```bash
# Display rules in formatted columns (CLI format)
python3 fortscan.py config.conf --table --format cli

# With risk highlighting (color-coded by severity)
python3 fortscan.py config.conf --table --format cli --risk

# Export rules to CSV for spreadsheet analysis
python3 fortscan.py config.conf --table --format csv -o rules.csv

# Export rules to JSON for programmatic processing
python3 fortscan.py config.conf --table --format json -o rules.json
```

**Table Output Example (CLI format):**
```
================================================================================
  FortiOS Firewall Policy Table
================================================================================

ID  Name                  Src Intf  Dst Intf  Src Addr  Dst Addr  Service  Action  NAT     Log    
------------------------------------------------------------------------------------------------
1   Allow-All-Internet    internal  wan1      all       all       ALL      accept  enable  disable
2   Allow-HTTP-Traffic    internal  wan1      subnet1   all       HTTP     accept  enable  enable 
3   Admin-Access          wan1      internal  all       server1   SSH      accept  disable disable

Total Policies: 3
```

**With Risk Highlighting (`--risk`):**
- **Red**: Critical/High risk policies (any-any, admin exposure)
- **Orange**: Medium risk policies
- **Yellow**: Low risk policies
- **Green**: OK/Acceptable policies
- **Gray**: Disabled or deny rules

### Platform Integration

Generate reports in platform-specific JSON format for integration with security platforms:

```bash
# Generate platform JSON format
python3 fortscan.py config.conf --platform -o platform-report.json
```

**Platform JSON Structure:**
```json
{
  "version": 1,
  "phase": {
    "name": "FortiOS Configuration Security Assessment",
    "status": "In progress",
    "test_type": "Configuration Security Assessment"
  },
  "issues": [
    {
      "name": "Issue Title",
      "original_risk_rating": "High",
      "finding": "It was found that...",
      "summary": "Issue summary and risks...",
      "technical_details": "<table>...</table>",
      "recommendation": "It is recommended that...",
      "references": ["CIS FortiOS Benchmark 1.1.1"],
      "affected_hosts": [{"name": "firewall-config"}]
    }
  ]
}
```

### Command Line Options

```
usage: fortscan.py [-h] [-o OUTPUT] [-f {text,json,csv,cli}] [--table] [--risk] [--platform] config_file

FortiOS Configuration Security Scanner

positional arguments:
  config_file           Path to FortiOS configuration file

optional arguments:
  -h, --help            show this help message and exit
  -o OUTPUT, --output OUTPUT
                        Output file for report (default: stdout)
  -f {text,json,csv,cli}, --format {text,json,csv,cli}
                        Report format (default: text)
  --table               Extract firewall rule table instead of security scan
  --risk                Highlight policy risk levels with colors (use with --table --format cli)
  --platform            Generate platform-specific JSON format for integration
```

## Security Check Categories

### 1. Firewall Policy Checks

#### Cleartext Protocols
Detects rules allowing unencrypted protocols (HTTP, FTP, Telnet, TFTP, SNMP, DNS, POP3, IMAP).

**Example Finding:**
```
[HIGH] Cleartext Protocol Allowed in Policy 5
Description: Policy 5 allows FTP which transmits data in cleartext
Location: config firewall policy -> edit 5
CIS Reference: CIS FortiOS Benchmark 2.1.3
Recommendation: Replace FTP with encrypted alternative (SFTP, FTPS)
```

#### Admin Service Access
Identifies rules allowing administrative service access:
- **CRITICAL**: Admin services from ANY source
- **HIGH**: Admin services from public networks
- **MEDIUM**: Admin services with broad access

#### Any-to-Any Rules
Flags overly permissive firewall rules:
- **CRITICAL**: Any source → Any destination → Any service
- **HIGH**: Any source → Any destination (specific services)

#### Logging & Security Profiles
Checks for:
- Disabled traffic logging
- Missing UTM profiles (AV, IPS, Web Filter)
- No SSL inspection profiles

### 2. Protocol & Cipher Security

#### Weak Protocols
- SSLv2, SSLv3 (broken protocols)
- TLSv1.0, TLSv1.1 (deprecated)

#### Weak Ciphers
- DES (56-bit key, broken)
- 3DES (deprecated)
- RC4 (vulnerable)
- MD5, SHA1 (collision attacks)
- NULL (no encryption)

#### VPN Configuration
- IKEv1 usage (recommends IKEv2)
- Weak Phase 1/2 ciphers
- Disabled Perfect Forward Secrecy
- PSK vs certificate authentication

### 3. Authentication & Access Control

#### Account Security
- Default usernames (admin, root, administrator)
- Users with "admin" in names
- Missing trusted host restrictions
- Weak timeout settings

#### Password Policy
- No password policy configured
- Weak password requirements
- Missing complexity rules

### 4. System Configuration

#### Logon Banner
Checks for legal notice and acceptable use banners.

#### Logging
- FortiAnalyzer configuration
- Syslog remote logging
- Local log settings

#### Time Synchronization
- NTP configuration
- Time source validation

#### ICMP Security
- ICMP redirect settings
- Per-interface ICMP controls

### 5. Network Security

#### SNMP
- Weak community strings (public, private, community, snmp)
- SNMPv1/v2c vs SNMPv3
- SNMP access restrictions

#### BGP Security
- BGP flap dampening
- BGP neighbor authentication
- Prefix filtering

#### Routing
- Default route verification
- Static route priorities
- Route security

### 6. Service Security

#### Management Protocols
- Telnet access (cleartext)
- HTTP admin access (unencrypted)
- WAN interface exposure

#### Security Features
- Anti-replay protection
- IPS sensors
- Protocol header checking

## Obtaining FortiOS Configuration

### Via SSH/Console

```bash
# Connect to FortiGate
ssh admin@fortigate-ip

# Show full configuration
show full-configuration

# Or backup to TFTP server
execute backup config management-station <tftp-server> <filename>
```

### Via GUI

1. Log in to FortiGate web interface
2. Navigate to **System > Dashboard > Status**
3. Click **Backup** in the system information widget
4. Select **Configuration** and download

### Via FortiManager

1. Connect to FortiManager
2. Navigate to **Device Manager > [Device] > Provisioning Templates**
3. Select device and click **Review Configuration**
4. Export or copy configuration

## Report Interpretation

### Severity Levels

- **CRITICAL**: Immediate security risk requiring urgent remediation (any-any rules, WAN admin exposure)
- **HIGH**: Significant security weakness that should be addressed soon (weak ciphers, no BGP auth)
- **MEDIUM**: Important security issue for planned maintenance (weak timeouts, no PFS)
- **LOW**: Minor security concern or best practice violation (no logging, missing banners)
- **INFO**: Informational finding for awareness (default routes, configuration notes)

### Sample Console Output

```
================================================================================
                    FortiOS Security Assessment Report
================================================================================

Total Issues Found: 18
  CRITICAL: 2
  HIGH:     6
  MEDIUM:   7
  LOW:      3
  INFO:     0

================================================================================
 CRITICAL SEVERITY ISSUES (2 findings)
================================================================================

[CRITICAL-1] Any-to-Any Rule with Any Service
  Category: Firewall Policy
  Affected Policies: 2 policies (IDs: 1, 10)
  Description: Policy allows all sources to reach all destinations on all ports/services
  CIS Reference: CIS FortiOS Benchmark 2.1.2
  Recommendation: Implement principle of least privilege: specify exact sources, destinations, and services

  Affected Rules:
  ID  Name                Src      Dst      Service  Action  
  ----------------------------------------------------------
  1   Allow-All-Internet  all      all      ALL      accept  
  10  Temp-Rule           all      all      ALL      accept  

[CRITICAL-2] Management Access on WAN Interface: wan1
  Category: Interface Configuration
  Interface: wan1
  Description: WAN interface 'wan1' has management access enabled: https ssh
  CIS Reference: CIS FortiOS Benchmark 1.1.2
  Recommendation: Remove all management protocols from WAN interface allowaccess

================================================================================
 HIGH SEVERITY ISSUES (6 findings)
================================================================================

[HIGH-1] Weak Cipher in IPsec Phase 1
  Category: VPN Configuration
  Affected VPN Tunnels: 2 tunnels

  VPN Tunnels:
  Type     VPN Tunnel Name
  -------------------------
  Phase 1  vpn-tunnel-1   
  Phase 1  vpn-tunnel-2   

  Description: IPsec Phase 1 uses weak cipher containing 3DES
  CIS Reference: CIS FortiOS Benchmark 3.2.1
  Recommendation: Use strong ciphers like AES-256-GCM or AES-128-GCM
```

## Output Formats

### Text Format (Default)
Human-readable console output with:
- Color-coded severity levels
- Grouped findings by issue type
- Affected items in formatted tables
- CIS benchmark references
- Detailed remediation steps

### JSON Format
Structured data for programmatic processing:
```json
{
  "severity": "HIGH",
  "category": "VPN Configuration",
  "title": "Weak Cipher in IPsec Phase 1",
  "description": "IPsec Phase 1 uses weak cipher containing 3DES",
  "location": "config vpn ipsec phase1-interface -> edit vpn-tunnel",
  "cis_reference": "CIS FortiOS Benchmark 3.2.1",
  "recommendation": "Use strong ciphers like AES-256-GCM"
}
```

### CSV Format
Spreadsheet-compatible output with columns:
- Severity, Category, Title, Description, Location, CIS Reference, Recommendation

### CLI Table Format (with --table)
Formatted policy table with:
- ID, Name, Source/Dest Interfaces, Addresses, Services, Action, NAT, Logging
- Optional risk highlighting with colors
- Policy sorting by ID

### Platform JSON Format (with --platform)
Integration-ready format with:
- Issue metadata and severity ratings
- Finding text, summary, recommendations
- HTML tables of affected items in technical_details
- Affected hosts (config/device name)
- Reference documentation

## Common Findings and Remediation

### 1. Any-to-Any Firewall Rules

**Finding**: Rules allowing any source to any destination with any service

**Risk**: Complete bypass of firewall protection, allows unrestricted network access

**Remediation**:
```
config firewall policy
    edit <policy-id>
        set srcaddr "internal-network"
        set dstaddr "allowed-servers"
        set service "HTTP" "HTTPS"
    next
end
```

### 2. Weak VPN Ciphers

**Finding**: IPsec using DES or 3DES encryption

**Risk**: VPN traffic can be decrypted, man-in-the-middle attacks

**Remediation**:
```
config vpn ipsec phase1-interface
    edit "VPN-Tunnel"
        set proposal aes256gcm-prfsha384 aes256-sha256
        set dhgrp 14 15 16 20 21
        set ike-version 2
    next
end

config vpn ipsec phase2-interface
    edit "VPN-Tunnel"
        set proposal aes256gcm aes256-sha256
        set pfs enable
        set dhgrp 14 15 16 20 21
    next
end
```

### 3. Admin Service Exposure

**Finding**: SSH/HTTPS accessible from internet

**Risk**: Brute force attacks, unauthorized access attempts

**Remediation**:
```
# Remove admin access from WAN
config system interface
    edit "wan1"
        set allowaccess ""
    next
end

# Restrict admin access to specific IPs
config system admin
    edit "admin"
        set trusthost1 192.168.1.0 255.255.255.0
        set trusthost2 10.50.100.5 255.255.255.255
    next
end

# Configure VPN for remote management
config vpn ssl settings
    set port 10443
    set source-interface "wan1"
end
```

### 4. No Logging Enabled

**Finding**: Firewall policies with logging disabled

**Risk**: No audit trail, cannot investigate security incidents

**Remediation**:
```
config firewall policy
    edit <policy-id>
        set logtraffic all
        set log-session-start enable
    next
end

# Configure remote logging
config log syslogd setting
    set status enable
    set server "192.168.1.100"
    set port 514
end
```

### 5. Weak SNMP Community Strings

**Finding**: Common SNMP community strings (public, private)

**Risk**: Unauthorized device monitoring, information disclosure

**Remediation**:
```
config system snmp community
    edit 1
        set name "Xy9K$mP2#vN8qL"
        set hosts 192.168.1.100 255.255.255.255
        set query-v1-status disable
        set query-v2c-status disable
    next
end

# Better: Use SNMPv3
config system snmp user
    edit "snmpv3-user"
        set security-level auth-priv
        set auth-proto sha256
        set auth-pwd <strong-password>
        set priv-proto aes256
        set priv-pwd <strong-password>
    next
end
```

### 6. Missing NTP Configuration

**Finding**: No NTP time synchronization

**Risk**: Inaccurate logs, certificate validation failures, authentication issues

**Remediation**:
```
config system ntp
    set ntpsync enable
    set type fortiguard
    set syncinterval 1
    
    # Or use custom NTP servers
    set type custom
    config ntpserver
        edit 1
            set server "pool.ntp.org"
        next
        edit 2
            set server "time.google.com"
        next
    end
end

config system global
    set timezone 08  # Set appropriate timezone
end
```

### 7. BGP Without Authentication

**Finding**: BGP neighbors without MD5 authentication

**Risk**: Route injection, man-in-the-middle, network disruption

**Remediation**:
```
config router bgp
    config neighbor
        edit "192.168.100.1"
            set password <strong-password>
            set password-encrypted enable
        next
    end
    
    # Enable BGP dampening
    set dampening enable
    set dampening-reuse 750
    set dampening-suppress 2000
end
```

### 8. ICMP Redirects Enabled

**Finding**: ICMP redirects enabled on interfaces

**Risk**: Routing manipulation, man-in-the-middle attacks

**Remediation**:
```
config system global
    set send-pmtu-icmp disable
end

config system interface
    edit "wan1"
        set icmp-redirect disable
    next
    edit "internal"
        set icmp-redirect disable
    next
end
```

## Advanced Usage Examples

### Automated Security Auditing

```bash
#!/bin/bash
# daily-audit.sh - Daily FortiGate security audit

DATE=$(date +%Y%m%d)
CONFIG_FILE="/backup/fortigate.conf"
REPORT_DIR="/reports"

# Run security scan
python3 fortscan.py "$CONFIG_FILE" -f json -o "$REPORT_DIR/scan-$DATE.json"

# Extract critical findings
jq '.[] | select(.severity=="CRITICAL" or .severity=="HIGH")' \
  "$REPORT_DIR/scan-$DATE.json" > "$REPORT_DIR/critical-$DATE.json"

# Send alert if critical findings exist
if [ -s "$REPORT_DIR/critical-$DATE.json" ]; then
    mail -s "ALERT: Critical FortiGate Findings" security@company.com < "$REPORT_DIR/critical-$DATE.json"
fi
```

### Change Detection

```bash
#!/bin/bash
# detect-changes.sh - Detect security posture changes

# Scan current config
python3 fortscan.py current.conf -f json -o current-findings.json

# Compare with baseline
if [ -f baseline-findings.json ]; then
    diff <(jq -S . baseline-findings.json) <(jq -S . current-findings.json) > changes.txt
    
    if [ -s changes.txt ]; then
        echo "Security posture changed!"
        cat changes.txt
    fi
else
    echo "Creating baseline"
    cp current-findings.json baseline-findings.json
fi
```

### Policy Analysis with jq

```bash
# Extract high-risk policies from JSON report
python3 fortscan.py config.conf --table -f json | \
  jq '.policies[] | select(.source_address=="all" and .destination_address=="all")'

# Count policies by action
python3 fortscan.py config.conf --table -f json | \
  jq '[.policies | group_by(.action) | .[] | {action: .[0].action, count: length}]'

# Find policies without logging
python3 fortscan.py config.conf --table -f json | \
  jq '.policies[] | select(.log_traffic=="disable") | {id, name}'

# Policies with no UTM profiles
python3 fortscan.py config.conf --table -f json | \
  jq '.policies[] | select(.ips_sensor=="" and .av_profile=="") | {id, name}'
```

### Integration with Git

```bash
# Track configuration and findings in Git
git init fortscan-tracking
cd fortscan-tracking

# Extract current state
python3 ../fortscan.py ../config.conf -f json -o findings.json
python3 ../fortscan.py ../config.conf --table -f json -o policies.json

# Commit
git add findings.json policies.json
git commit -m "Security scan $(date)"

# Compare with last week
git diff HEAD~7 findings.json
```

### Multi-Firewall Analysis

```bash
#!/bin/bash
# scan-all-firewalls.sh

for fw in fw1 fw2 fw3 fw4; do
    echo "Scanning $fw..."
    python3 fortscan.py "configs/$fw.conf" -f json -o "reports/$fw-findings.json"
    python3 fortscan.py "configs/$fw.conf" --table -f csv -o "reports/$fw-policies.csv"
done

# Generate summary
echo "=== Security Summary ===" > summary.txt
for fw in fw1 fw2 fw3 fw4; do
    CRITICAL=$(jq '[.[] | select(.severity=="CRITICAL")] | length' "reports/$fw-findings.json")
    HIGH=$(jq '[.[] | select(.severity=="HIGH")] | length' "reports/$fw-findings.json")
    echo "$fw: CRITICAL=$CRITICAL, HIGH=$HIGH" >> summary.txt
done

cat summary.txt
```

## Best Practices

### 1. Regular Scanning
- Run security assessments **monthly** or after configuration changes
- Set up automated daily scans for critical environments
- Track findings over time to measure improvement

### 2. Version Control
- Store configurations in git for change tracking
- Commit security scan results alongside configs
- Review diffs before deploying changes

### 3. Prioritization
- Address **CRITICAL** findings immediately
- Plan **HIGH** severity remediation within 1 week
- Schedule **MEDIUM** issues in next maintenance window
- Track **LOW** findings for continuous improvement

### 4. Documentation
- Document accepted risks for false positives
- Maintain remediation tracking spreadsheet
- Export reports for compliance audits

### 5. Testing
- Test all configuration changes in lab environment
- Verify remediation doesn't break functionality
- Always maintain configuration backups

### 6. Integration
- Integrate with ticketing systems (Jira, ServiceNow)
- Send critical alerts to security team
- Include in CI/CD pipelines for infrastructure-as-code

### 7. Baseline
- Establish security baseline after initial cleanup
- Prevent regression by comparing against baseline
- Set organizational security standards

## Limitations

- **Static Analysis**: Cannot detect runtime or behavioral issues
- **Context Awareness**: May produce false positives depending on environment
- **Configuration Format**: Assumes standard FortiOS configuration format
- **Version Specific**: Some checks may not apply to all FortiOS versions
- **Read-Only**: Tool only analyzes; does not modify configurations
- **Offline**: Requires configuration file; cannot query live devices

## CIS Benchmark References

This tool implements checks based on the **CIS FortiOS Benchmark**, including:

- **1.1.x**: Administrative Access Controls
- **1.2.x**: Protocol and Cipher Configuration  
- **1.3.x**: Banners and Legal Notices
- **1.4.x**: Time Synchronization
- **1.5.x**: Unencrypted Services
- **1.6.x**: Password Policy
- **1.7.x**: SNMP Configuration
- **2.1.x**: Firewall Policy Configuration
- **2.2.x**: ICMP and Network Settings
- **3.x.x**: VPN Configuration
- **4.x.x**: Routing Configuration (BGP, Static Routes)
- **5.x.x**: Logging Configuration

## Security Considerations

- **Sensitive Data**: Configuration files contain passwords, keys, and sensitive information
- **Secure Storage**: Store configuration files securely with appropriate access controls
- **Credential Removal**: Consider sanitizing configurations before sharing (remove PSK, passwords)
- **Compliance**: Ensure scanning activities comply with organizational policies
- **Encryption**: Encrypt configuration files at rest and in transit
- **Access Control**: Limit access to configuration files and reports to authorized personnel

## Contributing

Contributions are welcome! To contribute:

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/new-check`)
3. Add tests for new security checks
4. Update documentation
5. Submit a pull request

**Areas for contribution:**
- Additional security checks
- New CIS benchmark mappings
- Output format improvements
- Bug fixes and optimizations
- Documentation enhancements

## License

This project is released under the MIT License. See LICENSE file for details.

## Disclaimer

**Use at your own risk. The tool may not identify all security-related issues. Manual inspection is always recommended.**

This tool is provided as-is for security assessment purposes. Always test recommendations in a non-production environment before applying to production systems. The authors are not responsible for any misconfiguration or issues arising from using this tool or implementing its recommendations.

## Support

For issues, feature requests, or questions:
- Open an issue on GitHub
- Check existing issues for solutions
- Contribute improvements via pull requests

## Changelog

### Version 2.0.0 (2025-12-05)
- Added system configuration checks (banners, NTP, logging)
- Added SNMP security validation
- Added BGP security checks (dampening, authentication)
- Added ICMP redirect detection
- Added interface security analysis
- Improved finding grouping (VPN, routes, BGP, interfaces)
- Added platform JSON output format for integration
- Added risk highlighting for table extraction
- Added HTML tables in technical details
- Enhanced console output with formatted tables

### Version 1.0.0 (2025-12-02)
- Initial release
- Complete firewall policy analysis
- Protocol and cipher security checks
- Authentication and access control validation
- VPN configuration assessment
- CIS Benchmark compliance checks
- Multiple output formats (text, JSON, CSV)
- Firewall rule table extraction

## Acknowledgments

- Based on CIS FortiOS Benchmarks
- Inspired by FortiGate security best practices
- Community feedback and contributions

---

**FortiScan** - Comprehensive FortiOS Configuration Security Assessment
