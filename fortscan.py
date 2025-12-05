                                                        #!/usr/bin/env python3
"""
FortiOS Configuration Security Scanner
Assesses FortiOS configurations for security weaknesses and misconfigurations
Based on CIS Benchmarks and security best practices
"""

import re
import sys
import json
from typing import List, Dict, Any, Tuple
from dataclasses import dataclass, field
from enum import Enum


class Severity(Enum):
    """Severity levels for findings"""
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


@dataclass
class Finding:
    """Security finding data structure"""
    severity: Severity
    category: str
    title: str
    description: str
    location: str
    cis_reference: str = ""
    recommendation: str = ""
    policy_id: str = ""  # Added to track policy ID
    policy_data: Dict[str, Any] = field(default_factory=dict)  # Added to store policy details


@dataclass
class FortiOSConfig:
    """Parsed FortiOS configuration"""
    raw_config: str
    firewall_policies: List[Dict[str, Any]] = field(default_factory=list)
    admin_users: List[Dict[str, Any]] = field(default_factory=list)
    system_settings: Dict[str, Any] = field(default_factory=dict)
    vpn_settings: Dict[str, Any] = field(default_factory=dict)
    routing_config: Dict[str, Any] = field(default_factory=dict)
    interfaces: List[Dict[str, Any]] = field(default_factory=list)
    services: List[Dict[str, Any]] = field(default_factory=list)


class FortiOSConfigParser:
    """Parser for FortiOS configuration files"""
    
    def __init__(self, config_text: str):
        self.config_text = config_text
        self.lines = config_text.split('\n')
        
    def parse(self) -> FortiOSConfig:
        """Parse the FortiOS configuration"""
        config = FortiOSConfig(raw_config=self.config_text)
        
        # Parse different configuration sections
        config.firewall_policies = self._parse_firewall_policies()
        config.admin_users = self._parse_admin_users()
        config.system_settings = self._parse_system_settings()
        config.vpn_settings = self._parse_vpn_settings()
        config.routing_config = self._parse_routing_config()
        config.interfaces = self._parse_interfaces()
        config.services = self._parse_services()
        
        return config
    
    def _parse_config_block(self, start_pattern: str, end_marker: str = "end") -> List[Dict[str, Any]]:
        """Generic parser for configuration blocks"""
        blocks = []
        in_block = False
        in_edit = False
        current_block = {}
        indent_level = 0
        base_indent = 0
        
        for line_num, line in enumerate(self.lines):
            stripped = line.strip()
            current_indent = len(line) - len(line.lstrip())
            
            # Check if we're entering a config section
            if re.search(start_pattern, stripped):
                in_block = True
                base_indent = current_indent
                continue
            
            if in_block:
                # Check for end of entire config block
                if stripped == end_marker and current_indent <= base_indent:
                    # Save last edit if exists
                    if in_edit and current_block:
                        blocks.append(current_block)
                    in_block = False
                    in_edit = False
                    current_block = {}
                    continue
                
                # Check for "edit" statement
                edit_match = re.match(r'edit\s+["]?(\d+|[\w\-]+)["]?', stripped)
                if edit_match:
                    # Save previous block if exists
                    if in_edit and current_block:
                        blocks.append(current_block)
                    
                    # Start new block
                    in_edit = True
                    current_block = {'_raw': line}
                    current_block['id'] = edit_match.group(1)
                    indent_level = current_indent
                    continue
                
                # Check for "next" statement
                if stripped == 'next' and in_edit:
                    if current_block:
                        blocks.append(current_block)
                    in_edit = False
                    current_block = {}
                    continue
                
                # Parse "set" statements within edit block
                if in_edit:
                    set_match = re.match(r'set\s+([\w\-]+)\s+(.+)', stripped)
                    if set_match:
                        key = set_match.group(1)
                        value = set_match.group(2).strip('"')
                        current_block[key] = value
                    
        return blocks
    
    def _parse_firewall_policies(self) -> List[Dict[str, Any]]:
        """Parse firewall policy configurations"""
        return self._parse_config_block(r'config\s+firewall\s+policy', 'end')
    
    def _parse_admin_users(self) -> List[Dict[str, Any]]:
        """Parse system admin user configurations"""
        return self._parse_config_block(r'config\s+system\s+admin', 'end')
    
    def _parse_system_settings(self) -> Dict[str, Any]:
        """Parse system global settings"""
        settings = {}
        in_system_global = False
        
        for line in self.lines:
            stripped = line.strip()
            
            if 'config system global' in stripped:
                in_system_global = True
                continue
            
            if in_system_global:
                if stripped == 'end':
                    break
                
                set_match = re.match(r'set\s+([\w\-]+)\s+(.+)', stripped)
                if set_match:
                    key = set_match.group(1)
                    value = set_match.group(2).strip('"')
                    settings[key] = value
        
        return settings
    
    def _parse_vpn_settings(self) -> Dict[str, Any]:
        """Parse VPN-related configurations"""
        vpn_config = {
            'ipsec_phase1': [],
            'ipsec_phase2': [],
            'ssl_settings': {}
        }
        
        # Parse IPsec Phase 1
        vpn_config['ipsec_phase1'] = self._parse_config_block(
            r'config\s+vpn\s+ipsec\s+phase1-interface', 'end'
        )
        
        # Parse IPsec Phase 2
        vpn_config['ipsec_phase2'] = self._parse_config_block(
            r'config\s+vpn\s+ipsec\s+phase2-interface', 'end'
        )
        
        # Parse SSL VPN settings
        in_ssl_settings = False
        for line in self.lines:
            stripped = line.strip()
            
            if 'config vpn ssl settings' in stripped:
                in_ssl_settings = True
                continue
            
            if in_ssl_settings:
                if stripped == 'end':
                    break
                
                set_match = re.match(r'set\s+([\w\-]+)\s+(.+)', stripped)
                if set_match:
                    key = set_match.group(1)
                    value = set_match.group(2).strip('"')
                    vpn_config['ssl_settings'][key] = value
        
        return vpn_config
    
    def _parse_routing_config(self) -> Dict[str, Any]:
        """Parse routing configurations"""
        routing = {
            'static_routes': [],
            'bgp': {},
            'ospf': {}
        }
        
        routing['static_routes'] = self._parse_config_block(
            r'config\s+router\s+static', 'end'
        )
        
        return routing
    
    def _parse_interfaces(self) -> List[Dict[str, Any]]:
        """Parse interface configurations"""
        return self._parse_config_block(r'config\s+system\s+interface', 'end')
    
    def _parse_services(self) -> List[Dict[str, Any]]:
        """Parse custom service configurations"""
        return self._parse_config_block(r'config\s+firewall\s+service\s+custom', 'end')


class FortiOSSecurityScanner:
    """Main security scanner for FortiOS configurations"""
    
    # Define insecure protocols, ciphers, and services
    CLEARTEXT_PROTOCOLS = ['http', 'ftp', 'telnet', 'tftp', 'snmp', 'dns', 'pop3', 'imap']
    WEAK_CIPHERS = ['des', '3des', 'rc4', 'md5', 'sha1', 'null']
    WEAK_IKE_VERSIONS = ['1']  # IKEv1 is less secure than IKEv2
    WEAK_PROTOCOLS = ['sslv2', 'sslv3', 'tlsv1', 'tlsv1.1']
    INSECURE_SERVICES = ['ftp', 'telnet', 'rsh', 'rlogin', 'tftp']
    
    # Admin-related service ports
    ADMIN_PORTS = ['22', '23', '80', '443', '8080', '8443', 'SSH', 'TELNET', 'HTTP', 'HTTPS']
    
    def __init__(self, config: FortiOSConfig):
        self.config = config
        self.findings: List[Finding] = []
    
    def scan(self) -> List[Finding]:
        """Run all security checks"""
        print("[*] Starting FortiOS security scan...")
        
        # Firewall policy checks
        self._check_cleartext_protocols()
        self._check_admin_service_access()
        self._check_any_any_rules()
        self._check_any_port_to_host()
        self._check_subnet_rules()
        self._check_weak_firewall_configs()
        
        # Protocol and cipher checks
        self._check_weak_protocols()
        self._check_weak_ciphers()
        self._check_weak_vpn_settings()
        
        # Authentication and timeout checks
        self._check_admin_usernames()
        self._check_insecure_timeouts()
        self._check_unencrypted_services()
        
        # System configuration checks
        self._check_logon_banner()
        self._check_logging_configuration()
        self._check_time_sync()
        self._check_icmp_redirects()
        self._check_snmp_security()
        
        # Routing and BGP checks
        self._check_routing_misconfigurations()
        self._check_bgp_security()
        
        # Additional checks
        self._check_additional_firewall_issues()
        
        print(f"[*] Scan complete. Found {len(self.findings)} issues.")
        return self.findings
    
    def _check_cleartext_protocols(self):
        """Check for firewall rules allowing cleartext protocols"""
        print("[*] Checking for cleartext protocol rules...")
        
        for policy in self.config.firewall_policies:
            policy_id = policy.get('id', 'unknown')
            service = policy.get('service', '').lower()
            
            # Check if cleartext protocol is explicitly allowed
            for cleartext_proto in self.CLEARTEXT_PROTOCOLS:
                if cleartext_proto in service.lower():
                    self.findings.append(Finding(
                        severity=Severity.HIGH,
                        category="Firewall Policy",
                        title=f"Cleartext Protocol Allowed ({cleartext_proto.upper()})",
                        description=f"Policy allows {cleartext_proto.upper()} which transmits data in cleartext",
                        location=f"config firewall policy -> edit {policy_id}",
                        cis_reference="CIS FortiOS Benchmark 2.1.1",
                        recommendation=f"Replace {cleartext_proto.upper()} with encrypted alternative (e.g., HTTPS, SFTP, SSH)",
                        policy_id=policy_id,
                        policy_data=policy
                    ))
    
    def _check_admin_service_access(self):
        """Check for firewall rules allowing access to administrative services"""
        print("[*] Checking for admin service access rules...")
        
        for policy in self.config.firewall_policies:
            policy_id = policy.get('id', 'unknown')
            service = policy.get('service', '')
            dstaddr = policy.get('dstaddr', '')
            srcaddr = policy.get('srcaddr', '')
            action = policy.get('action', '')
            
            if action != 'accept':
                continue
            
            # Check if admin ports are exposed
            for admin_port in self.ADMIN_PORTS:
                if admin_port.lower() in service.lower():
                    # Check if source is "all" or broad subnet
                    if srcaddr.lower() in ['all', 'any'] or '0.0.0.0' in srcaddr:
                        self.findings.append(Finding(
                            severity=Severity.CRITICAL,
                            category="Firewall Policy",
                            title=f"Admin Service Exposed from Any Source ({admin_port})",
                            description=f"Policy allows {admin_port} access from any source ({srcaddr})",
                            location=f"config firewall policy -> edit {policy_id}",
                            cis_reference="CIS FortiOS Benchmark 1.1.1",
                            recommendation="Restrict admin service access to specific trusted IP addresses or management subnets",
                            policy_id=policy_id,
                            policy_data=policy
                        ))
                    elif not self._is_private_subnet(srcaddr):
                        self.findings.append(Finding(
                            severity=Severity.HIGH,
                            category="Firewall Policy",
                            title=f"Admin Service Exposed from Public Network ({admin_port})",
                            description=f"Policy allows {admin_port} access from public network ({srcaddr})",
                            location=f"config firewall policy -> edit {policy_id}",
                            cis_reference="CIS FortiOS Benchmark 1.1.1",
                            recommendation="Restrict admin access to private management networks only",
                            policy_id=policy_id,
                            policy_data=policy
                        ))
    
    def _check_any_any_rules(self):
        """Check for any-to-any firewall rules"""
        print("[*] Checking for any-to-any rules...")
        
        for policy in self.config.firewall_policies:
            policy_id = policy.get('id', 'unknown')
            srcaddr = policy.get('srcaddr', '').lower()
            dstaddr = policy.get('dstaddr', '').lower()
            service = policy.get('service', '').lower()
            action = policy.get('action', '')
            
            if action != 'accept':
                continue
            
            # Check for any-to-any with any service
            is_any_src = srcaddr in ['all', 'any']
            is_any_dst = dstaddr in ['all', 'any']
            is_any_svc = service in ['all', 'any']
            
            if is_any_src and is_any_dst and is_any_svc:
                self.findings.append(Finding(
                    severity=Severity.CRITICAL,
                    category="Firewall Policy",
                    title=f"Any-to-Any Rule with Any Service",
                    description=f"Policy allows all sources to reach all destinations on all ports/services",
                    location=f"config firewall policy -> edit {policy_id}",
                    cis_reference="CIS FortiOS Benchmark 2.1.2",
                    recommendation="Implement principle of least privilege: specify exact sources, destinations, and services",
                    policy_id=policy_id,
                    policy_data=policy
                ))
            elif is_any_src and is_any_dst:
                self.findings.append(Finding(
                    severity=Severity.HIGH,
                    category="Firewall Policy",
                    title=f"Any-to-Any Rule",
                    description=f"Policy allows all sources to reach all destinations (service: {service})",
                    location=f"config firewall policy -> edit {policy_id}",
                    cis_reference="CIS FortiOS Benchmark 2.1.2",
                    recommendation="Restrict rule to specific source and destination addresses",
                    policy_id=policy_id,
                    policy_data=policy
                ))
    
    def _check_any_port_to_host(self):
        """Check for rules allowing any port/service to specific hosts"""
        print("[*] Checking for any-port-to-host rules...")
        
        for policy in self.config.firewall_policies:
            policy_id = policy.get('id', 'unknown')
            service = policy.get('service', '').lower()
            dstaddr = policy.get('dstaddr', '').lower()
            action = policy.get('action', '')
            
            if action != 'accept':
                continue
            
            # Check if all services allowed to specific destination
            if service in ['all', 'any'] and dstaddr not in ['all', 'any']:
                self.findings.append(Finding(
                    severity=Severity.MEDIUM,
                    category="Firewall Policy",
                    title=f"All Services Allowed to Host",
                    description=f"Policy allows all ports/services to destination {dstaddr}",
                    location=f"config firewall policy -> edit {policy_id}",
                    cis_reference="CIS FortiOS Benchmark 2.1.3",
                    recommendation="Restrict to only required services for the destination host",
                    policy_id=policy_id,
                    policy_data=policy
                ))
    
    def _check_subnet_rules(self):
        """Check for overly broad subnet rules"""
        print("[*] Checking for overly broad subnet rules...")
        
        for policy in self.config.firewall_policies:
            policy_id = policy.get('id', 'unknown')
            srcaddr = policy.get('srcaddr', '')
            dstaddr = policy.get('dstaddr', '')
            action = policy.get('action', '')
            
            if action != 'accept':
                continue
            
            # Check for very large subnets (e.g., /8, /16)
            large_subnets = re.findall(r'(\d+\.\d+\.\d+\.\d+)/([0-9]+)', srcaddr + ' ' + dstaddr)
            
            for subnet, mask in large_subnets:
                mask_int = int(mask)
                if mask_int <= 16:
                    self.findings.append(Finding(
                        severity=Severity.MEDIUM,
                        category="Firewall Policy",
                        title=f"Very Large Subnet (/{mask})",
                        description=f"Policy includes very large subnet {subnet}/{mask} covering {2**(32-mask_int)} addresses",
                        location=f"config firewall policy -> edit {policy_id}",
                        cis_reference="CIS FortiOS Benchmark 2.1.4",
                        recommendation="Use more specific subnets to reduce attack surface",
                        policy_id=policy_id,
                        policy_data=policy
                    ))
    
    def _check_weak_firewall_configs(self):
        """Check for other weak firewall configurations"""
        print("[*] Checking for weak firewall configurations...")
        
        for policy in self.config.firewall_policies:
            policy_id = policy.get('id', 'unknown')
            action = policy.get('action', '')
            logtraffic = policy.get('logtraffic', '').lower()
            nat = policy.get('nat', '').lower()
            
            # Check if logging is disabled
            if action == 'accept' and logtraffic not in ['all', 'utm']:
                self.findings.append(Finding(
                    severity=Severity.MEDIUM,
                    category="Firewall Policy",
                    title=f"Logging Disabled",
                    description=f"Policy does not log traffic, reducing visibility",
                    location=f"config firewall policy -> edit {policy_id}",
                    cis_reference="CIS FortiOS Benchmark 2.2.1",
                    recommendation="Enable logging with 'set logtraffic all' for security monitoring",
                    policy_id=policy_id,
                    policy_data=policy
                ))
            
            # Check for policies without UTM/inspection
            av_profile = policy.get('av-profile', '')
            ips_sensor = policy.get('ips-sensor', '')
            webfilter = policy.get('webfilter-profile', '')
            
            if action == 'accept' and not any([av_profile, ips_sensor, webfilter]):
                self.findings.append(Finding(
                    severity=Severity.LOW,
                    category="Firewall Policy",
                    title=f"No Security Profiles (UTM)",
                    description=f"Policy has no UTM security profiles (AV, IPS, Web Filter)",
                    location=f"config firewall policy -> edit {policy_id}",
                    cis_reference="CIS FortiOS Benchmark 2.3.1",
                    recommendation="Apply appropriate security profiles for traffic inspection",
                    policy_id=policy_id,
                    policy_data=policy
                ))
    
    def _check_weak_protocols(self):
        """Check for weak or deprecated protocols"""
        print("[*] Checking for weak protocols...")
        
        # Check system-level protocol settings
        for setting_key, setting_value in self.config.system_settings.items():
            value_lower = str(setting_value).lower()
            
            for weak_proto in self.WEAK_PROTOCOLS:
                if weak_proto in value_lower:
                    self.findings.append(Finding(
                        severity=Severity.HIGH,
                        category="System Configuration",
                        title=f"Weak Protocol Enabled: {weak_proto.upper()}",
                        description=f"System setting '{setting_key}' uses weak protocol {weak_proto.upper()}",
                        location="config system global",
                        cis_reference="CIS FortiOS Benchmark 1.2.1",
                        recommendation=f"Disable {weak_proto.upper()} and use TLS 1.2 or higher"
                    ))
        
        # Check SSL/TLS settings in VPN
        for key, value in self.config.vpn_settings.get('ssl_settings', {}).items():
            value_lower = str(value).lower()
            
            for weak_proto in self.WEAK_PROTOCOLS:
                if weak_proto in value_lower:
                    self.findings.append(Finding(
                        severity=Severity.HIGH,
                        category="VPN Configuration",
                        title=f"Weak SSL/TLS Protocol in VPN: {weak_proto.upper()}",
                        description=f"SSL VPN setting '{key}' uses weak protocol {weak_proto.upper()}",
                        location="config vpn ssl settings",
                        cis_reference="CIS FortiOS Benchmark 3.1.1",
                        recommendation="Configure SSL VPN to use TLS 1.2 or TLS 1.3 only"
                    ))
    
    def _check_weak_ciphers(self):
        """Check for weak cryptographic ciphers"""
        print("[*] Checking for weak ciphers...")
        
        # Check IPsec Phase 1
        for phase1 in self.config.vpn_settings.get('ipsec_phase1', []):
            phase1_id = phase1.get('id', 'unknown')
            
            # Check encryption algorithm
            encryption = phase1.get('proposal', '').lower()
            for weak_cipher in self.WEAK_CIPHERS:
                if weak_cipher in encryption:
                    finding = Finding(
                        severity=Severity.HIGH,
                        category="VPN Configuration",
                        title="Weak Cipher in IPsec Phase 1",
                        description=f"IPsec Phase 1 '{phase1_id}' uses weak cipher containing {weak_cipher.upper()}",
                        location=f"config vpn ipsec phase1-interface -> edit {phase1_id}",
                        cis_reference="CIS FortiOS Benchmark 3.2.1",
                        recommendation="Use strong ciphers like AES-256-GCM or AES-128-GCM"
                    )
                    finding.vpn_id = phase1_id
                    finding.vpn_type = "phase1"
                    self.findings.append(finding)
            
            # Check authentication algorithm
            authmethod = phase1.get('authmethod', '').lower()
            if 'psk' in authmethod:
                finding = Finding(
                    severity=Severity.MEDIUM,
                    category="VPN Configuration",
                    title="PSK Authentication in IPsec Phase 1",
                    description=f"IPsec Phase 1 '{phase1_id}' uses PSK authentication instead of certificates",
                    location=f"config vpn ipsec phase1-interface -> edit {phase1_id}",
                    cis_reference="CIS FortiOS Benchmark 3.2.2",
                    recommendation="Use certificate-based authentication (RSA-signature) for better security"
                )
                finding.vpn_id = phase1_id
                finding.vpn_type = "phase1"
                self.findings.append(finding)
            
            # Check IKE version
            ike_version = phase1.get('ike-version', '1')
            if ike_version in self.WEAK_IKE_VERSIONS:
                finding = Finding(
                    severity=Severity.MEDIUM,
                    category="VPN Configuration",
                    title="IKEv1 Used in Phase 1",
                    description=f"IPsec Phase 1 '{phase1_id}' uses IKEv1 which is less secure than IKEv2",
                    location=f"config vpn ipsec phase1-interface -> edit {phase1_id}",
                    cis_reference="CIS FortiOS Benchmark 3.2.3",
                    recommendation="Upgrade to IKEv2 for improved security and performance"
                )
                finding.vpn_id = phase1_id
                finding.vpn_type = "phase1"
                self.findings.append(finding)
        
        # Check IPsec Phase 2
        for phase2 in self.config.vpn_settings.get('ipsec_phase2', []):
            phase2_id = phase2.get('id', 'unknown')
            
            # Check PFS group
            pfs = phase2.get('pfs', '').lower()
            if pfs in ['disable', 'group1', 'group2']:
                finding = Finding(
                    severity=Severity.MEDIUM,
                    category="VPN Configuration",
                    title="Weak PFS in IPsec Phase 2",
                    description=f"IPsec Phase 2 '{phase2_id}' has weak or disabled Perfect Forward Secrecy",
                    location=f"config vpn ipsec phase2-interface -> edit {phase2_id}",
                    cis_reference="CIS FortiOS Benchmark 3.2.4",
                    recommendation="Enable PFS with group 14 (2048-bit) or higher"
                )
                finding.vpn_id = phase2_id
                finding.vpn_type = "phase2"
                self.findings.append(finding)
            
            # Check encryption
            encryption = phase2.get('proposal', '').lower()
            for weak_cipher in self.WEAK_CIPHERS:
                if weak_cipher in encryption:
                    finding = Finding(
                        severity=Severity.HIGH,
                        category="VPN Configuration",
                        title="Weak Cipher in IPsec Phase 2",
                        description=f"IPsec Phase 2 '{phase2_id}' uses weak cipher containing {weak_cipher.upper()}",
                        location=f"config vpn ipsec phase2-interface -> edit {phase2_id}",
                        cis_reference="CIS FortiOS Benchmark 3.2.1",
                        recommendation="Use strong ciphers like AES-256-GCM or AES-128-GCM"
                    )
                    finding.vpn_id = phase2_id
                    finding.vpn_type = "phase2"
                    self.findings.append(finding)
    
    def _check_weak_vpn_settings(self):
        """Check for other weak VPN settings"""
        print("[*] Checking for weak VPN settings...")
        
        ssl_settings = self.config.vpn_settings.get('ssl_settings', {})
        
        # Check if SSL VPN is exposed to internet
        source_interface = ssl_settings.get('source-interface', '')
        if not source_interface or 'wan' in source_interface.lower():
            self.findings.append(Finding(
                severity=Severity.MEDIUM,
                category="VPN Configuration",
                title="SSL VPN Exposed to Internet",
                description="SSL VPN appears to be accessible from the internet without IP restrictions",
                location="config vpn ssl settings",
                cis_reference="CIS FortiOS Benchmark 3.3.1",
                recommendation="Restrict SSL VPN access to specific trusted IP ranges using source-address"
            ))
        
        # Check SSL VPN authentication timeout
        auth_timeout = ssl_settings.get('auth-timeout', '0')
        try:
            timeout_val = int(auth_timeout)
            if timeout_val == 0 or timeout_val > 480:  # 8 hours
                self.findings.append(Finding(
                    severity=Severity.MEDIUM,
                    category="VPN Configuration",
                    title="SSL VPN Session Timeout Too Long",
                    description=f"SSL VPN authentication timeout is {auth_timeout} seconds (should be <= 480)",
                    location="config vpn ssl settings",
                    cis_reference="CIS FortiOS Benchmark 3.3.2",
                    recommendation="Set authentication timeout to 480 seconds (8 hours) or less"
                ))
        except ValueError:
            pass
    
    def _check_admin_usernames(self):
        """Check for insecure admin usernames"""
        print("[*] Checking for insecure admin usernames...")
        
        insecure_names = ['admin', 'administrator', 'root', 'user', 'test', 'guest']
        
        for user in self.config.admin_users:
            username = user.get('id', '').lower()
            
            if username in insecure_names:
                self.findings.append(Finding(
                    severity=Severity.MEDIUM,
                    category="Authentication",
                    title=f"Default/Insecure Admin Username: {username}",
                    description=f"Admin user '{username}' uses a predictable/default name",
                    location=f"config system admin -> edit {username}",
                    cis_reference="CIS FortiOS Benchmark 1.3.1",
                    recommendation="Rename default admin accounts to non-obvious usernames"
                ))
            
            # Check if admin user has wildcard access
            accprofile = user.get('accprofile', '')
            if accprofile == 'super_admin':
                trusthost = user.get('trusthost1', '')
                if not trusthost or trusthost == '0.0.0.0/0' or trusthost == '0.0.0.0 0.0.0.0':
                    self.findings.append(Finding(
                        severity=Severity.HIGH,
                        category="Authentication",
                        title=f"Super Admin Without Trusted Host Restriction: {username}",
                        description=f"Super admin user '{username}' has no trusted host restrictions",
                        location=f"config system admin -> edit {username}",
                        cis_reference="CIS FortiOS Benchmark 1.3.2",
                        recommendation="Configure trusted hosts to restrict admin access to specific IP addresses"
                    ))
            
            # Check for users with 'admin' in the name
            if 'admin' in username and username not in ['admin']:
                self.findings.append(Finding(
                    severity=Severity.LOW,
                    category="Authentication",
                    title=f"Username Contains 'admin': {username}",
                    description=f"User '{username}' contains 'admin' in the name, making it a target",
                    location=f"config system admin -> edit {username}",
                    cis_reference="CIS FortiOS Benchmark 1.3.1",
                    recommendation="Use usernames that don't indicate administrative privileges"
                ))
    
    def _check_insecure_timeouts(self):
        """Check for insecure timeout configurations"""
        print("[*] Checking for insecure timeout settings...")
        
        # Check admin timeout
        admin_timeout = self.config.system_settings.get('admin-timeout', '0')
        try:
            timeout_val = int(admin_timeout)
            if timeout_val == 0 or timeout_val > 15:  # More than 15 minutes
                self.findings.append(Finding(
                    severity=Severity.MEDIUM,
                    category="System Configuration",
                    title="Admin Console Timeout Too Long",
                    description=f"Admin timeout is set to {admin_timeout} minutes (should be <= 15)",
                    location="config system global",
                    cis_reference="CIS FortiOS Benchmark 1.4.1",
                    recommendation="Set admin timeout to 15 minutes or less: 'set admin-timeout 15'"
                ))
        except ValueError:
            pass
        
        # Check idle timeout
        idle_timeout = self.config.system_settings.get('admin-idle-timeout', '0')
        try:
            timeout_val = int(idle_timeout)
            if timeout_val == 0 or timeout_val > 900:  # More than 15 minutes (in seconds)
                self.findings.append(Finding(
                    severity=Severity.MEDIUM,
                    category="System Configuration",
                    title="Admin Idle Timeout Too Long",
                    description=f"Admin idle timeout is {idle_timeout} seconds (should be <= 900)",
                    location="config system global",
                    cis_reference="CIS FortiOS Benchmark 1.4.2",
                    recommendation="Set idle timeout to 900 seconds or less"
                ))
        except ValueError:
            pass
        
        # Check SSH timeout
        ssh_timeout = self.config.system_settings.get('ssh-timeout', '0')
        try:
            timeout_val = int(ssh_timeout)
            if timeout_val == 0 or timeout_val > 600:  # More than 10 minutes
                self.findings.append(Finding(
                    severity=Severity.LOW,
                    category="System Configuration",
                    title="SSH Timeout Too Long",
                    description=f"SSH timeout is {ssh_timeout} seconds (should be <= 600)",
                    location="config system global",
                    cis_reference="CIS FortiOS Benchmark 1.4.3",
                    recommendation="Set SSH timeout to 600 seconds or less"
                ))
        except ValueError:
            pass
    
    def _check_unencrypted_services(self):
        """Check for unencrypted service configurations"""
        print("[*] Checking for unencrypted services...")
        
        # Check if Telnet is enabled
        admin_telnet = self.config.system_settings.get('admin-telnet', 'disable')
        if admin_telnet.lower() == 'enable':
            self.findings.append(Finding(
                severity=Severity.CRITICAL,
                category="System Configuration",
                title="Telnet Admin Access Enabled",
                description="Admin access via Telnet is enabled (transmits credentials in cleartext)",
                location="config system global",
                cis_reference="CIS FortiOS Benchmark 1.5.1",
                recommendation="Disable Telnet and use SSH only: 'set admin-telnet disable'"
            ))
        
        # Check interfaces for unencrypted management protocols
        for interface in self.config.interfaces:
            iface_name = interface.get('id', 'unknown')
            
            # Check for HTTP management access
            allowaccess = interface.get('allowaccess', '').lower()
            if 'http' in allowaccess and 'https' not in allowaccess:
                self.findings.append(Finding(
                    severity=Severity.HIGH,
                    category="Interface Configuration",
                    title=f"HTTP Management Access on Interface {iface_name}",
                    description=f"Interface '{iface_name}' allows HTTP management access (unencrypted)",
                    location=f"config system interface -> edit {iface_name}",
                    cis_reference="CIS FortiOS Benchmark 1.5.2",
                    recommendation="Remove HTTP from allowaccess and use HTTPS only"
                ))
            
            # Check for Telnet access
            if 'telnet' in allowaccess:
                self.findings.append(Finding(
                    severity=Severity.CRITICAL,
                    category="Interface Configuration",
                    title=f"Telnet Access on Interface {iface_name}",
                    description=f"Interface '{iface_name}' allows Telnet access (unencrypted)",
                    location=f"config system interface -> edit {iface_name}",
                    cis_reference="CIS FortiOS Benchmark 1.5.1",
                    recommendation="Remove telnet from allowaccess and use SSH only"
                ))
            
            # Check for FTP access
            if 'ftp' in allowaccess:
                self.findings.append(Finding(
                    severity=Severity.HIGH,
                    category="Interface Configuration",
                    title=f"FTP Access on Interface {iface_name}",
                    description=f"Interface '{iface_name}' allows FTP access (unencrypted)",
                    location=f"config system interface -> edit {iface_name}",
                    cis_reference="CIS FortiOS Benchmark 1.5.3",
                    recommendation="Remove FTP from allowaccess and use SFTP/SCP instead"
                ))
        
        # Check for SNMP v1/v2c
        in_snmp_config = False
        snmp_version = None
        
        for line in self.config.raw_config.split('\n'):
            stripped = line.strip()
            
            if 'config system snmp' in stripped:
                in_snmp_config = True
                continue
            
            if in_snmp_config:
                if stripped == 'end':
                    break
                
                if 'set status enable' in stripped:
                    snmp_version = 'enabled'
                
                if 'config system snmp community' in stripped:
                    self.findings.append(Finding(
                        severity=Severity.MEDIUM,
                        category="System Configuration",
                        title="SNMPv1/v2c Community Strings Configured",
                        description="SNMP community strings (v1/v2c) transmit data without encryption",
                        location="config system snmp",
                        cis_reference="CIS FortiOS Benchmark 1.5.4",
                        recommendation="Use SNMPv3 with authentication and encryption"
                    ))
    
    def _check_logon_banner(self):
        """Check for logon banner configuration"""
        print("[*] Checking for logon banner...")
        
        # Check for pre-login or post-login banner
        has_pre_banner = 'set pre-login-banner' in self.config.raw_config
        has_post_banner = 'set post-login-banner' in self.config.raw_config
        
        if not has_pre_banner and not has_post_banner:
            self.findings.append(Finding(
                severity=Severity.LOW,
                category="System Configuration",
                title="No Logon Banner Configured",
                description="No pre-login or post-login banner is configured. Banners are important for legal notices and acceptable use policies",
                location="config system global",
                cis_reference="CIS FortiOS Benchmark 1.3.1",
                recommendation="Configure logon banner: 'set pre-login-banner enable' and set appropriate banner text"
            ))
    
    def _check_logging_configuration(self):
        """Check for logging configuration (FortiLog/Syslog)"""
        print("[*] Checking logging configuration...")
        
        # Check for syslog configuration
        has_syslog = 'config log syslogd setting' in self.config.raw_config or \
                     'config log syslogd' in self.config.raw_config
        
        # Check for FortiAnalyzer configuration
        has_fortianalyzer = 'config log fortianalyzer setting' in self.config.raw_config or \
                           'config log fortianalyzer' in self.config.raw_config
        
        # Check if logging is enabled
        syslog_enabled = False
        fortianalyzer_enabled = False
        
        if has_syslog:
            # Check if status is enable
            syslog_enabled = 'status enable' in self.config.raw_config or \
                           'set status enable' in self.config.raw_config
        
        if has_fortianalyzer:
            fortianalyzer_enabled = 'status enable' in self.config.raw_config
        
        if not syslog_enabled and not fortianalyzer_enabled:
            self.findings.append(Finding(
                severity=Severity.HIGH,
                category="Logging Configuration",
                title="Remote Logging Not Enabled",
                description="Neither syslog nor FortiAnalyzer remote logging is configured or enabled. This reduces audit trail and security monitoring capabilities",
                location="config log syslogd setting / config log fortianalyzer setting",
                cis_reference="CIS FortiOS Benchmark 5.1.1",
                recommendation="Enable remote logging: Configure 'config log syslogd setting' or 'config log fortianalyzer setting' with 'set status enable'"
            ))
    
    def _check_time_sync(self):
        """Check for NTP time synchronization"""
        print("[*] Checking time synchronization...")
        
        # Check for NTP configuration
        has_ntp = 'config system ntp' in self.config.raw_config
        ntp_enabled = self.config.system_settings.get('ntp', '').lower() == 'enable' or \
                     'set type fortiguard' in self.config.raw_config or \
                     'set ntpsync enable' in self.config.raw_config
        
        if not has_ntp or not ntp_enabled:
            self.findings.append(Finding(
                severity=Severity.MEDIUM,
                category="System Configuration",
                title="NTP Time Synchronization Not Configured",
                description="NTP is not configured or enabled. Accurate time synchronization is critical for logging, certificates, and authentication",
                location="config system ntp",
                cis_reference="CIS FortiOS Benchmark 1.4.1",
                recommendation="Configure NTP: 'config system ntp' -> 'set ntpsync enable' and configure NTP servers"
            ))
    
    def _check_icmp_redirects(self):
        """Check for ICMP redirect settings"""
        print("[*] Checking ICMP redirect settings...")
        
        # Check if ICMP redirects are enabled (they should be disabled)
        send_icmp_redirect = self.config.system_settings.get('send-pmtu-icmp', 'enable')
        accept_icmp_redirect = self.config.system_settings.get('icmp-accept-redirect', 'enable')
        
        if send_icmp_redirect.lower() == 'enable':
            self.findings.append(Finding(
                severity=Severity.MEDIUM,
                category="Network Security",
                title="ICMP Redirects Enabled (Send)",
                description="Sending ICMP redirects is enabled. ICMP redirects can be used for man-in-the-middle attacks",
                location="config system global",
                cis_reference="CIS FortiOS Benchmark 2.2.1",
                recommendation="Disable ICMP redirect sending: 'set send-pmtu-icmp disable'"
            ))
        
        # Check on interfaces
        for interface in self.config.interfaces:
            iface_name = interface.get('id', 'unknown')
            # Check if interface has ICMP redirect enabled
            if interface.get('icmp-redirect', 'enable').lower() == 'enable':
                finding = Finding(
                    severity=Severity.MEDIUM,
                    category="Network Security",
                    title="ICMP Redirects Enabled on Interface",
                    description=f"Interface '{iface_name}' has ICMP redirects enabled, which can be exploited for routing attacks",
                    location=f"config system interface -> edit {iface_name}",
                    cis_reference="CIS FortiOS Benchmark 2.2.2",
                    recommendation="Disable ICMP redirects: 'set icmp-redirect disable'"
                )
                finding.interface_id = iface_name
                self.findings.append(finding)
    
    def _check_snmp_security(self):
        """Check SNMP community string security"""
        print("[*] Checking SNMP security...")
        
        # Parse SNMP community strings
        in_snmp_community = False
        current_community = {}
        weak_communities = ['public', 'private', 'community', 'snmp']
        
        for line in self.config.raw_config.split('\n'):
            stripped = line.strip()
            
            if 'config system snmp community' in stripped:
                in_snmp_community = True
                continue
            
            if in_snmp_community:
                if stripped.startswith('edit '):
                    if current_community:
                        # Check previous community
                        community_name = current_community.get('name', '').lower()
                        if community_name in weak_communities:
                            self.findings.append(Finding(
                                severity=Severity.HIGH,
                                category="SNMP Security",
                                title=f"Weak SNMP Community String: {community_name}",
                                description=f"SNMP community string '{community_name}' is a common/weak value that can be easily guessed",
                                location=f"config system snmp community -> edit {current_community.get('id', 'unknown')}",
                                cis_reference="CIS FortiOS Benchmark 1.7.1",
                                recommendation="Use strong, unique SNMP community strings. Consider migrating to SNMPv3 with authentication and encryption"
                            ))
                    
                    # Start new community
                    match = re.search(r'edit\s+["]?(\d+)["]?', stripped)
                    if match:
                        current_community = {'id': match.group(1), 'name': ''}
                
                elif stripped.startswith('set name '):
                    match = re.search(r'set name\s+["]?([^"]+)["]?', stripped)
                    if match:
                        current_community['name'] = match.group(1)
                
                elif 'end' in stripped and 'next' not in stripped:
                    # Check last community
                    if current_community:
                        community_name = current_community.get('name', '').lower()
                        if community_name in weak_communities:
                            self.findings.append(Finding(
                                severity=Severity.HIGH,
                                category="SNMP Security",
                                title=f"Weak SNMP Community String: {community_name}",
                                description=f"SNMP community string '{community_name}' is a common/weak value that can be easily guessed",
                                location=f"config system snmp community -> edit {current_community.get('id', 'unknown')}",
                                cis_reference="CIS FortiOS Benchmark 1.7.1",
                                recommendation="Use strong, unique SNMP community strings. Consider migrating to SNMPv3 with authentication and encryption"
                            ))
                    break
    
    def _check_bgp_security(self):
        """Check BGP configuration security"""
        print("[*] Checking BGP security...")
        
        # Check for BGP configuration
        if 'config router bgp' not in self.config.raw_config:
            return  # No BGP configured, skip
        
        # Check for BGP flap dampening
        has_dampening = 'dampening' in self.config.raw_config and \
                       'set dampening enable' in self.config.raw_config
        
        if not has_dampening:
            self.findings.append(Finding(
                severity=Severity.MEDIUM,
                category="BGP Configuration",
                title="BGP Flap Dampening Not Enabled",
                description="BGP route flap dampening is not configured. This can lead to routing instability and DoS conditions",
                location="config router bgp",
                cis_reference="CIS FortiOS Benchmark 4.2.1",
                recommendation="Enable BGP dampening: 'config router bgp' -> 'set dampening enable'"
            ))
        
        # Check for BGP neighbor authentication
        in_bgp_neighbor = False
        current_neighbor = {}
        
        for line in self.config.raw_config.split('\n'):
            stripped = line.strip()
            
            if 'config neighbor' in stripped and 'config router bgp' in self.config.raw_config[:self.config.raw_config.find(stripped)]:
                in_bgp_neighbor = True
                continue
            
            if in_bgp_neighbor:
                if stripped.startswith('edit '):
                    if current_neighbor and 'ip' in current_neighbor:
                        # Check if previous neighbor has password
                        if not current_neighbor.get('has_password', False):
                            finding = Finding(
                                severity=Severity.HIGH,
                                category="BGP Configuration",
                                title="BGP Neighbor Without Authentication",
                                description=f"BGP neighbor '{current_neighbor.get('ip', 'unknown')}' does not have MD5 authentication configured",
                                location=f"config router bgp -> config neighbor -> edit {current_neighbor.get('ip', 'unknown')}",
                                cis_reference="CIS FortiOS Benchmark 4.2.2",
                                recommendation="Configure BGP neighbor password: 'set password <strong-password>' for authentication"
                            )
                            finding.neighbor_ip = current_neighbor.get('ip', 'unknown')
                            self.findings.append(finding)
                    
                    # Start new neighbor
                    match = re.search(r'edit\s+["]?([0-9.]+)["]?', stripped)
                    if match:
                        current_neighbor = {'ip': match.group(1), 'has_password': False}
                
                elif 'set password' in stripped:
                    current_neighbor['has_password'] = True
                
                elif 'end' in stripped and in_bgp_neighbor:
                    # Check last neighbor
                    if current_neighbor and 'ip' in current_neighbor:
                        if not current_neighbor.get('has_password', False):
                            finding = Finding(
                                severity=Severity.HIGH,
                                category="BGP Configuration",
                                title="BGP Neighbor Without Authentication",
                                description=f"BGP neighbor '{current_neighbor.get('ip', 'unknown')}' does not have MD5 authentication configured",
                                location=f"config router bgp -> config neighbor -> edit {current_neighbor.get('ip', 'unknown')}",
                                cis_reference="CIS FortiOS Benchmark 4.2.2",
                                recommendation="Configure BGP neighbor password: 'set password <strong-password>' for authentication"
                            )
                            finding.neighbor_ip = current_neighbor.get('ip', 'unknown')
                            self.findings.append(finding)
                    in_bgp_neighbor = False
                    current_neighbor = {}
    
    def _check_routing_misconfigurations(self):
        """Check for routing misconfigurations"""
        print("[*] Checking for routing misconfigurations...")
        
        # Check for default routes pointing to untrusted networks
        for route in self.config.routing_config.get('static_routes', []):
            route_id = route.get('id', 'unknown')
            dst = route.get('dst', '')
            gateway = route.get('gateway', '')
            device = route.get('device', '')
            
            # Check for overly permissive default route
            if dst == '0.0.0.0/0' or dst == '0.0.0.0 0.0.0.0':
                finding = Finding(
                    severity=Severity.INFO,
                    category="Routing Configuration",
                    title="Default Route Configured",
                    description=f"Default route {route_id} points to {gateway} via {device}",
                    location=f"config router static -> edit {route_id}",
                    cis_reference="CIS FortiOS Benchmark 4.1.1",
                    recommendation="Ensure default route points to trusted gateway and interface"
                )
                finding.route_id = route_id
                finding.route_data = {'gateway': gateway, 'device': device}
                self.findings.append(finding)
            
            # Check for routes without specific metrics
            priority = route.get('priority', '')
            if not priority:
                finding = Finding(
                    severity=Severity.LOW,
                    category="Routing Configuration",
                    title="No Priority Set for Static Route",
                    description=f"Static route {route_id} has no priority configured",
                    location=f"config router static -> edit {route_id}",
                    recommendation="Set explicit priority to control route selection"
                )
                finding.route_id = route_id
                self.findings.append(finding)
    
    def _check_additional_firewall_issues(self):
        """Check for additional firewall-related security issues"""
        print("[*] Checking for additional firewall issues...")
        
        # Check if anti-replay is disabled
        anti_replay = self.config.system_settings.get('anti-replay', 'enable')
        if anti_replay.lower() == 'disable':
            self.findings.append(Finding(
                severity=Severity.HIGH,
                category="System Configuration",
                title="Anti-Replay Protection Disabled",
                description="IPsec anti-replay protection is disabled, vulnerable to replay attacks",
                location="config system global",
                cis_reference="CIS FortiOS Benchmark 3.4.1",
                recommendation="Enable anti-replay: 'set anti-replay enable'"
            ))
        
        # Check if GUI is exposed on WAN
        admin_sport = self.config.system_settings.get('admin-sport', '443')
        
        for interface in self.config.interfaces:
            iface_name = interface.get('id', 'unknown')
            allowaccess = interface.get('allowaccess', '').lower()
            
            # Check if this is a WAN interface (common naming patterns)
            is_wan = any(x in iface_name.lower() for x in ['wan', 'external', 'internet', 'outside'])
            
            if is_wan and any(x in allowaccess for x in ['http', 'https', 'ssh']):
                self.findings.append(Finding(
                    severity=Severity.CRITICAL,
                    category="Interface Configuration",
                    title=f"Management Access on WAN Interface: {iface_name}",
                    description=f"WAN interface '{iface_name}' has management access enabled: {allowaccess}",
                    location=f"config system interface -> edit {iface_name}",
                    cis_reference="CIS FortiOS Benchmark 1.1.2",
                    recommendation="Remove all management protocols from WAN interface allowaccess"
                ))
        
        # Check for missing security features
        if 'ips' not in self.config.raw_config.lower() and 'intrusion' not in self.config.raw_config.lower():
            self.findings.append(Finding(
                severity=Severity.MEDIUM,
                category="Security Features",
                title="IPS Not Configured",
                description="No Intrusion Prevention System (IPS) configuration found",
                location="N/A",
                cis_reference="CIS FortiOS Benchmark 2.4.1",
                recommendation="Configure and enable IPS sensors for traffic inspection"
            ))
        
        # Check for certificate validation
        cert_validation = self.config.system_settings.get('check-protocol-header', 'enable')
        if cert_validation.lower() == 'disable':
            self.findings.append(Finding(
                severity=Severity.MEDIUM,
                category="System Configuration",
                title="Protocol Header Checking Disabled",
                description="Protocol header checking is disabled",
                location="config system global",
                recommendation="Enable protocol header checking for better security"
            ))
        
        # Check for password policy
        if 'config system password-policy' not in self.config.raw_config:
            self.findings.append(Finding(
                severity=Severity.MEDIUM,
                category="Authentication",
                title="No Password Policy Configured",
                description="No password policy is configured for admin accounts",
                location="N/A",
                cis_reference="CIS FortiOS Benchmark 1.6.1",
                recommendation="Configure password policy with minimum length, complexity, and expiration"
            ))
    
    def _is_private_subnet(self, addr: str) -> bool:
        """Check if address is in private IP range"""
        private_patterns = [
            r'10\.\d+\.\d+\.\d+',
            r'172\.(1[6-9]|2[0-9]|3[0-1])\.\d+\.\d+',
            r'192\.168\.\d+\.\d+',
        ]
        
        for pattern in private_patterns:
            if re.search(pattern, addr):
                return True
        
        return False


class ReportGenerator:
    """Generate security assessment reports"""
    
    # ANSI color codes
    COLOR_RED = '\033[91m'
    COLOR_ORANGE = '\033[93m'
    COLOR_YELLOW = '\033[33m'
    COLOR_BLUE = '\033[94m'
    COLOR_GREEN = '\033[92m'
    COLOR_GREY = '\033[90m'
    COLOR_BOLD = '\033[1m'
    COLOR_RESET = '\033[0m'
    
    @staticmethod
    def _get_severity_color(severity: Severity) -> str:
        """Get color code for severity level"""
        if severity == Severity.CRITICAL:
            return ReportGenerator.COLOR_RED + ReportGenerator.COLOR_BOLD
        elif severity == Severity.HIGH:
            return ReportGenerator.COLOR_RED
        elif severity == Severity.MEDIUM:
            return ReportGenerator.COLOR_ORANGE
        elif severity == Severity.LOW:
            return ReportGenerator.COLOR_YELLOW
        else:  # INFO
            return ReportGenerator.COLOR_BLUE
    
    @staticmethod
    def _format_policy_table(policies: List[Dict[str, Any]]) -> str:
        """Format a mini table of affected policies"""
        if not policies:
            return ""
        
        # Headers
        headers = ['ID', 'Name', 'Src', 'Dst', 'Service', 'Action']
        
        # Calculate column widths
        col_widths = [len(h) for h in headers]
        for policy in policies:
            widths = [
                len(str(policy.get('id', 'N/A'))),
                len(str(policy.get('name', 'N/A'))[:30]),
                len(str(policy.get('srcaddr', 'N/A'))[:15]),
                len(str(policy.get('dstaddr', 'N/A'))[:15]),
                len(str(policy.get('service', 'N/A'))[:15]),
                len(str(policy.get('action', 'N/A')))
            ]
            for i, w in enumerate(widths):
                col_widths[i] = max(col_widths[i], w)
        
        # Add padding
        col_widths = [w + 2 for w in col_widths]
        
        # Build table
        table = "\n"
        table += ReportGenerator.COLOR_GREY
        
        # Header
        header_line = "  "
        separator = "  "
        for i, header in enumerate(headers):
            header_line += header.ljust(col_widths[i])
            separator += "-" * col_widths[i]
        
        table += header_line + "\n"
        table += separator + "\n"
        
        # Data rows
        for policy in policies:
            row = [
                str(policy.get('id', 'N/A')),
                str(policy.get('name', 'N/A'))[:30],
                str(policy.get('srcaddr', 'N/A'))[:15],
                str(policy.get('dstaddr', 'N/A'))[:15],
                str(policy.get('service', 'N/A'))[:15],
                str(policy.get('action', 'N/A'))
            ]
            
            row_line = "  "
            for i, cell in enumerate(row):
                row_line += cell.ljust(col_widths[i])
            table += row_line + "\n"
        
        table += ReportGenerator.COLOR_RESET
        
        return table
    
    @staticmethod
    def _format_vpn_table(vpn_items: List[tuple]) -> str:
        """Format a table of affected VPN tunnels"""
        if not vpn_items:
            return ""
        
        # Headers
        headers = ['Type', 'VPN Tunnel Name']
        
        # Calculate column widths
        col_widths = [len(h) for h in headers]
        for vpn_type, vpn_id in vpn_items:
            widths = [
                len(vpn_type),
                len(vpn_id)
            ]
            for i, w in enumerate(widths):
                col_widths[i] = max(col_widths[i], w)
        
        # Add padding
        col_widths = [w + 2 for w in col_widths]
        
        # Build table
        table = "\n"
        table += ReportGenerator.COLOR_GREY
        
        # Header
        header_line = "  "
        separator = "  "
        for i, header in enumerate(headers):
            header_line += header.ljust(col_widths[i])
            separator += "-" * col_widths[i]
        
        table += header_line + "\n"
        table += separator + "\n"
        
        # Data rows
        for vpn_type, vpn_id in vpn_items:
            row_line = "  "
            row_line += vpn_type.ljust(col_widths[0])
            row_line += vpn_id.ljust(col_widths[1])
            table += row_line + "\n"
        
        table += ReportGenerator.COLOR_RESET
        
        return table
    
    @staticmethod
    def _format_interface_table(interface_items: List[tuple]) -> str:
        """Format a table of affected interfaces"""
        if not interface_items:
            return ""
        
        # Headers
        headers = ['Interface Name']
        
        # Calculate column width
        col_width = len(headers[0])
        for (iface_name,) in interface_items:
            col_width = max(col_width, len(iface_name))
        
        # Add padding
        col_width += 2
        
        # Build table
        table = "\n"
        table += ReportGenerator.COLOR_GREY
        
        # Header
        header_line = "  "
        separator = "  "
        header_line += headers[0].ljust(col_width)
        separator += "-" * col_width
        
        table += header_line + "\n"
        table += separator + "\n"
        
        # Data rows
        for (iface_name,) in interface_items:
            row_line = "  "
            row_line += iface_name.ljust(col_width)
            table += row_line + "\n"
        
        table += ReportGenerator.COLOR_RESET
        
        return table
    
    @staticmethod
    def _format_route_table(route_items: List[tuple]) -> str:
        """Format a table of affected static routes"""
        if not route_items:
            return ""
        
        # Headers
        headers = ['Route ID', 'Gateway', 'Device']
        
        # Calculate column widths
        col_widths = [len(h) for h in headers]
        for route_id, gateway, device in route_items:
            col_widths[0] = max(col_widths[0], len(str(route_id)))
            col_widths[1] = max(col_widths[1], len(str(gateway)))
            col_widths[2] = max(col_widths[2], len(str(device)))
        
        # Add padding
        col_widths = [w + 2 for w in col_widths]
        
        # Build table
        table = "\n"
        table += ReportGenerator.COLOR_GREY
        
        # Header
        header_line = "  "
        separator = "  "
        for i, header in enumerate(headers):
            header_line += header.ljust(col_widths[i])
            separator += "-" * col_widths[i]
        
        table += header_line + "\n"
        table += separator + "\n"
        
        # Data rows
        for route_id, gateway, device in route_items:
            row_line = "  "
            row_line += str(route_id).ljust(col_widths[0])
            row_line += str(gateway).ljust(col_widths[1])
            row_line += str(device).ljust(col_widths[2])
            table += row_line + "\n"
        
        table += ReportGenerator.COLOR_RESET
        
        return table
    
    @staticmethod
    def _format_bgp_neighbor_table(neighbor_items: List[tuple]) -> str:
        """Format a table of affected BGP neighbors"""
        if not neighbor_items:
            return ""
        
        # Headers
        headers = ['BGP Neighbor IP']
        
        # Calculate column width
        col_width = len(headers[0])
        for (neighbor_ip,) in neighbor_items:
            col_width = max(col_width, len(neighbor_ip))
        
        # Add padding
        col_width += 2
        
        # Build table
        table = "\n"
        table += ReportGenerator.COLOR_GREY
        
        # Header
        header_line = "  "
        separator = "  "
        header_line += headers[0].ljust(col_width)
        separator += "-" * col_width
        
        table += header_line + "\n"
        table += separator + "\n"
        
        # Data rows
        for (neighbor_ip,) in neighbor_items:
            row_line = "  "
            row_line += neighbor_ip.ljust(col_width)
            table += row_line + "\n"
        
        table += ReportGenerator.COLOR_RESET
        
        return table
    
    @staticmethod
    def generate_console_report(findings: List[Finding]) -> str:
        """Generate a console-friendly report with colors and grouped issues"""
        if not findings:
            return f"\n{ReportGenerator.COLOR_GREEN}[+] No security issues found!{ReportGenerator.COLOR_RESET}\n"
        
        # Group findings by title (all categories, not just firewall)
        findings_by_title: Dict[str, List[Finding]] = {}
        for finding in findings:
            # Group by exact title - all findings with same title go together
            if finding.title not in findings_by_title:
                findings_by_title[finding.title] = []
            findings_by_title[finding.title].append(finding)
        
        # Group by severity
        findings_by_severity = {
            Severity.CRITICAL: [],
            Severity.HIGH: [],
            Severity.MEDIUM: [],
            Severity.LOW: [],
            Severity.INFO: []
        }
        
        severity_order = {
            Severity.CRITICAL: 5,
            Severity.HIGH: 4,
            Severity.MEDIUM: 3,
            Severity.LOW: 2,
            Severity.INFO: 1
        }
        
        for title, finding_list in findings_by_title.items():
            # Use highest severity in the group
            max_severity = max(finding_list, key=lambda f: severity_order[f.severity]).severity
            findings_by_severity[max_severity].append((title, finding_list))
        
        report = "\n" + ReportGenerator.COLOR_BOLD + "="*80 + "\n"
        report += " "*20 + "FortiOS Security Assessment Report\n"
        report += "="*80 + ReportGenerator.COLOR_RESET + "\n\n"
        
        # Summary with colors
        total_issues = len(findings)
        critical_count = len([f for f in findings if f.severity == Severity.CRITICAL])
        high_count = len([f for f in findings if f.severity == Severity.HIGH])
        medium_count = len([f for f in findings if f.severity == Severity.MEDIUM])
        low_count = len([f for f in findings if f.severity == Severity.LOW])
        info_count = len([f for f in findings if f.severity == Severity.INFO])
        
        report += f"{ReportGenerator.COLOR_BOLD}Total Issues Found: {total_issues}{ReportGenerator.COLOR_RESET}\n"
        
        if critical_count > 0:
            report += f"  {ReportGenerator.COLOR_RED}{ReportGenerator.COLOR_BOLD}CRITICAL: {critical_count}{ReportGenerator.COLOR_RESET}\n"
        else:
            report += f"  CRITICAL: {critical_count}\n"
            
        if high_count > 0:
            report += f"  {ReportGenerator.COLOR_RED}HIGH:     {high_count}{ReportGenerator.COLOR_RESET}\n"
        else:
            report += f"  HIGH:     {high_count}\n"
            
        if medium_count > 0:
            report += f"  {ReportGenerator.COLOR_ORANGE}MEDIUM:   {medium_count}{ReportGenerator.COLOR_RESET}\n"
        else:
            report += f"  MEDIUM:   {medium_count}\n"
            
        if low_count > 0:
            report += f"  {ReportGenerator.COLOR_YELLOW}LOW:      {low_count}{ReportGenerator.COLOR_RESET}\n"
        else:
            report += f"  LOW:      {low_count}\n"
            
        report += f"  INFO:     {info_count}\n"
        report += "\n" + ReportGenerator.COLOR_BOLD + "="*80 + ReportGenerator.COLOR_RESET + "\n\n"
        
        # Detailed findings grouped by severity
        for severity in [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]:
            grouped_findings = findings_by_severity[severity]
            
            if not grouped_findings:
                continue
            
            color = ReportGenerator._get_severity_color(severity)
            
            report += f"\n{ReportGenerator.COLOR_BOLD}{'='*80}\n"
            report += f"{color} {severity.value} SEVERITY ISSUES ({sum(len(fl) for _, fl in grouped_findings)} findings){ReportGenerator.COLOR_RESET}\n"
            report += f"{ReportGenerator.COLOR_BOLD}{'='*80}{ReportGenerator.COLOR_RESET}\n\n"
            
            for idx, (title, finding_list) in enumerate(grouped_findings, 1):
                # Use first finding as representative
                finding = finding_list[0]
                
                report += f"{color}[{severity.value}-{idx}] {title}{ReportGenerator.COLOR_RESET}\n"
                report += f"  {ReportGenerator.COLOR_BOLD}Category:{ReportGenerator.COLOR_RESET} {finding.category}\n"
                
                # If multiple policies affected, show count
                if finding.category == "Firewall Policy" and len(finding_list) > 1:
                    policy_ids = [f.policy_id for f in finding_list if f.policy_id]
                    report += f"  {ReportGenerator.COLOR_BOLD}Affected Policies:{ReportGenerator.COLOR_RESET} {len(policy_ids)} policies (IDs: {', '.join(policy_ids)})\n"
                elif finding.category == "Firewall Policy" and finding.policy_id:
                    report += f"  {ReportGenerator.COLOR_BOLD}Policy ID:{ReportGenerator.COLOR_RESET} {finding.policy_id}\n"
                # If VPN findings affected, show VPN names
                elif finding.category == "VPN Configuration" and len(finding_list) > 1:
                    vpn_items = []
                    for f in finding_list:
                        if hasattr(f, 'vpn_id') and f.vpn_id:
                            vpn_type = getattr(f, 'vpn_type', 'vpn')
                            if vpn_type == 'phase1':
                                vpn_items.append(("Phase 1", f.vpn_id))
                            elif vpn_type == 'phase2':
                                vpn_items.append(("Phase 2", f.vpn_id))
                            else:
                                vpn_items.append(("VPN", f.vpn_id))
                    if vpn_items:
                        report += f"  {ReportGenerator.COLOR_BOLD}Affected VPN Tunnels:{ReportGenerator.COLOR_RESET} {len(vpn_items)} tunnels\n"
                        report += f"\n  {ReportGenerator.COLOR_BOLD}VPN Tunnels:{ReportGenerator.COLOR_RESET}"
                        report += ReportGenerator._format_vpn_table(vpn_items)
                    else:
                        report += f"  {ReportGenerator.COLOR_BOLD}Location:{ReportGenerator.COLOR_RESET} {finding.location}\n"
                elif finding.category == "VPN Configuration" and hasattr(finding, 'vpn_id') and finding.vpn_id:
                    vpn_type = getattr(finding, 'vpn_type', 'vpn')
                    if vpn_type == 'phase1':
                        report += f"  {ReportGenerator.COLOR_BOLD}VPN Tunnel:{ReportGenerator.COLOR_RESET} Phase1: {finding.vpn_id}\n"
                    elif vpn_type == 'phase2':
                        report += f"  {ReportGenerator.COLOR_BOLD}VPN Tunnel:{ReportGenerator.COLOR_RESET} Phase2: {finding.vpn_id}\n"
                    else:
                        report += f"  {ReportGenerator.COLOR_BOLD}VPN Tunnel:{ReportGenerator.COLOR_RESET} {finding.vpn_id}\n"
                # If multiple interface findings affected, show interface names
                elif hasattr(finding, 'interface_id') and len(finding_list) > 1:
                    interface_ids = [f.interface_id for f in finding_list if hasattr(f, 'interface_id') and f.interface_id]
                    if interface_ids:
                        report += f"  {ReportGenerator.COLOR_BOLD}Affected Interfaces:{ReportGenerator.COLOR_RESET} {len(interface_ids)} interfaces\n"
                        report += f"\n  {ReportGenerator.COLOR_BOLD}Interfaces:{ReportGenerator.COLOR_RESET}"
                        interface_items = [(iface,) for iface in interface_ids]
                        report += ReportGenerator._format_interface_table(interface_items)
                    else:
                        report += f"  {ReportGenerator.COLOR_BOLD}Location:{ReportGenerator.COLOR_RESET} {finding.location}\n"
                elif hasattr(finding, 'interface_id') and finding.interface_id:
                    report += f"  {ReportGenerator.COLOR_BOLD}Interface:{ReportGenerator.COLOR_RESET} {finding.interface_id}\n"
                # If multiple routing findings affected, show route IDs
                elif finding.category == "Routing Configuration" and hasattr(finding, 'route_id') and len(finding_list) > 1:
                    route_items = []
                    for f in finding_list:
                        if hasattr(f, 'route_id') and f.route_id:
                            route_data = getattr(f, 'route_data', {})
                            if route_data:
                                route_items.append((f.route_id, route_data.get('gateway', 'N/A'), route_data.get('device', 'N/A')))
                            else:
                                route_items.append((f.route_id, 'N/A', 'N/A'))
                    if route_items:
                        report += f"  {ReportGenerator.COLOR_BOLD}Affected Routes:{ReportGenerator.COLOR_RESET} {len(route_items)} routes\n"
                        report += f"\n  {ReportGenerator.COLOR_BOLD}Static Routes:{ReportGenerator.COLOR_RESET}"
                        report += ReportGenerator._format_route_table(route_items)
                    else:
                        report += f"  {ReportGenerator.COLOR_BOLD}Location:{ReportGenerator.COLOR_RESET} {finding.location}\n"
                elif finding.category == "Routing Configuration" and hasattr(finding, 'route_id') and finding.route_id:
                    report += f"  {ReportGenerator.COLOR_BOLD}Route ID:{ReportGenerator.COLOR_RESET} {finding.route_id}\n"
                # If multiple BGP neighbors affected, show neighbor IPs
                elif finding.category == "BGP Configuration" and hasattr(finding, 'neighbor_ip') and len(finding_list) > 1:
                    neighbor_ips = [f.neighbor_ip for f in finding_list if hasattr(f, 'neighbor_ip') and f.neighbor_ip]
                    if neighbor_ips:
                        report += f"  {ReportGenerator.COLOR_BOLD}Affected BGP Neighbors:{ReportGenerator.COLOR_RESET} {len(neighbor_ips)} neighbors\n"
                        report += f"\n  {ReportGenerator.COLOR_BOLD}BGP Neighbors:{ReportGenerator.COLOR_RESET}"
                        neighbor_items = [(ip,) for ip in neighbor_ips]
                        report += ReportGenerator._format_bgp_neighbor_table(neighbor_items)
                    else:
                        report += f"  {ReportGenerator.COLOR_BOLD}Location:{ReportGenerator.COLOR_RESET} {finding.location}\n"
                elif finding.category == "BGP Configuration" and hasattr(finding, 'neighbor_ip') and finding.neighbor_ip:
                    report += f"  {ReportGenerator.COLOR_BOLD}BGP Neighbor:{ReportGenerator.COLOR_RESET} {finding.neighbor_ip}\n"
                else:
                    report += f"  {ReportGenerator.COLOR_BOLD}Location:{ReportGenerator.COLOR_RESET} {finding.location}\n"
                
                report += f"  {ReportGenerator.COLOR_BOLD}Description:{ReportGenerator.COLOR_RESET} {finding.description}\n"
                
                if finding.cis_reference:
                    report += f"  {ReportGenerator.COLOR_BOLD}CIS Reference:{ReportGenerator.COLOR_RESET} {finding.cis_reference}\n"
                
                if finding.recommendation:
                    report += f"  {ReportGenerator.COLOR_BOLD}Recommendation:{ReportGenerator.COLOR_RESET} {finding.recommendation}\n"
                
                # Show policy table if firewall policies affected
                if finding.category == "Firewall Policy":
                    policies_data = [f.policy_data for f in finding_list if f.policy_data]
                    if policies_data:
                        report += f"\n  {ReportGenerator.COLOR_BOLD}Affected Rules:{ReportGenerator.COLOR_RESET}"
                        report += ReportGenerator._format_policy_table(policies_data)
                
                report += "\n"
        
        return report
    
    @staticmethod
    def generate_json_report(findings: List[Finding]) -> str:
        """Generate a JSON report"""
        findings_dict = []
        
        for finding in findings:
            findings_dict.append({
                'severity': finding.severity.value,
                'category': finding.category,
                'title': finding.title,
                'description': finding.description,
                'location': finding.location,
                'cis_reference': finding.cis_reference,
                'recommendation': finding.recommendation
            })
        
        return json.dumps({
            'scan_date': '2025-12-02',
            'total_findings': len(findings),
            'findings': findings_dict
        }, indent=2)
    
    @staticmethod
    def generate_csv_report(findings: List[Finding]) -> str:
        """Generate a CSV report"""
        csv_lines = ["Severity,Category,Title,Description,Location,CIS Reference,Recommendation"]
        
        for finding in findings:
            csv_lines.append(
                f'"{finding.severity.value}",'
                f'"{finding.category}",'
                f'"{finding.title}",'
                f'"{finding.description}",'
                f'"{finding.location}",'
                f'"{finding.cis_reference}",'
                f'"{finding.recommendation}"'
            )
        
        return '\n'.join(csv_lines)


class TableGenerator:
    """Generate firewall rule tables for review"""
    
    # ANSI color codes
    COLOR_RED = '\033[91m'      # Critical/High
    COLOR_ORANGE = '\033[93m'   # Medium (using yellow as orange)
    COLOR_YELLOW = '\033[33m'   # Low
    COLOR_GREY = '\033[90m'     # Disabled
    COLOR_GREEN = '\033[92m'    # OK
    COLOR_RESET = '\033[0m'     # Reset
    
    @staticmethod
    def _sort_policies(policies: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Sort policies by ID (numeric if possible, otherwise alphabetic)"""
        def get_sort_key(policy):
            policy_id = policy.get('id', 'N/A')
            # Try to convert to int for numeric sorting
            try:
                return (0, int(policy_id))  # 0 for numeric IDs (sort first)
            except (ValueError, TypeError):
                return (1, str(policy_id))  # 1 for non-numeric IDs (sort after)
        
        return sorted(policies, key=get_sort_key)
    
    @staticmethod
    def _get_risk_color(policy_id: str, risk_map: Dict[str, Severity], policy: Dict[str, Any]) -> Tuple[str, str]:
        """Get color codes for policy based on risk level
        
        Returns: (start_color, end_color) tuple
        """
        # Check if policy is disabled
        status = policy.get('status', 'enable').lower()
        action = policy.get('action', 'accept').lower()
        
        if status == 'disable' or action == 'deny':
            return (TableGenerator.COLOR_GREY, TableGenerator.COLOR_RESET)
        
        # Check risk map
        if risk_map and policy_id in risk_map:
            severity = risk_map[policy_id]
            if severity == Severity.CRITICAL or severity == Severity.HIGH:
                return (TableGenerator.COLOR_RED, TableGenerator.COLOR_RESET)
            elif severity == Severity.MEDIUM:
                return (TableGenerator.COLOR_ORANGE, TableGenerator.COLOR_RESET)
            elif severity == Severity.LOW:
                return (TableGenerator.COLOR_YELLOW, TableGenerator.COLOR_RESET)
        
        # Default to green (OK)
        return (TableGenerator.COLOR_GREEN, TableGenerator.COLOR_RESET)
    
    @staticmethod
    def generate_cli_table(policies: List[Dict[str, Any]], risk_map: Dict[str, Severity] = None) -> str:
        """Generate a CLI-formatted table using columns"""
        if not policies:
            return "\nNo firewall policies found.\n"
        
        # Sort policies by ID
        policies = TableGenerator._sort_policies(policies)
        
        # Define column headers and widths
        headers = ['ID', 'Name', 'Src Intf', 'Dst Intf', 'Src Addr', 'Dst Addr', 'Service', 'Action', 'NAT', 'Log']
        
        # Extract data from policies
        rows = []
        for policy in policies:
            policy_id = policy.get('id', 'N/A')
            row = [
                policy_id,
                policy.get('name', 'N/A')[:25],  # Truncate long names
                policy.get('srcintf', 'N/A')[:12],
                policy.get('dstintf', 'N/A')[:12],
                policy.get('srcaddr', 'N/A')[:15],
                policy.get('dstaddr', 'N/A')[:15],
                policy.get('service', 'N/A')[:15],
                policy.get('action', 'N/A'),
                policy.get('nat', 'disable')[:7],
                policy.get('logtraffic', 'disable')[:7]
            ]
            
            # Add color info if risk map provided
            if risk_map is not None:
                color_start, color_end = TableGenerator._get_risk_color(policy_id, risk_map, policy)
                row_with_color = (row, color_start, color_end)
                rows.append(row_with_color)
            else:
                rows.append((row, '', ''))
        
        # Calculate column widths (based on uncolored content)
        col_widths = [len(h) for h in headers]
        for row_data in rows:
            row = row_data[0]  # Get the actual row data
            for i, cell in enumerate(row):
                col_widths[i] = max(col_widths[i], len(str(cell)))
        
        # Add padding
        col_widths = [w + 2 for w in col_widths]
        
        # Build table
        output = "\n" + "="*sum(col_widths) + "\n"
        output += "  FortiOS Firewall Policy Table\n"
        output += "="*sum(col_widths) + "\n\n"
        
        # Header row
        header_line = ""
        separator = ""
        for i, header in enumerate(headers):
            header_line += str(header).ljust(col_widths[i])
            separator += "-" * col_widths[i]
        
        output += header_line + "\n"
        output += separator + "\n"
        
        # Data rows with color
        for row_data in rows:
            row, color_start, color_end = row_data
            row_line = color_start
            for i, cell in enumerate(row):
                row_line += str(cell).ljust(col_widths[i])
            row_line += color_end
            output += row_line + "\n"
        
        output += "\n" + f"Total Policies: {len(policies)}\n"
        
        # Add color legend if risk highlighting is enabled
        if risk_map is not None:
            output += "\n" + "Color Legend:\n"
            output += f"  {TableGenerator.COLOR_RED}■{TableGenerator.COLOR_RESET} Critical/High Risk\n"
            output += f"  {TableGenerator.COLOR_ORANGE}■{TableGenerator.COLOR_RESET} Medium Risk\n"
            output += f"  {TableGenerator.COLOR_YELLOW}■{TableGenerator.COLOR_RESET} Low Risk\n"
            output += f"  {TableGenerator.COLOR_GREEN}■{TableGenerator.COLOR_RESET} OK\n"
            output += f"  {TableGenerator.COLOR_GREY}■{TableGenerator.COLOR_RESET} Disabled/Deny\n"
        
        return output
    
    @staticmethod
    def generate_json_table(policies: List[Dict[str, Any]]) -> str:
        """Generate a JSON-formatted table"""
        if not policies:
            return json.dumps({'total_policies': 0, 'policies': []}, indent=2)
        
        # Sort policies by ID
        policies = TableGenerator._sort_policies(policies)
        
        # Extract relevant fields from policies
        policy_list = []
        for policy in policies:
            policy_data = {
                'id': policy.get('id', 'N/A'),
                'name': policy.get('name', 'N/A'),
                'source_interface': policy.get('srcintf', 'N/A'),
                'destination_interface': policy.get('dstintf', 'N/A'),
                'source_address': policy.get('srcaddr', 'N/A'),
                'destination_address': policy.get('dstaddr', 'N/A'),
                'service': policy.get('service', 'N/A'),
                'action': policy.get('action', 'N/A'),
                'nat': policy.get('nat', 'disable'),
                'log_traffic': policy.get('logtraffic', 'disable'),
                'schedule': policy.get('schedule', 'N/A'),
                'status': policy.get('status', 'enable'),
                'comments': policy.get('comments', ''),
                'av_profile': policy.get('av-profile', ''),
                'ips_sensor': policy.get('ips-sensor', ''),
                'webfilter_profile': policy.get('webfilter-profile', ''),
                'ssl_ssh_profile': policy.get('ssl-ssh-profile', ''),
                'application_list': policy.get('application-list', ''),
            }
            policy_list.append(policy_data)
        
        return json.dumps({
            'total_policies': len(policies),
            'policies': policy_list
        }, indent=2)
    
    @staticmethod
    def generate_csv_table(policies: List[Dict[str, Any]]) -> str:
        """Generate a CSV-formatted table"""
        if not policies:
            return "No firewall policies found."
        
        # Sort policies by ID
        policies = TableGenerator._sort_policies(policies)
        
        # CSV headers
        headers = [
            'ID', 'Name', 'Source Interface', 'Destination Interface',
            'Source Address', 'Destination Address', 'Service', 'Action',
            'NAT', 'Log Traffic', 'Schedule', 'Status', 'Comments',
            'AV Profile', 'IPS Sensor', 'WebFilter Profile', 'SSL-SSH Profile', 'Application List'
        ]
        
        csv_lines = [','.join(f'"{h}"' for h in headers)]
        
        # Data rows
        for policy in policies:
            row = [
                policy.get('id', 'N/A'),
                policy.get('name', 'N/A'),
                policy.get('srcintf', 'N/A'),
                policy.get('dstintf', 'N/A'),
                policy.get('srcaddr', 'N/A'),
                policy.get('dstaddr', 'N/A'),
                policy.get('service', 'N/A'),
                policy.get('action', 'N/A'),
                policy.get('nat', 'disable'),
                policy.get('logtraffic', 'disable'),
                policy.get('schedule', 'N/A'),
                policy.get('status', 'enable'),
                policy.get('comments', ''),
                policy.get('av-profile', ''),
                policy.get('ips-sensor', ''),
                policy.get('webfilter-profile', ''),
                policy.get('ssl-ssh-profile', ''),
                policy.get('application-list', ''),
            ]
            
            # Escape and quote each field
            csv_lines.append(','.join(f'"{str(cell).replace(chr(34), chr(34)+chr(34))}"' for cell in row))
        
        return '\n'.join(csv_lines)


class PlatformReportGenerator:
    """Generate reports in platform JSON format for integration"""
    
    @staticmethod
    def severity_to_risk_rating(severity: Severity) -> str:
        """Map internal severity to platform risk rating"""
        mapping = {
            Severity.CRITICAL: "Critical",
            Severity.HIGH: "High",
            Severity.MEDIUM: "Medium",
            Severity.LOW: "Low",
            Severity.INFO: "Info"
        }
        return mapping.get(severity, "Info")
    
    @staticmethod
    def generate_finding_text(finding: Finding, count: int = 1) -> str:
        """Generate the 'finding' field text (It was found that...)"""
        if count > 1:
            return f"It was found that {count} items in the FortiOS configuration have the issue: {finding.title}. {finding.description}"
        else:
            return f"It was found that {finding.description}"
    
    @staticmethod
    def generate_summary_text(finding: Finding, count: int = 1) -> str:
        """Generate the 'summary' field text (what the issue is and risks)"""
        severity_risk_text = {
            Severity.CRITICAL: "This represents a critical security risk that could lead to immediate compromise of the system.",
            Severity.HIGH: "This represents a high security risk that could lead to unauthorized access or data exposure.",
            Severity.MEDIUM: "This represents a moderate security risk that should be addressed to improve security posture.",
            Severity.LOW: "This represents a low security risk but should still be addressed as part of security hardening.",
            Severity.INFO: "This is an informational finding for awareness and best practice compliance."
        }
        
        risk_text = severity_risk_text.get(finding.severity, "This requires security attention.")
        
        if count > 1:
            return f"{finding.title} affects {count} configuration items. {risk_text} {finding.description}"
        else:
            return f"{finding.title}. {risk_text} {finding.description}"
    
    @staticmethod
    def generate_recommendation_text(finding: Finding) -> str:
        """Generate the 'recommendation' field text (It is recommended that...)"""
        if finding.recommendation:
            return f"It is recommended that {finding.recommendation}"
        else:
            return f"It is recommended that this issue be reviewed and remediated according to security best practices."
    
    @staticmethod
    def generate_references(finding: Finding) -> List[str]:
        """Generate the 'references' list"""
        refs = []
        if finding.cis_reference:
            refs.append(finding.cis_reference)
        
        # Add general FortiOS security documentation
        refs.append("FortiOS Security Best Practices")
        
        return refs
    
    @staticmethod
    def generate_technical_details_html(findings_group: List[Finding]) -> str:
        """Generate HTML table of affected items for technical_details field"""
        if not findings_group:
            return ""
        
        html = '<table border="1" cellpadding="5" cellspacing="0" style="border-collapse: collapse; width: 100%;">\n'
        
        # Determine the type of items and create appropriate headers
        first_finding = findings_group[0]
        
        if first_finding.category == "Firewall Policy":
            # Firewall policy table
            html += '  <thead>\n'
            html += '    <tr style="background-color: #f2f2f2;">\n'
            html += '      <th>Policy ID</th>\n'
            html += '      <th>Policy Name</th>\n'
            html += '      <th>Source</th>\n'
            html += '      <th>Destination</th>\n'
            html += '      <th>Service</th>\n'
            html += '      <th>Action</th>\n'
            html += '    </tr>\n'
            html += '  </thead>\n'
            html += '  <tbody>\n'
            
            for f in findings_group:
                if hasattr(f, 'policy_id') and f.policy_id:
                    policy_data = getattr(f, 'policy_data', {})
                    policy_name = policy_data.get('name', 'N/A') if policy_data else 'N/A'
                    src = policy_data.get('srcaddr', 'N/A') if policy_data else 'N/A'
                    dst = policy_data.get('dstaddr', 'N/A') if policy_data else 'N/A'
                    service = policy_data.get('service', 'N/A') if policy_data else 'N/A'
                    action = policy_data.get('action', 'N/A') if policy_data else 'N/A'
                    
                    html += f'    <tr>\n'
                    html += f'      <td>{f.policy_id}</td>\n'
                    html += f'      <td>{policy_name}</td>\n'
                    html += f'      <td>{src}</td>\n'
                    html += f'      <td>{dst}</td>\n'
                    html += f'      <td>{service}</td>\n'
                    html += f'      <td>{action}</td>\n'
                    html += f'    </tr>\n'
            
            html += '  </tbody>\n'
        
        elif first_finding.category == "VPN Configuration":
            # VPN configuration table
            html += '  <thead>\n'
            html += '    <tr style="background-color: #f2f2f2;">\n'
            html += '      <th>Type</th>\n'
            html += '      <th>VPN Tunnel Name</th>\n'
            html += '      <th>Details</th>\n'
            html += '    </tr>\n'
            html += '  </thead>\n'
            html += '  <tbody>\n'
            
            for f in findings_group:
                if hasattr(f, 'vpn_id') and f.vpn_id:
                    vpn_type = getattr(f, 'vpn_type', 'vpn')
                    type_display = "Phase 1" if vpn_type == "phase1" else "Phase 2" if vpn_type == "phase2" else "VPN"
                    
                    html += f'    <tr>\n'
                    html += f'      <td>{type_display}</td>\n'
                    html += f'      <td>{f.vpn_id}</td>\n'
                    html += f'      <td>{f.description}</td>\n'
                    html += f'    </tr>\n'
            
            html += '  </tbody>\n'
        
        # Check if findings have interface_id attribute (Network Security findings)
        elif hasattr(first_finding, 'interface_id') and first_finding.interface_id:
            # Interface configuration table
            html += '  <thead>\n'
            html += '    <tr style="background-color: #f2f2f2;">\n'
            html += '      <th>Interface Name</th>\n'
            html += '      <th>Details</th>\n'
            html += '    </tr>\n'
            html += '  </thead>\n'
            html += '  <tbody>\n'
            
            for f in findings_group:
                if hasattr(f, 'interface_id') and f.interface_id:
                    html += f'    <tr>\n'
                    html += f'      <td>{f.interface_id}</td>\n'
                    html += f'      <td>{f.description}</td>\n'
                    html += f'    </tr>\n'
            
            html += '  </tbody>\n'
        
        # Check if findings have route_id attribute (Routing Configuration findings)
        elif hasattr(first_finding, 'route_id') and first_finding.route_id:
            # Routing configuration table
            html += '  <thead>\n'
            html += '    <tr style="background-color: #f2f2f2;">\n'
            html += '      <th>Route ID</th>\n'
            html += '      <th>Gateway</th>\n'
            html += '      <th>Device</th>\n'
            html += '      <th>Details</th>\n'
            html += '    </tr>\n'
            html += '  </thead>\n'
            html += '  <tbody>\n'
            
            for f in findings_group:
                if hasattr(f, 'route_id') and f.route_id:
                    route_data = getattr(f, 'route_data', {})
                    gateway = route_data.get('gateway', 'N/A') if route_data else 'N/A'
                    device = route_data.get('device', 'N/A') if route_data else 'N/A'
                    
                    html += f'    <tr>\n'
                    html += f'      <td>{f.route_id}</td>\n'
                    html += f'      <td>{gateway}</td>\n'
                    html += f'      <td>{device}</td>\n'
                    html += f'      <td>{f.description}</td>\n'
                    html += f'    </tr>\n'
            
            html += '  </tbody>\n'
        
        # Check if findings have neighbor_ip attribute (BGP Configuration findings)
        elif hasattr(first_finding, 'neighbor_ip') and first_finding.neighbor_ip:
            # BGP neighbor configuration table
            html += '  <thead>\n'
            html += '    <tr style="background-color: #f2f2f2;">\n'
            html += '      <th>BGP Neighbor IP</th>\n'
            html += '      <th>Details</th>\n'
            html += '    </tr>\n'
            html += '  </thead>\n'
            html += '  <tbody>\n'
            
            for f in findings_group:
                if hasattr(f, 'neighbor_ip') and f.neighbor_ip:
                    html += f'    <tr>\n'
                    html += f'      <td>{f.neighbor_ip}</td>\n'
                    html += f'      <td>{f.description}</td>\n'
                    html += f'    </tr>\n'
            
            html += '  </tbody>\n'
        
        else:
            # Generic table for other categories
            html += '  <thead>\n'
            html += '    <tr style="background-color: #f2f2f2;">\n'
            html += '      <th>Item Type</th>\n'
            html += '      <th>Item Name</th>\n'
            html += '      <th>Location</th>\n'
            html += '    </tr>\n'
            html += '  </thead>\n'
            html += '  <tbody>\n'
            
            for f in findings_group:
                item_name = "Unknown"
                
                # Extract item name from location
                if f.location:
                    match = re.search(r'edit\s+["\']?([^\s"\'\']+)["\']?', f.location)
                    if match:
                        item_name = match.group(1)
                
                html += f'    <tr>\n'
                html += f'      <td>{f.category}</td>\n'
                html += f'      <td>{item_name}</td>\n'
                html += f'      <td>{f.location}</td>\n'
                html += f'    </tr>\n'
            
            html += '  </tbody>\n'
        
        html += '</table>'
        
        return html
    
    @staticmethod
    def generate_platform_report(findings: List[Finding], config_file: str) -> str:
        """Generate platform JSON format report"""
        from datetime import datetime
        import os
        
        # Extract hostname from config file (use basename without extension)
        hostname = os.path.basename(config_file)
        if '.' in hostname:
            hostname = hostname.rsplit('.', 1)[0]
        
        # Group findings by title
        findings_by_title = {}
        for finding in findings:
            if finding.title not in findings_by_title:
                findings_by_title[finding.title] = []
            findings_by_title[finding.title].append(finding)
        
        # Build issues array
        issues = []
        for title, group_findings in findings_by_title.items():
            # Use first finding for main details
            first_finding = group_findings[0]
            
            # Generate the detailed fields for the issue
            count = len(group_findings)
            
            # Generate HTML table of affected items for technical_details
            technical_details_html = PlatformReportGenerator.generate_technical_details_html(group_findings)
            
            # Single affected host - the config file/device itself
            affected_hosts = [{
                "name": hostname
            }]
            
            issue = {
                "name": title,
                "original_risk_rating": PlatformReportGenerator.severity_to_risk_rating(first_finding.severity),
                "finding": PlatformReportGenerator.generate_finding_text(first_finding, count),
                "summary": PlatformReportGenerator.generate_summary_text(first_finding, count),
                "technical_details": technical_details_html,
                "recommendation": PlatformReportGenerator.generate_recommendation_text(first_finding),
                "references": PlatformReportGenerator.generate_references(first_finding),
                "affected_hosts": affected_hosts
            }
            issues.append(issue)
        
        # Build final report structure
        report = {
            "version": 1,
            "phase": {
                "name": "FortiOS Configuration Security Assessment",
                "status": "In progress",
                "start_date": datetime.now().strftime("%Y-%m-%d"),
                "end_date": None,
                "location": f"Configuration: {config_file}",
                "executive_summary": None,
                "caveat": None,
                "scope_summary": None,
                "tester": "FortiScan",
                "test_type": "Configuration Security Assessment",
                "approved_date": None,
                "approved_by": None,
                "completed_by": None,
                "qa_status": "Incomplete"
            },
            "issues": issues
        }
        
        return json.dumps(report, indent=2)


def main():
    """Main entry point"""
    import argparse
    
    parser = argparse.ArgumentParser(
        description='FortiOS Configuration Security Scanner',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog='''
Examples:
  %(prog)s config.conf
  %(prog)s config.conf -o report.txt
  %(prog)s config.conf -f json -o report.json
  %(prog)s config.conf -f csv -o report.csv
  %(prog)s config.conf --platform -o platform-report.json
  %(prog)s config.conf --table --format cli
  %(prog)s config.conf --table --format cli --risk
  %(prog)s config.conf --table --format csv -o rules.csv
  %(prog)s config.conf --table --format json -o rules.json
        '''
    )
    
    parser.add_argument('config_file', help='Path to FortiOS configuration file')
    parser.add_argument('-o', '--output', help='Output file for report (default: stdout)')
    parser.add_argument('-f', '--format', 
                       choices=['text', 'json', 'csv', 'cli'],
                       default='text',
                       help='Report format (default: text)')
    parser.add_argument('--table', 
                       action='store_true',
                       help='Extract firewall rule table instead of security scan')
    parser.add_argument('--risk',
                       action='store_true',
                       help='Highlight rules by risk level (use with --table, CLI format only)')
    parser.add_argument('--platform',
                       action='store_true',
                       help='Output findings in platform JSON format for integration')
    
    args = parser.parse_args()
    
    # Read configuration file
    try:
        with open(args.config_file, 'r', encoding='utf-8', errors='ignore') as f:
            config_text = f.read()
    except FileNotFoundError:
        print(f"[!] Error: Configuration file '{args.config_file}' not found")
        sys.exit(1)
    except Exception as e:
        print(f"[!] Error reading configuration file: {e}")
        sys.exit(1)
    
    print(f"[*] Loaded configuration file: {args.config_file}")
    print(f"[*] Configuration size: {len(config_text)} bytes")
    
    # Parse configuration
    print("\n[*] Parsing FortiOS configuration...")
    parser = FortiOSConfigParser(config_text)
    config = parser.parse()
    
    print(f"[*] Found {len(config.firewall_policies)} firewall policies")
    print(f"[*] Found {len(config.admin_users)} admin users")
    print(f"[*] Found {len(config.interfaces)} interfaces")
    
    # Handle table extraction mode
    if args.table:
        print("\n[*] Extracting firewall rule table...")
        
        # If risk highlighting is requested, run security scan first
        risk_map = {}
        if args.risk:
            print("[*] Analyzing security risks...")
            scanner = FortiOSSecurityScanner(config)
            findings = scanner.scan()
            
            # Build risk map: policy_id -> highest severity
            for finding in findings:
                if finding.category == "Firewall Policy":
                    # Extract policy ID from location
                    match = re.search(r'edit\s+(\d+|[\w\-]+)', finding.location)
                    if match:
                        policy_id = match.group(1)
                        current_severity = risk_map.get(policy_id, Severity.INFO)
                        # Keep highest severity
                        severity_order = {
                            Severity.CRITICAL: 5,
                            Severity.HIGH: 4,
                            Severity.MEDIUM: 3,
                            Severity.LOW: 2,
                            Severity.INFO: 1
                        }
                        if severity_order.get(finding.severity, 0) > severity_order.get(current_severity, 0):
                            risk_map[policy_id] = finding.severity
        
        if args.format == 'cli':
            table_output = TableGenerator.generate_cli_table(config.firewall_policies, risk_map if args.risk else None)
        elif args.format == 'json':
            table_output = TableGenerator.generate_json_table(config.firewall_policies)
        elif args.format == 'csv':
            table_output = TableGenerator.generate_csv_table(config.firewall_policies)
        else:
            # Default to CLI format
            table_output = TableGenerator.generate_cli_table(config.firewall_policies, risk_map if args.risk else None)
        
        # Output table
        if args.output:
            try:
                with open(args.output, 'w') as f:
                    f.write(table_output)
                print(f"\n[*] Rule table saved to: {args.output}")
            except Exception as e:
                print(f"[!] Error writing table: {e}")
                sys.exit(1)
        else:
            print(table_output)
        
        sys.exit(0)
    
    # Run security scan
    scanner = FortiOSSecurityScanner(config)
    findings = scanner.scan()
    
    # Generate report based on format
    if args.platform:
        # Platform JSON format
        report = PlatformReportGenerator.generate_platform_report(findings, args.config_file)
    elif args.format == 'json':
        report = ReportGenerator.generate_json_report(findings)
    elif args.format == 'csv':
        report = ReportGenerator.generate_csv_report(findings)
    else:
        report = ReportGenerator.generate_console_report(findings)
    
    # Output report
    if args.output:
        try:
            with open(args.output, 'w') as f:
                f.write(report)
            print(f"\n[*] Report saved to: {args.output}")
        except Exception as e:
            print(f"[!] Error writing report: {e}")
            sys.exit(1)
    else:
        print(report)
    
    # Exit with appropriate code
    critical_count = sum(1 for f in findings if f.severity == Severity.CRITICAL)
    if critical_count > 0:
        sys.exit(1)
    else:
        sys.exit(0)


if __name__ == '__main__':
    main()
