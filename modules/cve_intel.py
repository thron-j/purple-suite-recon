#!/usr/bin/env python3
"""
cve_intel.py - CVE Intelligence Database
Local CVE database with severity, CVSS scores, and exploit availability
"""

import re
from datetime import datetime
from typing import Dict, List, Any, Optional
from dataclasses import dataclass, asdict, field

@dataclass
class CVEEntry:
    cve_id: str
    severity: str
    cvss: float
    description: str
    affected_products: List[str]
    exploitable: bool
    exploit_available: bool
    references: List[str] = field(default_factory=list)

class CVEIntel:
    """Local CVE intelligence database"""

    # Service name to product mapping for better CVE matching
    SERVICE_PRODUCT_MAP = {
        'http': ['apache', 'nginx', 'iis', 'tomcat', 'http', 'web'],
        'https': ['apache', 'nginx', 'iis', 'tomcat', 'http', 'web', 'openssl'],
        'ssh': ['openssh', 'ssh', 'dropbear'],
        'ftp': ['proftpd', 'vsftpd', 'pureftpd', 'ftp'],
        'smtp': ['exim', 'postfix', 'sendmail', 'smtp', 'mail'],
        'smb': ['smb', 'samba', 'windows', 'cifs'],
        'rdp': ['rdp', 'windows', 'remote desktop'],
        'mysql': ['mysql', 'mariadb'],
        'mssql': ['mssql', 'sql server', 'microsoft sql'],
        'postgresql': ['postgresql', 'postgres'],
        'mongodb': ['mongodb', 'mongo'],
        'redis': ['redis'],
        'elasticsearch': ['elasticsearch'],
        'vnc': ['vnc', 'tightvnc', 'realvnc'],
        'telnet': ['telnet', 'telnetd'],
        'dns': ['dns', 'bind'],
        'ldap': ['ldap', 'active directory'],
        'pop3': ['pop3', 'dovecot', 'courier'],
        'imap': ['imap', 'dovecot', 'courier'],
    }

    # Comprehensive CVE database
    CVE_DATABASE = {
        # Critical RCE vulnerabilities
        'CVE-2021-44228': CVEEntry('CVE-2021-44228', 'CRITICAL', 10.0, 'Log4j RCE (Log4Shell)', ['log4j', 'java', 'apache'], True, True),
        'CVE-2021-45046': CVEEntry('CVE-2021-45046', 'CRITICAL', 9.0, 'Log4j RCE bypass', ['log4j', 'java'], True, True),
        'CVE-2017-0144': CVEEntry('CVE-2017-0144', 'CRITICAL', 9.8, 'EternalBlue SMB RCE', ['smb', 'windows', 'samba'], True, True),
        'CVE-2019-0708': CVEEntry('CVE-2019-0708', 'CRITICAL', 9.8, 'BlueKeep RDP RCE', ['rdp', 'windows', 'remote desktop'], True, True),
        'CVE-2020-0796': CVEEntry('CVE-2020-0796', 'CRITICAL', 10.0, 'SMBGhost RCE', ['smb', 'windows'], True, True),
        'CVE-2021-41773': CVEEntry('CVE-2021-41773', 'CRITICAL', 9.8, 'Apache Path Traversal RCE', ['apache/2.4.49', 'apache'], True, True),
        'CVE-2021-42013': CVEEntry('CVE-2021-42013', 'CRITICAL', 9.8, 'Apache Path Traversal RCE', ['apache/2.4.50', 'apache/2.4.49'], True, True),
        'CVE-2020-1472': CVEEntry('CVE-2020-1472', 'CRITICAL', 10.0, 'Zerologon - Netlogon Elevation', ['windows', 'active directory', 'netlogon'], True, True),
        'CVE-2021-34527': CVEEntry('CVE-2021-34527', 'CRITICAL', 8.8, 'PrintNightmare RCE', ['windows', 'print spooler'], True, True),
        'CVE-2021-26855': CVEEntry('CVE-2021-26855', 'CRITICAL', 9.8, 'ProxyLogon Exchange RCE', ['exchange', 'microsoft'], True, True),
        'CVE-2021-27065': CVEEntry('CVE-2021-27065', 'CRITICAL', 7.8, 'Exchange Arbitrary File Write', ['exchange'], True, True),
        'CVE-2021-26858': CVEEntry('CVE-2021-26858', 'CRITICAL', 7.8, 'Exchange Arbitrary File Write', ['exchange'], True, True),
        'CVE-2021-31166': CVEEntry('CVE-2021-31166', 'CRITICAL', 9.8, 'HTTP Protocol Stack RCE', ['iis', 'windows', 'http.sys'], True, True),
        'CVE-2022-22965': CVEEntry('CVE-2022-22965', 'CRITICAL', 9.8, 'Spring4Shell RCE', ['spring', 'java', 'spring framework'], True, True),
        'CVE-2022-26134': CVEEntry('CVE-2022-26134', 'CRITICAL', 9.8, 'Confluence OGNL Injection RCE', ['confluence', 'atlassian'], True, True),
        'CVE-2023-44487': CVEEntry('CVE-2023-44487', 'HIGH', 7.5, 'HTTP/2 Rapid Reset DoS', ['http/2', 'nginx', 'apache'], True, False),


        # 2024 Critical Vulnerabilities
        'CVE-2024-3094': CVEEntry('CVE-2024-3094', 'CRITICAL', 10.0, 'XZ Utils Backdoor', ['xz', 'liblzma', 'linux', 'ssh'], True, True),
        'CVE-2024-21887': CVEEntry('CVE-2024-21887', 'CRITICAL', 9.1, 'Ivanti Connect Secure RCE', ['ivanti', 'pulse secure', 'vpn'], True, True),
        'CVE-2024-21893': CVEEntry('CVE-2024-21893', 'CRITICAL', 8.2, 'Ivanti SSRF to RCE', ['ivanti', 'pulse'], True, True),
        'CVE-2024-1709': CVEEntry('CVE-2024-1709', 'CRITICAL', 10.0, 'ConnectWise ScreenConnect Auth Bypass', ['screenconnect', 'connectwise'], True, True),
        'CVE-2024-27198': CVEEntry('CVE-2024-27198', 'CRITICAL', 9.8, 'JetBrains TeamCity Auth Bypass', ['teamcity', 'jetbrains'], True, True),

        # 2023 Critical Vulnerabilities
        'CVE-2023-46747': CVEEntry('CVE-2023-46747', 'CRITICAL', 9.8, 'F5 BIG-IP RCE', ['f5', 'big-ip', 'nginx'], True, True),
        'CVE-2023-4966': CVEEntry('CVE-2023-4966', 'CRITICAL', 9.4, 'Citrix Bleed', ['citrix', 'netscaler', 'adc'], True, True),
        'CVE-2023-22515': CVEEntry('CVE-2023-22515', 'CRITICAL', 10.0, 'Confluence Privilege Escalation', ['confluence', 'atlassian'], True, True),
        'CVE-2023-22518': CVEEntry('CVE-2023-22518', 'CRITICAL', 9.8, 'Confluence Auth Bypass', ['confluence', 'atlassian'], True, True),
        'CVE-2023-20198': CVEEntry('CVE-2023-20198', 'CRITICAL', 10.0, 'Cisco IOS XE Web UI RCE', ['cisco', 'ios xe', 'router'], True, True),
        'CVE-2023-20273': CVEEntry('CVE-2023-20273', 'CRITICAL', 7.2, 'Cisco IOS XE Privilege Escalation', ['cisco', 'ios xe'], True, True),
        'CVE-2023-27997': CVEEntry('CVE-2023-27997', 'CRITICAL', 9.8, 'FortiGate SSL-VPN RCE', ['fortinet', 'fortigate', 'ssl vpn'], True, True),
        'CVE-2023-34362': CVEEntry('CVE-2023-34362', 'CRITICAL', 9.8, 'MOVEit Transfer SQLi RCE', ['moveit', 'progress'], True, True),
        'CVE-2023-35078': CVEEntry('CVE-2023-35078', 'CRITICAL', 10.0, 'Ivanti EPMM Auth Bypass', ['ivanti', 'mobileiron', 'epmm'], True, True),
        'CVE-2023-42793': CVEEntry('CVE-2023-42793', 'CRITICAL', 9.8, 'TeamCity Auth Bypass RCE', ['teamcity', 'jetbrains'], True, True),
        'CVE-2023-29357': CVEEntry('CVE-2023-29357', 'CRITICAL', 9.8, 'SharePoint Privilege Escalation', ['sharepoint', 'microsoft'], True, True),
        'CVE-2023-29360': CVEEntry('CVE-2023-29360', 'CRITICAL', 8.4, 'Windows TPM Driver Elevation', ['windows', 'tpm'], True, True),
        'CVE-2023-36884': CVEEntry('CVE-2023-36884', 'HIGH', 8.3, 'Office HTML RCE', ['office', 'microsoft', 'word'], True, True),
        'CVE-2023-38831': CVEEntry('CVE-2023-38831', 'HIGH', 7.8, 'WinRAR RCE', ['winrar', 'rar'], True, True),
        'CVE-2023-23397': CVEEntry('CVE-2023-23397', 'CRITICAL', 9.8, 'Outlook NTLM Relay', ['outlook', 'microsoft', 'exchange'], True, True),
        'CVE-2023-21716': CVEEntry('CVE-2023-21716', 'CRITICAL', 9.8, 'Word RTF Heap Corruption RCE', ['word', 'office', 'microsoft'], True, True),
        'CVE-2023-28252': CVEEntry('CVE-2023-28252', 'HIGH', 7.8, 'Windows CLFS Privilege Escalation', ['windows', 'clfs'], True, True),

        # More SSH vulnerabilities
        'CVE-2023-38408': CVEEntry('CVE-2023-38408', 'CRITICAL', 9.8, 'OpenSSH ssh-agent RCE', ['openssh', 'ssh-agent'], True, True),
        'CVE-2023-48795': CVEEntry('CVE-2023-48795', 'MEDIUM', 5.9, 'SSH Terrapin Attack', ['openssh', 'ssh', 'paramiko', 'putty'], True, False),
        'CVE-2020-15778': CVEEntry('CVE-2020-15778', 'HIGH', 7.8, 'OpenSSH scp Command Injection', ['openssh', 'scp'], True, True),
        'CVE-2019-6111': CVEEntry('CVE-2019-6111', 'MEDIUM', 5.9, 'OpenSSH scp Client File Write', ['openssh', 'scp'], True, False),
        'CVE-2018-20685': CVEEntry('CVE-2018-20685', 'MEDIUM', 5.3, 'OpenSSH scp Client Directory Traversal', ['openssh'], True, False),

        # Web Server vulnerabilities
        'CVE-2023-25690': CVEEntry('CVE-2023-25690', 'CRITICAL', 9.8, 'Apache HTTP Request Smuggling', ['apache', 'mod_proxy'], True, True),
        'CVE-2023-27522': CVEEntry('CVE-2023-27522', 'HIGH', 7.5, 'Apache mod_proxy_uwsgi HTTP Response Splitting', ['apache'], True, False),
        'CVE-2022-31813': CVEEntry('CVE-2022-31813', 'CRITICAL', 9.8, 'Apache mod_proxy X-Forwarded-For', ['apache', 'mod_proxy'], True, False),
        'CVE-2022-22720': CVEEntry('CVE-2022-22720', 'CRITICAL', 9.8, 'Apache HTTP Request Smuggling', ['apache/2.4.52', 'apache'], True, True),
        'CVE-2022-22719': CVEEntry('CVE-2022-22719', 'HIGH', 7.5, 'Apache mod_lua DoS', ['apache'], True, False),
        'CVE-2022-22721': CVEEntry('CVE-2022-22721', 'CRITICAL', 9.8, 'Apache mod_sed Buffer Overflow', ['apache'], True, False),
        'CVE-2021-44790': CVEEntry('CVE-2021-44790', 'CRITICAL', 9.8, 'Apache mod_lua Buffer Overflow', ['apache'], True, True),
        'CVE-2021-40438': CVEEntry('CVE-2021-40438', 'CRITICAL', 9.0, 'Apache mod_proxy SSRF', ['apache', 'mod_proxy'], True, True),
        'CVE-2021-39275': CVEEntry('CVE-2021-39275', 'CRITICAL', 9.8, 'Apache ap_escape_quotes Buffer Overflow', ['apache'], True, False),
        'CVE-2021-26691': CVEEntry('CVE-2021-26691', 'CRITICAL', 9.8, 'Apache mod_session Heap Overflow', ['apache'], True, False),
        'CVE-2020-11984': CVEEntry('CVE-2020-11984', 'CRITICAL', 9.8, 'Apache mod_proxy_uwsgi Buffer Overflow', ['apache'], True, True),
        'CVE-2019-0211': CVEEntry('CVE-2019-0211', 'HIGH', 7.8, 'Apache MPM Privilege Escalation', ['apache/2.4'], True, True),
        'CVE-2022-41741': CVEEntry('CVE-2022-41741', 'HIGH', 7.8, 'nginx mp4 Module Memory Corruption', ['nginx'], True, True),
        'CVE-2022-41742': CVEEntry('CVE-2022-41742', 'HIGH', 7.8, 'nginx mp4 Module Memory Disclosure', ['nginx'], True, False),
        'CVE-2021-23017': CVEEntry('CVE-2021-23017', 'CRITICAL', 9.4, 'nginx DNS Resolver Off-by-One', ['nginx'], True, True),
        'CVE-2019-20372': CVEEntry('CVE-2019-20372', 'MEDIUM', 5.3, 'nginx HTTP Request Smuggling', ['nginx'], True, False),
        'CVE-2017-7529': CVEEntry('CVE-2017-7529', 'HIGH', 7.5, 'nginx Range Filter Integer Overflow', ['nginx'], True, True),

        # Database vulnerabilities
        'CVE-2023-22527': CVEEntry('CVE-2023-22527', 'CRITICAL', 10.0, 'Confluence Template Injection RCE', ['confluence'], True, True),
        'CVE-2022-1292': CVEEntry('CVE-2022-1292', 'CRITICAL', 9.8, 'OpenSSL c_rehash Command Injection', ['openssl'], True, True),
        'CVE-2022-0778': CVEEntry('CVE-2022-0778', 'HIGH', 7.5, 'OpenSSL BN_mod_sqrt Infinite Loop', ['openssl'], True, False),
        'CVE-2021-3711': CVEEntry('CVE-2021-3711', 'CRITICAL', 9.8, 'OpenSSL SM2 Buffer Overflow', ['openssl'], True, True),
        'CVE-2020-1938': CVEEntry('CVE-2020-1938', 'CRITICAL', 9.8, 'Apache Tomcat AJP Ghostcat', ['tomcat', 'ajp'], True, True),
        'CVE-2019-17558': CVEEntry('CVE-2019-17558', 'HIGH', 7.5, 'Apache Solr RCE', ['solr', 'apache'], True, True),
        'CVE-2019-12409': CVEEntry('CVE-2019-12409', 'CRITICAL', 9.8, 'Apache Solr JMX RCE', ['solr'], True, True),
        'CVE-2019-0192': CVEEntry('CVE-2019-0192', 'CRITICAL', 9.8, 'Apache Solr ConfigAPI RCE', ['solr'], True, True),
        'CVE-2023-36664': CVEEntry('CVE-2023-36664', 'CRITICAL', 9.8, 'Ghostscript Command Injection', ['ghostscript', 'imagemagick'], True, True),
        'CVE-2023-38545': CVEEntry('CVE-2023-38545', 'CRITICAL', 9.8, 'curl SOCKS5 Heap Overflow', ['curl', 'libcurl'], True, True),
        'CVE-2023-38546': CVEEntry('CVE-2023-38546', 'LOW', 3.7, 'curl Cookie Injection', ['curl'], True, False),

        # Container/Kubernetes vulnerabilities
        'CVE-2024-21626': CVEEntry('CVE-2024-21626', 'CRITICAL', 8.6, 'runc Container Escape', ['docker', 'kubernetes', 'runc', 'container'], True, True),
        'CVE-2022-0185': CVEEntry('CVE-2022-0185', 'HIGH', 8.4, 'Linux Kernel Heap Overflow Container Escape', ['linux', 'kernel', 'container'], True, True),
        'CVE-2022-0492': CVEEntry('CVE-2022-0492', 'HIGH', 7.8, 'Linux cgroups Container Escape', ['linux', 'cgroups', 'container'], True, True),
        'CVE-2021-25741': CVEEntry('CVE-2021-25741', 'HIGH', 8.1, 'Kubernetes Symlink Exchange', ['kubernetes', 'k8s'], True, True),
        'CVE-2020-8554': CVEEntry('CVE-2020-8554', 'MEDIUM', 5.0, 'Kubernetes Man-in-the-Middle', ['kubernetes'], True, False),
        'CVE-2018-1002105': CVEEntry('CVE-2018-1002105', 'CRITICAL', 9.8, 'Kubernetes Privilege Escalation', ['kubernetes', 'k8s'], True, True),

        # More Windows vulnerabilities
        'CVE-2022-41040': CVEEntry('CVE-2022-41040', 'HIGH', 8.8, 'Exchange Server SSRF (ProxyNotShell)', ['exchange', 'microsoft'], True, True),
        'CVE-2022-41082': CVEEntry('CVE-2022-41082', 'HIGH', 8.8, 'Exchange Server RCE (ProxyNotShell)', ['exchange', 'microsoft'], True, True),
        'CVE-2022-30190': CVEEntry('CVE-2022-30190', 'HIGH', 7.8, 'Microsoft Follina MSDT RCE', ['windows', 'office', 'msdt'], True, True),
        'CVE-2022-26925': CVEEntry('CVE-2022-26925', 'HIGH', 8.1, 'Windows LSA Spoofing (PetitPotam)', ['windows', 'lsa', 'active directory'], True, True),
        'CVE-2022-26923': CVEEntry('CVE-2022-26923', 'HIGH', 8.8, 'Active Directory Certifried', ['windows', 'active directory', 'adcs'], True, True),
        'CVE-2021-42278': CVEEntry('CVE-2021-42278', 'HIGH', 8.8, 'Active Directory sAMAccountName Spoofing', ['windows', 'active directory'], True, True),
        'CVE-2021-42287': CVEEntry('CVE-2021-42287', 'HIGH', 8.8, 'Active Directory noPac', ['windows', 'active directory', 'kerberos'], True, True),
        'CVE-2021-36942': CVEEntry('CVE-2021-36942', 'HIGH', 7.5, 'Windows LSA Spoofing (PetitPotam)', ['windows', 'lsa'], True, True),
        'CVE-2021-1675': CVEEntry('CVE-2021-1675', 'HIGH', 8.8, 'Windows Print Spooler RCE', ['windows', 'print spooler'], True, True),
        'CVE-2020-16898': CVEEntry('CVE-2020-16898', 'CRITICAL', 9.8, 'Windows TCP/IP RCE (Bad Neighbor)', ['windows', 'tcp/ip', 'icmpv6'], True, True),
        'CVE-2020-1350': CVEEntry('CVE-2020-1350', 'CRITICAL', 10.0, 'Windows DNS Server RCE (SIGRed)', ['windows', 'dns'], True, True),
        'CVE-2019-1040': CVEEntry('CVE-2019-1040', 'HIGH', 8.1, 'Windows NTLM Relay', ['windows', 'ntlm'], True, True),
        'CVE-2019-1322': CVEEntry('CVE-2019-1322', 'HIGH', 7.8, 'Windows Elevation of Privilege', ['windows'], True, True),
        'CVE-2019-1405': CVEEntry('CVE-2019-1405', 'HIGH', 7.8, 'Windows UPnP Elevation of Privilege', ['windows'], True, True),

        # Linux kernel vulnerabilities
        'CVE-2024-1086': CVEEntry('CVE-2024-1086', 'HIGH', 7.8, 'Linux Kernel nf_tables Use-After-Free', ['linux', 'kernel', 'netfilter'], True, True),
        'CVE-2023-32233': CVEEntry('CVE-2023-32233', 'HIGH', 7.8, 'Linux Kernel Netfilter Use-After-Free', ['linux', 'kernel'], True, True),
        'CVE-2023-0386': CVEEntry('CVE-2023-0386', 'HIGH', 7.8, 'Linux Kernel OverlayFS Privilege Escalation', ['linux', 'kernel', 'overlayfs'], True, True),
        'CVE-2022-34918': CVEEntry('CVE-2022-34918', 'HIGH', 7.8, 'Linux Kernel Netfilter Heap Buffer Overflow', ['linux', 'kernel'], True, True),
        'CVE-2022-32250': CVEEntry('CVE-2022-32250', 'HIGH', 7.8, 'Linux Kernel Netfilter Use-After-Free', ['linux', 'kernel'], True, True),
        'CVE-2022-2588': CVEEntry('CVE-2022-2588', 'HIGH', 7.8, 'Linux Kernel cls_route Use-After-Free', ['linux', 'kernel'], True, True),
        'CVE-2022-2586': CVEEntry('CVE-2022-2586', 'HIGH', 7.8, 'Linux Kernel nft_object Use-After-Free', ['linux', 'kernel'], True, True),
        'CVE-2022-0847': CVEEntry('CVE-2022-0847', 'HIGH', 7.8, 'Dirty Pipe Linux Kernel Arbitrary File Overwrite', ['linux', 'kernel'], True, True),
        'CVE-2022-0995': CVEEntry('CVE-2022-0995', 'HIGH', 7.8, 'Linux Kernel watch_queue Out-of-Bounds Write', ['linux', 'kernel'], True, True),
        'CVE-2021-4154': CVEEntry('CVE-2021-4154', 'HIGH', 8.8, 'Linux Kernel cgroups Use-After-Free', ['linux', 'kernel'], True, True),
        'CVE-2021-3493': CVEEntry('CVE-2021-3493', 'HIGH', 7.8, 'Linux Kernel OverlayFS Privilege Escalation', ['linux', 'kernel', 'ubuntu'], True, True),
        'CVE-2021-3156': CVEEntry('CVE-2021-3156', 'HIGH', 7.8, 'sudo Baron Samedit Heap Overflow', ['sudo', 'linux'], True, True),
        'CVE-2021-22555': CVEEntry('CVE-2021-22555', 'HIGH', 7.8, 'Linux Kernel Netfilter Heap Out-of-Bounds Write', ['linux', 'kernel'], True, True),
        'CVE-2019-13272': CVEEntry('CVE-2019-13272', 'HIGH', 7.8, 'Linux Kernel ptrace Privilege Escalation', ['linux', 'kernel'], True, True),
        'CVE-2019-14287': CVEEntry('CVE-2019-14287', 'HIGH', 7.8, 'sudo User ID Bypass', ['sudo', 'linux'], True, True),
        'CVE-2017-16995': CVEEntry('CVE-2017-16995', 'HIGH', 7.8, 'Linux Kernel eBPF Privilege Escalation', ['linux', 'kernel'], True, True),
        'CVE-2016-5195': CVEEntry('CVE-2016-5195', 'HIGH', 7.8, 'Dirty COW Linux Kernel Race Condition', ['linux', 'kernel'], True, True),

        # Network device vulnerabilities
        'CVE-2023-28461': CVEEntry('CVE-2023-28461', 'CRITICAL', 9.8, 'Array Networks SSL VPN RCE', ['array networks', 'ssl vpn'], True, True),
        'CVE-2023-27350': CVEEntry('CVE-2023-27350', 'CRITICAL', 9.8, 'PaperCut MF/NG RCE', ['papercut'], True, True),
        'CVE-2022-40684': CVEEntry('CVE-2022-40684', 'CRITICAL', 9.8, 'FortiOS Auth Bypass', ['fortinet', 'fortigate', 'fortios'], True, True),
        'CVE-2022-42475': CVEEntry('CVE-2022-42475', 'CRITICAL', 9.8, 'FortiOS SSL-VPN Heap Overflow', ['fortinet', 'fortigate'], True, True),
        'CVE-2022-22954': CVEEntry('CVE-2022-22954', 'CRITICAL', 9.8, 'VMware Workspace ONE Access RCE', ['vmware', 'workspace one'], True, True),
        'CVE-2022-22960': CVEEntry('CVE-2022-22960', 'HIGH', 7.8, 'VMware Workspace ONE Privilege Escalation', ['vmware'], True, True),
        'CVE-2021-22005': CVEEntry('CVE-2021-22005', 'CRITICAL', 9.8, 'VMware vCenter File Upload RCE', ['vmware', 'vcenter'], True, True),
        'CVE-2021-21985': CVEEntry('CVE-2021-21985', 'CRITICAL', 9.8, 'VMware vCenter VSAN RCE', ['vmware', 'vcenter'], True, True),
        'CVE-2021-21972': CVEEntry('CVE-2021-21972', 'CRITICAL', 9.8, 'VMware vCenter File Upload RCE', ['vmware', 'vcenter'], True, True),
        'CVE-2020-3992': CVEEntry('CVE-2020-3992', 'CRITICAL', 9.8, 'VMware ESXi OpenSLP Heap Overflow', ['vmware', 'esxi'], True, True),
        'CVE-2021-44142': CVEEntry('CVE-2021-44142', 'CRITICAL', 9.9, 'Samba vfs_fruit RCE', ['samba', 'smb'], True, True),
        'CVE-2017-7494': CVEEntry('CVE-2017-7494', 'CRITICAL', 9.8, 'Samba SambaCry RCE', ['samba', 'smb'], True, True),

        # Web application vulnerabilities
        'CVE-2023-50164': CVEEntry('CVE-2023-50164', 'CRITICAL', 9.8, 'Apache Struts File Upload RCE', ['struts', 'apache'], True, True),
        'CVE-2023-46604': CVEEntry('CVE-2023-46604', 'CRITICAL', 10.0, 'Apache ActiveMQ RCE', ['activemq', 'apache'], True, True),
        'CVE-2023-25157': CVEEntry('CVE-2023-25157', 'CRITICAL', 9.8, 'GeoServer OGC Filter SQLi RCE', ['geoserver'], True, True),
        'CVE-2022-22963': CVEEntry('CVE-2022-22963', 'CRITICAL', 9.8, 'Spring Cloud Function SpEL RCE', ['spring', 'spring cloud'], True, True),
        'CVE-2022-1388': CVEEntry('CVE-2022-1388', 'CRITICAL', 9.8, 'F5 BIG-IP iControl REST Auth Bypass', ['f5', 'big-ip'], True, True),
        'CVE-2021-25646': CVEEntry('CVE-2021-25646', 'CRITICAL', 9.8, 'Apache Druid RCE', ['druid', 'apache'], True, True),
        'CVE-2020-17530': CVEEntry('CVE-2020-17530', 'CRITICAL', 9.8, 'Apache Struts OGNL RCE', ['struts', 'apache'], True, True),
        'CVE-2020-9484': CVEEntry('CVE-2020-9484', 'HIGH', 7.0, 'Apache Tomcat Session Deserialization RCE', ['tomcat', 'apache'], True, True),
        'CVE-2019-3396': CVEEntry('CVE-2019-3396', 'CRITICAL', 9.8, 'Confluence Widget Connector RCE', ['confluence', 'atlassian'], True, True),
        'CVE-2018-11776': CVEEntry('CVE-2018-11776', 'CRITICAL', 9.8, 'Apache Struts namespace RCE', ['struts'], True, True),
        'CVE-2017-9805': CVEEntry('CVE-2017-9805', 'HIGH', 8.1, 'Apache Struts REST Plugin XStream RCE', ['struts'], True, True),
        'CVE-2017-5638': CVEEntry('CVE-2017-5638', 'CRITICAL', 10.0, 'Apache Struts Content-Type RCE', ['struts'], True, True),
        'CVE-2017-12617': CVEEntry('CVE-2017-12617', 'HIGH', 8.1, 'Apache Tomcat PUT Method RCE', ['tomcat'], True, True),
        'CVE-2016-4437': CVEEntry('CVE-2016-4437', 'HIGH', 8.1, 'Apache Shiro RememberMe Deserialization', ['shiro', 'apache'], True, True),
        'CVE-2015-4852': CVEEntry('CVE-2015-4852', 'CRITICAL', 9.8, 'Oracle WebLogic T3 Deserialization', ['weblogic', 'oracle'], True, True),

        # CMS vulnerabilities
        'CVE-2023-30777': CVEEntry('CVE-2023-30777', 'HIGH', 8.8, 'WordPress Advanced Custom Fields XSS to RCE', ['wordpress'], True, True),
        'CVE-2023-2982': CVEEntry('CVE-2023-2982', 'CRITICAL', 9.8, 'WordPress Social Login Auth Bypass', ['wordpress'], True, True),
        'CVE-2022-0739': CVEEntry('CVE-2022-0739', 'CRITICAL', 9.8, 'BookingPress WordPress SQLi', ['wordpress'], True, True),
        'CVE-2021-44228': CVEEntry('CVE-2021-44228', 'CRITICAL', 10.0, 'Log4j JNDI RCE (Log4Shell)', ['log4j', 'java'], True, True),
        'CVE-2021-24145': CVEEntry('CVE-2021-24145', 'CRITICAL', 9.8, 'WordPress Modern Events Calendar RCE', ['wordpress'], True, True),
        'CVE-2020-36326': CVEEntry('CVE-2020-36326', 'CRITICAL', 9.8, 'PHPUnit eval-stdin RCE', ['phpunit', 'php'], True, True),
        'CVE-2019-6340': CVEEntry('CVE-2019-6340', 'CRITICAL', 9.8, 'Drupal REST API RCE', ['drupal'], True, True),
        'CVE-2018-7600': CVEEntry('CVE-2018-7600', 'CRITICAL', 9.8, 'Drupalgeddon 2 RCE', ['drupal'], True, True),
        'CVE-2017-8917': CVEEntry('CVE-2017-8917', 'CRITICAL', 9.8, 'Joomla SQL Injection', ['joomla'], True, True),

        # SSH vulnerabilities
        'CVE-2016-0777': CVEEntry('CVE-2016-0777', 'HIGH', 8.1, 'OpenSSH Roaming Memory Leak', ['openssh 5.', 'openssh 6.', 'openssh 7.0', 'openssh 7.1'], True, True),
        'CVE-2016-10009': CVEEntry('CVE-2016-10009', 'HIGH', 7.3, 'OpenSSH Agent Forwarding RCE', ['openssh 7.', 'openssh 6.'], True, False),
        'CVE-2016-10010': CVEEntry('CVE-2016-10010', 'HIGH', 7.0, 'OpenSSH Privilege Escalation', ['openssh 7.'], True, False),
        'CVE-2015-5600': CVEEntry('CVE-2015-5600', 'HIGH', 8.5, 'OpenSSH MaxAuthTries Bypass', ['openssh 6.'], True, True),
        'CVE-2018-15473': CVEEntry('CVE-2018-15473', 'MEDIUM', 5.3, 'OpenSSH User Enumeration', ['openssh'], True, True),

        # Web server vulnerabilities
        'CVE-2017-3167': CVEEntry('CVE-2017-3167', 'HIGH', 7.5, 'Apache Authentication Bypass', ['apache/2.2', 'apache'], True, False),
        'CVE-2017-3169': CVEEntry('CVE-2017-3169', 'HIGH', 7.5, 'Apache mod_ssl NULL Pointer', ['apache/2.2'], True, False),
        'CVE-2019-0211': CVEEntry('CVE-2019-0211', 'HIGH', 7.8, 'Apache Privilege Escalation', ['apache/2.4'], True, True),
        'CVE-2013-2028': CVEEntry('CVE-2013-2028', 'HIGH', 7.5, 'nginx Chunked Transfer DoS', ['nginx/1.0', 'nginx/1.1', 'nginx/1.2', 'nginx/1.3'], True, True),
        'CVE-2017-7269': CVEEntry('CVE-2017-7269', 'CRITICAL', 9.8, 'IIS 6.0 WebDAV RCE', ['iis/6', 'iis 6'], True, True),
        'CVE-2010-3972': CVEEntry('CVE-2010-3972', 'HIGH', 7.5, 'IIS FTP Service DoS', ['iis/7'], True, False),

        # Database vulnerabilities
        'CVE-2012-2122': CVEEntry('CVE-2012-2122', 'HIGH', 7.5, 'MySQL Auth Bypass', ['mysql 5.1', 'mysql 5.5', 'mariadb'], True, True),
        'CVE-2016-6662': CVEEntry('CVE-2016-6662', 'CRITICAL', 9.8, 'MySQL Remote Root RCE', ['mysql 5.5', 'mysql 5.6', 'mysql 5.7', 'mariadb'], True, True),
        'CVE-2017-3600': CVEEntry('CVE-2017-3600', 'HIGH', 7.5, 'MySQL Client mysqldump RCE', ['mysql 5.6', 'mysql 5.7'], True, False),
        'CVE-2020-2574': CVEEntry('CVE-2020-2574', 'MEDIUM', 5.9, 'MySQL C API Buffer Overflow', ['mysql'], True, False),
        'CVE-2019-2503': CVEEntry('CVE-2019-2503', 'MEDIUM', 6.4, 'MySQL Server Vulnerability', ['mysql 5.7', 'mysql 8.0'], True, False),

        # Redis vulnerabilities
        'CVE-2015-8080': CVEEntry('CVE-2015-8080', 'HIGH', 7.5, 'Redis Lua Sandbox Escape', ['redis 2.', 'redis 3.'], True, True),
        'CVE-2016-8339': CVEEntry('CVE-2016-8339', 'HIGH', 7.5, 'Redis CONFIG SET Buffer Overflow', ['redis 3.'], True, False),
        'CVE-2018-11218': CVEEntry('CVE-2018-11218', 'CRITICAL', 9.8, 'Redis Lua RCE', ['redis 3.', 'redis 4.'], True, True),
        'CVE-2018-11219': CVEEntry('CVE-2018-11219', 'HIGH', 7.5, 'Redis Integer Overflow', ['redis 3.', 'redis 4.'], True, False),
        'CVE-2020-14147': CVEEntry('CVE-2020-14147', 'HIGH', 7.7, 'Redis Integer Overflow DoS', ['redis 5.', 'redis 6.'], True, False),
        'CVE-2022-24735': CVEEntry('CVE-2022-24735', 'HIGH', 7.5, 'Redis Lua Script RCE', ['redis 7.'], True, True),

        # FTP vulnerabilities
        'CVE-2010-4221': CVEEntry('CVE-2010-4221', 'CRITICAL', 10.0, 'ProFTPD Telnet IAC RCE', ['proftpd 1.3.3'], True, True),
        'CVE-2015-3306': CVEEntry('CVE-2015-3306', 'CRITICAL', 10.0, 'ProFTPD mod_copy RCE', ['proftpd 1.3.5'], True, True),
        'CVE-2011-2523': CVEEntry('CVE-2011-2523', 'CRITICAL', 10.0, 'vsftpd Backdoor', ['vsftpd 2.3.4'], True, True),

        # Mail server vulnerabilities
        'CVE-2019-15846': CVEEntry('CVE-2019-15846', 'CRITICAL', 9.8, 'Exim RCE', ['exim 4.87', 'exim 4.88', 'exim 4.89', 'exim 4.90', 'exim 4.91'], True, True),
        'CVE-2019-16928': CVEEntry('CVE-2019-16928', 'CRITICAL', 9.8, 'Exim Heap Overflow RCE', ['exim 4.92'], True, True),
        'CVE-2020-35512': CVEEntry('CVE-2020-35512', 'MEDIUM', 5.5, 'Postfix Race Condition', ['postfix'], True, False),

        # Elasticsearch
        'CVE-2015-1427': CVEEntry('CVE-2015-1427', 'CRITICAL', 9.8, 'Elasticsearch Groovy RCE', ['elasticsearch 1.'], True, True),
        'CVE-2018-3831': CVEEntry('CVE-2018-3831', 'HIGH', 7.5, 'Elasticsearch Field Disclosure', ['elasticsearch 6.'], True, False),
        'CVE-2014-3120': CVEEntry('CVE-2014-3120', 'CRITICAL', 9.8, 'Elasticsearch MVEL RCE', ['elasticsearch 1.1', 'elasticsearch 1.0'], True, True),

        # MongoDB
        'CVE-2017-2665': CVEEntry('CVE-2017-2665', 'HIGH', 7.5, 'MongoDB Exposure', ['mongodb 3.'], True, False),
        'CVE-2015-1609': CVEEntry('CVE-2015-1609', 'MEDIUM', 5.0, 'MongoDB Auth Bypass', ['mongodb 2.6', 'mongodb 3.0'], True, True),

        # PostgreSQL
        'CVE-2019-9193': CVEEntry('CVE-2019-9193', 'CRITICAL', 9.8, 'PostgreSQL COPY FROM PROGRAM', ['postgresql 9.3', 'postgresql 9.4', 'postgresql 9.5', 'postgresql 9.6', 'postgresql 10', 'postgresql 11'], True, True),
        'CVE-2018-1058': CVEEntry('CVE-2018-1058', 'HIGH', 7.5, 'PostgreSQL Search Path Injection', ['postgresql'], True, False),

        # VNC
        'CVE-2019-15678': CVEEntry('CVE-2019-15678', 'CRITICAL', 9.8, 'TightVNC Heap Buffer Overflow', ['vnc', 'tightvnc'], True, True),
        'CVE-2018-7225': CVEEntry('CVE-2018-7225', 'CRITICAL', 9.8, 'libvncserver RCE', ['vnc'], True, True),

        # Telnet
        'CVE-2020-10188': CVEEntry('CVE-2020-10188', 'CRITICAL', 9.8, 'Telnetd RCE', ['telnet', 'telnetd'], True, True),

        # General services
        'CVE-2014-6271': CVEEntry('CVE-2014-6271', 'CRITICAL', 9.8, 'Shellshock Bash RCE', ['bash', 'cgi', 'apache'], True, True),
        'CVE-2014-7169': CVEEntry('CVE-2014-7169', 'CRITICAL', 9.8, 'Shellshock Bash RCE (bypass)', ['bash', 'cgi'], True, True),
    }

    def __init__(self):
        self.matched_cves = []

    def search_cves(self, query: str) -> List[Dict]:
        """Search CVEs by service/version string"""
        query_lower = query.lower()
        results = []
        seen_cves = set()

        # Extract service name from query (first word usually)
        query_parts = query_lower.split()
        service_name = query_parts[0] if query_parts else ''

        # Build expanded search terms using service mapping
        search_terms = [query_lower]
        if service_name in self.SERVICE_PRODUCT_MAP:
            search_terms.extend(self.SERVICE_PRODUCT_MAP[service_name])

        # Also try to extract server info from banner-like strings
        # e.g., "Server: Apache/2.4.49" -> apache
        for server_keyword in ['server:', 'apache', 'nginx', 'iis', 'tomcat', 'express', 'node']:
            if server_keyword in query_lower:
                # Extract version-like info
                import re
                version_match = re.search(r'(apache|nginx|iis|tomcat|express|node)[/\s]*(\d+\.?\d*\.?\d*)?', query_lower)
                if version_match:
                    search_terms.append(version_match.group(1))
                    if version_match.group(2):
                        search_terms.append(f"{version_match.group(1)}/{version_match.group(2)}")

        for cve_id, cve in self.CVE_DATABASE.items():
            if cve_id in seen_cves:
                continue
            for product in cve.affected_products:
                product_lower = product.lower()
                matched = False
                for term in search_terms:
                    if product_lower in term or term in product_lower:
                        matched = True
                        break
                if matched:
                    results.append(asdict(cve))
                    seen_cves.add(cve_id)
                    break

        # Sort by CVSS score
        results.sort(key=lambda x: x['cvss'], reverse=True)
        self.matched_cves.extend(results)
        return results

    def get_cve(self, cve_id: str) -> Optional[Dict]:
        """Get specific CVE details"""
        cve = self.CVE_DATABASE.get(cve_id.upper())
        return asdict(cve) if cve else None

    def match_service(self, service: str, version: str, banner: str = '') -> List[Dict]:
        """Match CVEs for a specific service"""
        # Parse server from banner if available (e.g., "Server: Apache/2.4.49")
        extracted_server = ''
        if banner:
            import re
            # Look for Server header pattern
            server_match = re.search(r'server[:\s]+([^\r\n]+)', banner, re.IGNORECASE)
            if server_match:
                extracted_server = server_match.group(1).strip()
            # Also look for product/version patterns in banner
            product_match = re.search(r'(apache|nginx|iis|tomcat|express|node\.?js|php|python|java|spring)[/\s]*(\d+\.?\d*\.?\d*)?', banner, re.IGNORECASE)
            if product_match:
                extracted_server = f"{product_match.group(1)} {product_match.group(2) or ''}"

        search_str = f"{service} {version} {banner} {extracted_server}".strip()
        return self.search_cves(search_str)

    def get_critical_cves(self) -> List[Dict]:
        """Get all critical CVEs"""
        return [asdict(cve) for cve in self.CVE_DATABASE.values() if cve.severity == 'CRITICAL']

    def get_exploitable_cves(self) -> List[Dict]:
        """Get all CVEs with known exploits"""
        return [asdict(cve) for cve in self.CVE_DATABASE.values() if cve.exploit_available]

    def get_stats(self) -> Dict:
        """Get CVE database statistics"""
        total = len(self.CVE_DATABASE)
        critical = sum(1 for c in self.CVE_DATABASE.values() if c.severity == 'CRITICAL')
        high = sum(1 for c in self.CVE_DATABASE.values() if c.severity == 'HIGH')
        exploitable = sum(1 for c in self.CVE_DATABASE.values() if c.exploit_available)

        return {
            'total_cves': total,
            'critical': critical,
            'high': high,
            'medium': total - critical - high,
            'exploitable': exploitable,
            'matched_this_session': len(self.matched_cves)
        }


if __name__ == '__main__':
    import sys
    intel = CVEIntel()
    query = sys.argv[1] if len(sys.argv) > 1 else 'apache'
    print(f"Searching CVEs for: {query}")
    results = intel.search_cves(query)
    print(f"\nFound {len(results)} CVEs:\n")
    for cve in results[:10]:
        print(f"  {cve['cve_id']} [{cve['severity']}] CVSS: {cve['cvss']}")
        print(f"    {cve['description']}")
        print(f"    Exploit Available: {'Yes' if cve['exploit_available'] else 'No'}\n")
