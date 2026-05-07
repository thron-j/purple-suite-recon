#!/usr/bin/env python3
"""
deep_scanner.py - Real Port Scanner with Service Detection
Performs actual TCP connect scans with banner grabbing
Includes stealth/evasion capabilities for authorized testing
"""

import socket
import ssl
import struct
import threading
import re
import random
import time
from datetime import datetime
from typing import Dict, List, Any, Optional, Tuple
from dataclasses import dataclass, asdict, field
from concurrent.futures import ThreadPoolExecutor, as_completed


###############################################################################
# UTILITY FUNCTIONS
###############################################################################

def clean_target(target: str) -> str:
    """
    Clean a target string by removing protocol, path, port, and whitespace.
    Handles: https://example.com:8080/path -> example.com
    """
    if not target:
        return ""
    # Remove protocol
    clean = target.replace('https://', '').replace('http://', '')
    # Remove path
    clean = clean.split('/')[0]
    # Remove port
    clean = clean.split(':')[0]
    # Strip whitespace
    return clean.strip()


def safe_resolve(target: str) -> str:
    """
    Safely resolve a hostname to IP, handling URLs and errors.
    Returns the IP or the original target if resolution fails.
    """
    clean = clean_target(target)
    if not clean:
        return target
    try:
        return socket.gethostbyname(clean)
    except (socket.gaierror, socket.error, OSError):
        return clean


###############################################################################
# STEALTH / EVASION ENGINE
###############################################################################

@dataclass
class StealthProfile:
    """Stealth scanning configuration"""
    name: str
    description: str
    min_delay: float          # Min delay between probes (seconds)
    max_delay: float          # Max delay between probes
    timeout: float            # Connection timeout
    max_threads: int          # Max concurrent connections
    randomize_ports: bool     # Randomize port scan order
    spoof_user_agent: bool    # Rotate user agents
    max_rps: float            # Max requests per second
    jitter: float             # Timing jitter (0-1)


STEALTH_PROFILES = {
    'paranoid': StealthProfile(
        name='paranoid', description='Maximum stealth - extremely slow',
        min_delay=15.0, max_delay=30.0, timeout=10.0, max_threads=1,
        randomize_ports=True, spoof_user_agent=True, max_rps=0.1, jitter=0.5
    ),
    'sneaky': StealthProfile(
        name='sneaky', description='High stealth - evades most IDS',
        min_delay=5.0, max_delay=15.0, timeout=8.0, max_threads=2,
        randomize_ports=True, spoof_user_agent=True, max_rps=0.5, jitter=0.4
    ),
    'polite': StealthProfile(
        name='polite', description='Moderate stealth - balanced',
        min_delay=1.0, max_delay=3.0, timeout=5.0, max_threads=5,
        randomize_ports=True, spoof_user_agent=True, max_rps=2.0, jitter=0.3
    ),
    'normal': StealthProfile(
        name='normal', description='Standard scan - some evasion',
        min_delay=0.05, max_delay=0.2, timeout=3.0, max_threads=30,
        randomize_ports=True, spoof_user_agent=True, max_rps=20.0, jitter=0.2
    ),
    'aggressive': StealthProfile(
        name='aggressive', description='Fast scan - no stealth',
        min_delay=0.0, max_delay=0.0, timeout=2.0, max_threads=100,
        randomize_ports=False, spoof_user_agent=False, max_rps=100.0, jitter=0.0
    ),
    'insane': StealthProfile(
        name='insane', description='Maximum speed - triggers alarms',
        min_delay=0.0, max_delay=0.0, timeout=1.0, max_threads=200,
        randomize_ports=False, spoof_user_agent=False, max_rps=500.0, jitter=0.0
    )
}

USER_AGENTS = [
    'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36',
    'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 Safari/605.1.15',
    'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:121.0) Gecko/20100101 Firefox/121.0',
    'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36',
    'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)',
    'Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)',
    'curl/8.0.1', 'python-requests/2.31.0', 'Wget/1.21',
]


class StealthEngine:
    """Handles stealth/evasion techniques"""

    def __init__(self, profile: str = 'normal'):
        self.profile = STEALTH_PROFILES.get(profile, STEALTH_PROFILES['normal'])
        self.request_count = 0
        self.start_time = time.time()
        self._lock = threading.Lock()

    def get_delay(self) -> float:
        """Calculate delay with jitter"""
        base = random.uniform(self.profile.min_delay, self.profile.max_delay)
        if self.profile.jitter > 0:
            base += base * self.profile.jitter * random.uniform(-1, 1)
        return max(0, base)

    def wait(self):
        """Apply rate limiting and delays"""
        with self._lock:
            # Rate limiting
            elapsed = time.time() - self.start_time
            if elapsed > 0:
                current_rps = self.request_count / elapsed
                if current_rps > self.profile.max_rps:
                    sleep_time = (self.request_count / self.profile.max_rps) - elapsed
                    if sleep_time > 0:
                        time.sleep(sleep_time)

            # Apply jittered delay
            delay = self.get_delay()
            if delay > 0:
                time.sleep(delay)

            self.request_count += 1

    def get_user_agent(self) -> str:
        """Get randomized user agent"""
        return random.choice(USER_AGENTS) if self.profile.spoof_user_agent else USER_AGENTS[0]

    def randomize_list(self, items: list) -> list:
        """Randomize order if profile requires"""
        if self.profile.randomize_ports:
            items = items.copy()
            random.shuffle(items)
        return items

    def get_threads(self) -> int:
        return self.profile.max_threads

    def get_timeout(self) -> float:
        return self.profile.timeout

@dataclass
class ServiceInfo:
    port: int
    service: str
    version: str
    banner: str
    state: str
    protocol: str
    risk: int
    cves: List[str] = field(default_factory=list)

@dataclass
class ScanResult:
    target: str
    ip: str
    timestamp: str
    services: List[Dict]
    os_fingerprint: Dict
    scan_time: float

class DeepScanner:
    # Common ports to scan
    # Top 100 most critical ports for penetration testing
    COMMON_PORTS = [
        21, 22, 23, 25, 53, 80, 110, 111, 113, 135, 139, 143, 179, 199,
        443, 445, 465, 514, 515, 548, 554, 587, 631, 646, 873, 990, 993,
        995, 1025, 1026, 1027, 1028, 1029, 1110, 1433, 1521, 1723, 1755,
        1900, 2000, 2001, 2049, 2121, 2717, 3000, 3128, 3306, 3389, 3986,
        4899, 5000, 5009, 5051, 5060, 5101, 5190, 5357, 5432, 5631, 5666,
        5800, 5900, 5901, 5985, 5986, 6000, 6001, 6379, 6646, 7070, 8000,
        8008, 8009, 8080, 8081, 8443, 8888, 9000, 9090, 9100, 9200, 9999,
        10000, 27017, 32768, 49152, 49153, 49154, 49155, 49156, 49157
    ]

    # Extended port list - 200+ ports for thorough scanning
    FULL_PORTS = COMMON_PORTS + [
        1, 7, 9, 13, 17, 19, 37, 42, 49, 69, 70, 79, 81, 82, 83, 84, 85,
        88, 89, 90, 99, 100, 106, 109, 119, 125, 144, 146, 161, 162, 163,
        164, 174, 194, 264, 389, 411, 443, 444, 458, 465, 500, 502, 512,
        513, 514, 524, 540, 541, 543, 544, 545, 546, 547, 554, 563, 593,
        616, 617, 625, 631, 636, 646, 648, 666, 667, 668, 683, 687, 691,
        700, 705, 711, 714, 720, 722, 726, 749, 765, 777, 783, 787, 800,
        801, 808, 843, 873, 880, 888, 898, 900, 901, 902, 903, 911, 912,
        981, 987, 990, 992, 993, 995, 999, 1000, 1001, 1007, 1010, 1023,
        1080, 1099, 1100, 1158, 1199, 1220, 1234, 1241, 1311, 1352, 1434,
        1443, 1494, 1500, 1533, 1581, 1582, 1583, 1594, 1600, 1641, 1658,
        1666, 1687, 1688, 1700, 1717, 1718, 1719, 1720, 1761, 1782, 1801,
        1805, 1812, 1839, 1840, 1862, 1863, 1864, 1875, 1883, 1900, 1914,
        1935, 1947, 1971, 1972, 1974, 1984, 1998, 1999, 2002, 2003, 2004,
        2005, 2006, 2007, 2008, 2009, 2010, 2013, 2020, 2021, 2022, 2030,
        2033, 2034, 2035, 2038, 2040, 2041, 2042, 2043, 2045, 2046, 2047,
        2048, 2065, 2068, 2082, 2083, 2086, 2087, 2095, 2096, 2099, 2100,
        2103, 2105, 2107, 2111, 2119, 2121, 2126, 2135, 2144, 2160, 2161,
        2170, 2179, 2190, 2196, 2200, 2222, 2251, 2260, 2288, 2301, 2323,
        2366, 2375, 2376, 2381, 2382, 2383, 2393, 2394, 2399, 2401, 2492,
        2500, 2522, 2525, 2557, 2601, 2602, 2604, 2605, 2607, 2608, 2638,
        2701, 2702, 2710, 2725, 2800, 2809, 2811, 2869, 2875, 2909, 2910,
        2920, 2967, 2968, 2998, 3001, 3003, 3005, 3006, 3011, 3013, 3017,
        3030, 3031, 3052, 3071, 3077, 3128, 3168, 3211, 3221, 3260, 3261,
        3268, 3269, 3283, 3300, 3301, 3306, 3322, 3323, 3324, 3333, 3351,
        3367, 3369, 3370, 3371, 3372, 3389, 3390, 3404, 3476, 3493, 3517,
        3527, 3546, 3551, 3580, 3659, 3689, 3690, 3703, 3737, 3766, 3784,
        3800, 3801, 3809, 3814, 3826, 3827, 3828, 3851, 3869, 3871, 3878,
        3880, 3889, 3905, 3914, 3918, 3920, 3945, 3971, 3986, 3995, 3998,
        4000, 4001, 4002, 4003, 4004, 4005, 4045, 4111, 4125, 4126, 4129,
        4224, 4242, 4279, 4321, 4343, 4443, 4444, 4445, 4446, 4449, 4550,
        4567, 4662, 4848, 4899, 4900, 4998, 5003, 5004, 5005, 5006, 5007,
        5008, 5050, 5054, 5080, 5087, 5100, 5102, 5120, 5200, 5214, 5221,
        5225, 5226, 5269, 5280, 5298, 5353, 5414, 5431, 5440, 5500, 5510,
        5544, 5550, 5555, 5560, 5566, 5601, 5631, 5633, 5666, 5672, 5678,
        5679, 5718, 5730, 5811, 5815, 5822, 5825, 5850, 5859, 5862, 5877,
        5902, 5903, 5904, 5906, 5907, 5910, 5911, 5915, 5922, 5925, 5950,
        5952, 5959, 5960, 5961, 5962, 5984, 5987, 5988, 5989, 5998, 5999,
        6002, 6003, 6004, 6005, 6006, 6007, 6009, 6025, 6059, 6066, 6100,
        6101, 6106, 6112, 6123, 6129, 6156, 6346, 6389, 6443, 6502, 6510,
        6543, 6547, 6565, 6566, 6567, 6580, 6646, 6666, 6667, 6668, 6669,
        6689, 6692, 6699, 6779, 6788, 6789, 6792, 6839, 6881, 6901, 6969,
        7000, 7001, 7002, 7004, 7007, 7019, 7025, 7071, 7100, 7103, 7106,
        7200, 7201, 7402, 7435, 7443, 7474, 7496, 7512, 7625, 7627, 7676,
        7741, 7777, 7778, 7800, 7911, 7920, 7921, 7937, 7938, 7999, 8001,
        8002, 8003, 8007, 8010, 8011, 8021, 8022, 8031, 8042, 8045, 8082,
        8083, 8084, 8085, 8086, 8087, 8088, 8089, 8090, 8093, 8099, 8100,
        8180, 8181, 8192, 8193, 8194, 8200, 8222, 8254, 8290, 8291, 8292,
        8300, 8333, 8383, 8400, 8402, 8500, 8600, 8649, 8651, 8652, 8654,
        8701, 8800, 8834, 8873, 8880, 8883, 8888, 8899, 8994, 9001, 9002,
        9003, 9009, 9010, 9011, 9040, 9042, 9043, 9050, 9071, 9080, 9081,
        9091, 9100, 9101, 9102, 9103, 9110, 9111, 9200, 9207, 9220, 9290,
        9300, 9415, 9418, 9443, 9485, 9500, 9502, 9503, 9535, 9575, 9593,
        9594, 9595, 9618, 9666, 9876, 9877, 9878, 9898, 9900, 9917, 9929,
        9943, 9944, 9968, 9998, 10001, 10002, 10003, 10004, 10009, 10010,
        10012, 10024, 10025, 10082, 10180, 10215, 10243, 10250, 10443,
        10566, 10616, 10617, 10621, 10626, 10628, 10629, 10778, 11110,
        11111, 11211, 11967, 12000, 12174, 12265, 12345, 13456, 13722,
        13782, 13783, 14000, 14238, 14441, 14442, 15000, 15002, 15003,
        15004, 15660, 15742, 16000, 16001, 16012, 16016, 16018, 16080,
        17877, 17988, 18040, 18101, 18988, 19101, 19283, 19315, 19350,
        19780, 19801, 19842, 20000, 20005, 20031, 20221, 20222, 20828,
        21571, 22939, 23502, 24444, 24800, 25734, 25735, 26214, 27000,
        27017, 27018, 27019, 27352, 27353, 27355, 27356, 27715, 28201,
        30000, 30718, 30951, 31038, 31337, 32768, 32769, 32770, 32771,
        32772, 32773, 32774, 32775, 32776, 32777, 32778, 32779, 32780,
        32781, 32782, 32783, 32784, 33354, 33899, 34571, 34572, 34573,
        35500, 38292, 40193, 40911, 41511, 42510, 44176, 44442, 44443,
        44501, 45100, 48080, 49152, 49153, 49154, 49155, 49156, 49157,
        49158, 49159, 49160, 49161, 49163, 49165, 49167, 49175, 49176,
        49400, 49999, 50000, 50001, 50002, 50003, 50006, 50300, 50389,
        50500, 50636, 50800, 51103, 51493, 52673, 52822, 52848, 52869,
        54045, 54328, 55055, 55056, 55555, 55600, 56737, 56738, 57294,
        57797, 58080, 60020, 60443, 61532, 61900, 62078, 63331, 64623,
        64680, 65000, 65129, 65389
    ]

    # Service signatures for banner matching
    SERVICE_PATTERNS = {
        'ssh': [(r'SSH-[\d.]+-(OpenSSH[_\d.p]+)', 'OpenSSH'),
                (r'SSH-[\d.]+-dropbear', 'Dropbear SSH')],
        'http': [(r'Apache/([\d.]+)', 'Apache'),
                 (r'nginx/([\d.]+)', 'nginx'),
                 (r'Microsoft-IIS/([\d.]+)', 'IIS'),
                 (r'lighttpd/([\d.]+)', 'lighttpd')],
        'ftp': [(r'220.*vsftpd ([\d.]+)', 'vsftpd'),
                (r'220.*ProFTPD ([\d.]+)', 'ProFTPD'),
                (r'220.*FileZilla', 'FileZilla FTP')],
        'smtp': [(r'220.*Postfix', 'Postfix'),
                 (r'220.*Microsoft ESMTP', 'Microsoft Exchange'),
                 (r'220.*Exim ([\d.]+)', 'Exim')],
        'mysql': [(r'([\d.]+)-MariaDB', 'MariaDB'),
                  (r'^.\x00\x00\x00\x0a([\d.]+)', 'MySQL')],
        'redis': [(r'\$\d+\r\nredis_version:([\d.]+)', 'Redis')],
        'mongodb': [(r'MongoDB', 'MongoDB')],
        'rdp': [(r'\x03\x00', 'RDP')],
        'smb': [(r'SMBr', 'SMB')],
    }

    # Port to service mapping
    PORT_SERVICE_MAP = {
        1: 'tcpmux', 7: 'echo', 9: 'discard', 11: 'systat', 13: 'daytime',
        17: 'qotd', 19: 'chargen', 20: 'ftp-data', 21: 'ftp', 22: 'ssh',
        23: 'telnet', 25: 'smtp', 37: 'time', 42: 'nameserver', 43: 'whois',
        49: 'tacacs', 53: 'dns', 67: 'dhcp', 68: 'dhcpc', 69: 'tftp',
        70: 'gopher', 79: 'finger', 80: 'http', 81: 'http', 82: 'http',
        83: 'http', 84: 'http', 85: 'http', 88: 'kerberos', 89: 'http',
        90: 'http', 99: 'metagram', 100: 'newacct', 106: 'poppassd',
        109: 'pop2', 110: 'pop3', 111: 'rpcbind', 113: 'ident', 119: 'nntp',
        123: 'ntp', 135: 'msrpc', 137: 'netbios-ns', 138: 'netbios-dgm',
        139: 'netbios-ssn', 143: 'imap', 161: 'snmp', 162: 'snmptrap',
        163: 'cmip-man', 164: 'cmip-agent', 174: 'mailq', 177: 'xdmcp',
        179: 'bgp', 194: 'irc', 199: 'smux', 201: 'at-rtmp', 209: 'qmtp',
        210: 'z39.50', 213: 'ipx', 220: 'imap3', 264: 'bgmp', 318: 'pkix-timestamp',
        389: 'ldap', 411: 'direct-connect', 427: 'svrloc', 443: 'https',
        444: 'snpp', 445: 'smb', 464: 'kpasswd', 465: 'smtps', 497: 'retrospect',
        500: 'isakmp', 502: 'modbus', 503: 'intrinsa', 512: 'exec', 513: 'login',
        514: 'shell', 515: 'printer', 520: 'efs', 524: 'ncp', 530: 'courier',
        531: 'conference', 532: 'netnews', 540: 'uucp', 543: 'klogin',
        544: 'kshell', 545: 'ekshell', 546: 'dhcpv6-client', 547: 'dhcpv6-server',
        548: 'afp', 554: 'rtsp', 556: 'remotefs', 563: 'nntps', 587: 'submission',
        591: 'filemaker', 593: 'http-rpc-epmap', 616: 'sco-sysmgr', 617: 'sco-dtmgr',
        625: 'apple-xsrvr-admin', 631: 'ipp', 636: 'ldaps', 639: 'msdp',
        646: 'ldp', 648: 'rrp', 666: 'doom', 667: 'disclose', 668: 'mecomm',
        683: 'corba-iiop', 687: 'asipregistry', 691: 'resvc', 700: 'epp',
        705: 'agentx', 711: 'cisco-tdp', 712: 'tbrpf', 720: 'smqp', 749: 'kerberos-adm',
        750: 'kerberos-iv', 765: 'webster', 777: 'multiling-http', 783: 'spamassassin',
        800: 'mdbs_daemon', 801: 'device', 808: 'ccproxy-http', 843: 'flash',
        873: 'rsync', 880: 'cddbp-alt', 888: 'accessbuilder', 898: 'sun-manageconsole',
        900: 'omginitialrefs', 901: 'swat', 902: 'vmware-auth', 903: 'iss-console-mgr',
        911: 'xact-backup', 912: 'apex-mesh', 953: 'rndc', 981: 'policy', 987: 'maitrd',
        990: 'ftps', 992: 'telnets', 993: 'imaps', 995: 'pop3s', 999: 'garcon',
        1000: 'cadlock', 1001: 'webpush', 1010: 'surf', 1023: 'netvenuechat',
        1024: 'kdm', 1025: 'NFS-or-IIS', 1026: 'LSA-or-nterm', 1027: 'IIS',
        1028: 'unknown', 1029: 'ms-lsa', 1030: 'iad1', 1033: 'netinfo',
        1080: 'socks', 1099: 'rmiregistry', 1100: 'mctp', 1110: 'nfsd-status',
        1158: 'oracle-emctl', 1167: 'cisco-ipsla', 1169: 'tripwire',
        1194: 'openvpn', 1198: 'cajo-discovery', 1199: 'dmidi', 1220: 'quicktime',
        1234: 'hotline', 1241: 'nessus', 1248: 'hermes', 1271: 'excw',
        1311: 'rxmon', 1313: 'bmc_patroldb', 1314: 'pdps', 1352: 'lotus-notes',
        1433: 'mssql', 1434: 'mssql-m', 1443: 'ies-lm', 1494: 'citrix-ica',
        1500: 'vlsi-lm', 1501: 'saiscm', 1503: 't2-drm', 1521: 'oracle',
        1524: 'ingreslock', 1533: 'virtual-places', 1556: 'veritas-pbx',
        1580: 'tn-tl-r1', 1583: 'simbaexpress', 1594: 'sixtrak', 1600: 'issd',
        1641: 'invision', 1658: 'sixnetudr', 1666: 'netview-aix-6',
        1687: 'nsjtp-ctrl', 1688: 'nsjtp-data', 1700: 'mps-raft', 1717: 'fj-hdnet',
        1720: 'h323q931', 1723: 'pptp', 1755: 'wms', 1761: 'landesk-rc',
        1782: 'hp-hcip', 1783: 'finle-lm', 1801: 'msmq', 1805: 'enl-name',
        1812: 'radius', 1839: 'netopia-vo1', 1840: 'netopia-vo2', 1862: 'mysql-cm-agent',
        1863: 'msnp', 1864: 'paradym-31', 1875: 'westell-stats', 1883: 'mqtt',
        1900: 'upnp', 1935: 'rtmp', 1947: 'hlserver', 1971: 'netop-school',
        1972: 'intersys-cache', 1984: 'bigbrother', 1998: 'x25-svc-port',
        1999: 'tcp-id-port', 2000: 'cisco-sccp', 2001: 'dc', 2002: 'globe',
        2003: 'cfinger', 2004: 'mailbox', 2005: 'deslogin', 2006: 'invokator',
        2007: 'dectalk', 2008: 'conf', 2009: 'news', 2010: 'search',
        2013: 'raid-am', 2020: 'xinupageserver', 2021: 'xinuexpansion1',
        2022: 'down', 2030: 'device2', 2033: 'glogger', 2034: 'scoremgr',
        2035: 'imsldoc', 2038: 'objectmanager', 2040: 'lam', 2041: 'interbase',
        2042: 'isis', 2043: 'isis-bcast', 2045: 'cdfunc', 2046: 'sdfunc',
        2047: 'dls', 2048: 'dls-monitor', 2049: 'nfs', 2065: 'dlsrpn',
        2068: 'advocate', 2080: 'autodesk-nlm', 2082: 'cpanel', 2083: 'cpanels',
        2086: 'whm', 2087: 'whms', 2095: 'webmail', 2096: 'webmails',
        2099: 'h2250-annex-g', 2100: 'amiganetfs', 2103: 'zephyr-clt',
        2105: 'eklogin', 2107: 'msmq-mgmt', 2111: 'kx', 2119: 'gsigatekeeper',
        2121: 'ccproxy-ftp', 2126: 'pktcable-cops', 2135: 'gris', 2144: 'lv-ffx',
        2160: 'apc-2160', 2161: 'apc-2161', 2170: 'eyetv', 2179: 'vmrdp',
        2190: 'tivoconnect', 2196: 'unknown', 2200: 'ici', 2222: 'EtherNet-IP',
        2251: 'dif-port', 2260: 'apc-2260', 2288: 'netml', 2301: 'compaqdiag',
        2323: '3d-nfsd', 2366: 'qip-login', 2375: 'docker', 2376: 'docker-tls',
        2381: 'compaq-https', 2382: 'ms-olap3', 2383: 'ms-olap4', 2393: 'ms-olap1',
        2394: 'ms-olap2', 2399: 'fmpro-fdal', 2401: 'cvspserver', 2492: 'groove',
        2500: 'rtsserv', 2522: 'windb', 2525: 'smtp-alt', 2557: 'nicetec-mgmt',
        2601: 'zebra', 2602: 'ripd', 2604: 'ospfd', 2605: 'bgpd', 2607: 'connection',
        2608: 'wag-service', 2638: 'sybase', 2701: 'sms-rcinfo', 2702: 'sms-xfer',
        2710: 'sso-service', 2717: 'pn-requester', 2725: 'msolap-ptp2',
        2800: 'acc-raid', 2809: 'corbaloc', 2811: 'gsiftp', 2869: 'icslap',
        2875: 'dxmessagebase2', 2909: 'funk-dialout', 2910: 'tdaccess',
        2920: 'roboeda', 2967: 'symantec-av', 2968: 'enpp', 2998: 'realsecure',
        3000: 'ppp', 3001: 'nessus', 3003: 'cgms', 3005: 'deslogin', 3006: 'deslogind',
        3011: 'trusted-web', 3013: 'gilatskysurfer', 3017: 'event_listener',
        3030: 'arepa-cas', 3031: 'eppc', 3052: 'apc-3052', 3071: 'xplat-replicate',
        3077: 'orbix-loc-ssl', 3128: 'squid-http', 3168: 'poweronnud',
        3211: 'avsecuremgmt', 3221: 'xnm-clear-text', 3260: 'iscsi', 3261: 'winshadow',
        3268: 'globalcatLDAP', 3269: 'globalcatLDAPssl', 3283: 'netassistant',
        3300: 'ceph', 3301: 'unknown', 3306: 'mysql', 3322: 'active-net',
        3323: 'active-net', 3324: 'active-net', 3333: 'dec-notes', 3351: 'btrieve',
        3367: 'satvid-datalnk', 3369: 'satvid-datalnk', 3370: 'satvid-datalnk',
        3371: 'satvid-datalnk', 3372: 'msdtc', 3389: 'rdp', 3390: 'dsc',
        3404: 'unknown', 3476: 'nppmp', 3493: 'nut', 3517: '802-11-iapp',
        3527: 'beserver-msg-q', 3546: 'unknown', 3551: 'apcupsd',
        3580: 'nati-svrloc', 3659: 'apple-sasl', 3689: 'daap', 3690: 'svn',
        3703: 'adobeserver-3', 3737: 'xpanel', 3766: 'sitewatch-s',
        3784: 'bfd-control', 3800: 'pwgpsi', 3801: 'ibm-mgr', 3809: 'apocd',
        3814: 'neto-dcs', 3826: 'wormux', 3827: 'netmpi', 3828: 'neteh',
        3851: 'spectraport', 3869: 'ovsam-mgmt', 3871: 'avocent-adsap',
        3878: 'fotogcad', 3880: 'igrs', 3889: 'dandv-tester', 3905: 'mupdate',
        3914: 'listcrt-port-2', 3918: 'pktcablemmcops', 3920: 'exasoftport1',
        3945: 'emcads', 3971: 'lanrevserver', 3986: 'mapper-ws_ethd',
        3995: 'iss-mgmt-ssl', 3998: 'dnx', 4000: 'remoteanything', 4001: 'newoak',
        4002: 'mlchat-proxy', 4003: 'pxc-splr-ft', 4004: 'pxc-roid', 4005: 'pxc-pin',
        4045: 'lockd', 4111: 'xgrid', 4125: 'rww', 4126: 'ddrepl', 4129: 'nuauth',
        4224: 'xtell', 4242: 'vrml-multi-use', 4279: 'vrml-multi-use',
        4321: 'rwhois', 4343: 'unicall', 4443: 'pharos', 4444: 'krb524',
        4445: 'upnotifyp', 4446: 'n1-fwp', 4449: 'privatewire', 4550: 'gds-adppiw-db',
        4567: 'tram', 4662: 'edonkey', 4848: 'appserv-http', 4899: 'radmin',
        4900: 'hfcs', 4998: 'maybe-veritas', 5000: 'upnp', 5001: 'commplex-link',
        5002: 'rfe', 5003: 'filemaker', 5004: 'avt-profile-1', 5005: 'avt-profile-2',
        5006: 'wsm-server', 5007: 'wsm-server-ssl', 5008: 'synapsis-edge',
        5009: 'airport-admin', 5050: 'mmcc', 5051: 'ita-agent', 5054: 'rlm-admin',
        5060: 'sip', 5061: 'sip-tls', 5080: 'onscreen', 5087: 'biotic',
        5100: 'admd', 5101: 'admdog', 5102: 'admeng', 5120: 'barracuda-bbs',
        5190: 'aol', 5200: 'targus-getdata', 5214: 'unknown', 5221: '3exmp',
        5225: 'hp-server', 5226: 'hp-status', 5269: 'xmpp-server', 5280: 'xmpp-bosh',
        5298: 'presence', 5353: 'mdns', 5357: 'wsdapi', 5414: 'statusd',
        5431: 'park-agent', 5432: 'postgresql', 5440: 'unknown', 5500: 'hotline',
        5510: 'secureidprop', 5544: 'unknown', 5550: 'sdadmind', 5555: 'freeciv',
        5560: 'isqlplus', 5566: 'udpplus', 5601: 'kibana', 5631: 'pcanywheredata',
        5632: 'pcanywherestat', 5633: 'beorl', 5666: 'nrpe', 5672: 'amqp',
        5678: 'rrac', 5679: 'dccm', 5718: 'dpm', 5730: 'unieng', 5800: 'vnc-http',
        5801: 'vnc-http-1', 5811: 'unknown', 5815: 'unknown', 5822: 'unknown',
        5825: 'unknown', 5850: 'unknown', 5859: 'unknown', 5862: 'unknown',
        5877: 'unknown', 5900: 'vnc', 5901: 'vnc-1', 5902: 'vnc-2', 5903: 'vnc-3',
        5904: 'vnc-4', 5906: 'unknown', 5907: 'unknown', 5910: 'cm', 5911: 'cpdlc',
        5915: 'unknown', 5922: 'unknown', 5925: 'unknown', 5950: 'unknown',
        5952: 'unknown', 5959: 'unknown', 5960: 'unknown', 5961: 'unknown',
        5962: 'unknown', 5984: 'couchdb', 5985: 'winrm', 5986: 'winrm-tls',
        5987: 'wbem-rmi', 5988: 'wbem-http', 5989: 'wbem-https', 5998: 'ncd-diag',
        5999: 'ncd-conf', 6000: 'x11', 6001: 'x11-1', 6002: 'x11-2', 6003: 'x11-3',
        6004: 'x11-4', 6005: 'x11-5', 6006: 'x11-6', 6007: 'x11-7', 6009: 'x11-9',
        6025: 'x11-25', 6059: 'x11-59', 6066: 'ewctsp', 6100: 'synchronet-db',
        6101: 'backupexec', 6106: 'isdninfo', 6112: 'dtspc', 6123: 'backup-express',
        6129: 'damewaremr', 6156: 'unknown', 6346: 'gnutella', 6379: 'redis',
        6389: 'clariion-evr01', 6443: 'kubernetes', 6502: 'netop-rc',
        6510: 'mcer-port', 6543: 'mythtv', 6547: 'apc-6547', 6565: 'unknown',
        6566: 'sane-port', 6567: 'esp', 6580: 'parsec-master', 6646: 'unknown',
        6666: 'irc', 6667: 'irc', 6668: 'irc', 6669: 'irc', 6689: 'tsa',
        6692: 'unknown', 6699: 'napster', 6779: 'unknown', 6788: 'smc-http',
        6789: 'ibm-db2-admin', 6792: 'unknown', 6839: 'unknown', 6881: 'bittorrent',
        6901: 'jetstream', 6969: 'acmsoda', 7000: 'afs3-fileserver', 7001: 'weblogic',
        7002: 'afs3-prserver', 7004: 'afs3-kaserver', 7007: 'afs3-bos',
        7019: 'unknown', 7025: 'vmsvc-2', 7070: 'realserver', 7071: 'unknown',
        7100: 'font-service', 7103: 'unknown', 7106: 'unknown', 7200: 'fodms',
        7201: 'dlip', 7402: 'unknown', 7435: 'unknown', 7443: 'oracleas-https',
        7474: 'neo4j', 7496: 'unknown', 7512: 'unknown', 7625: 'unknown',
        7627: 'unknown', 7676: 'imqbrokerd', 7741: 'unknown', 7777: 'cbt',
        7778: 'interwise', 7800: 'asr', 7911: 'unknown', 7920: 'unknown',
        7921: 'unknown', 7937: 'nsrexecd', 7938: 'lgtomapper', 7999: 'irdmi2',
        8000: 'http-alt', 8001: 'vcom-tunnel', 8002: 'teradataordbms',
        8003: 'mcreport', 8007: 'ajp12', 8008: 'http', 8009: 'ajp13',
        8010: 'xmpp', 8011: 'unknown', 8021: 'ftp-proxy', 8022: 'oa-system',
        8031: 'unknown', 8042: 'fs-agent', 8045: 'unknown', 8080: 'http-proxy',
        8081: 'blackice-icecap', 8082: 'blackice-alerts', 8083: 'us-srv',
        8084: 'unknown', 8085: 'unknown', 8086: 'influxdb', 8087: 'simplifymedia',
        8088: 'radan-http', 8089: 'unknown', 8090: 'opsmessaging', 8093: 'unknown',
        8099: 'unknown', 8100: 'xprint-server', 8180: 'unknown', 8181: 'unknown',
        8192: 'sophos', 8193: 'sophos', 8194: 'sophos', 8200: 'trivnet1',
        8222: 'unknown', 8254: 'unknown', 8290: 'unknown', 8291: 'unknown',
        8292: 'unknown', 8300: 'tmi', 8333: 'bitcoin', 8383: 'm2mservices',
        8400: 'cvd', 8402: 'abarsd', 8443: 'https-alt', 8500: 'fmtp',
        8600: 'asterix', 8649: 'unknown', 8651: 'unknown', 8652: 'unknown',
        8654: 'unknown', 8701: 'unknown', 8800: 'sunwebadmin', 8834: 'nessus',
        8873: 'dxspider', 8880: 'cddbp-alt', 8883: 'mqtt-tls', 8888: 'sun-answerbook',
        8899: 'ospf-lite', 8994: 'unknown', 9000: 'cslistener', 9001: 'tor-orport',
        9002: 'dynamid', 9003: 'unknown', 9009: 'pichat', 9010: 'sdr',
        9011: 'unknown', 9040: 'tor-trans', 9042: 'cassandra', 9043: 'unknown',
        9050: 'tor-socks', 9071: 'unknown', 9080: 'glrpc', 9081: 'unknown',
        9090: 'zeus-admin', 9091: 'xmltec-xmlmail', 9100: 'jetdirect',
        9101: 'jetdirect', 9102: 'jetdirect', 9103: 'unknown', 9110: 'unknown',
        9111: 'unknown', 9200: 'elasticsearch', 9207: 'wap-vcal-s', 9220: 'unknown',
        9290: 'unknown', 9300: 'elasticsearch', 9415: 'unknown', 9418: 'git',
        9443: 'tungsten-https', 9485: 'unknown', 9500: 'unknown', 9502: 'unknown',
        9503: 'unknown', 9535: 'man', 9575: 'unknown', 9593: 'cba8', 9594: 'msgsys',
        9595: 'pds', 9618: 'condor', 9666: 'unknown', 9876: 'sd', 9877: 'unknown',
        9878: 'unknown', 9898: 'monkeycom', 9900: 'iua', 9917: 'unknown',
        9929: 'nping-echo', 9943: 'unknown', 9944: 'unknown', 9968: 'unknown',
        9998: 'distinct32', 9999: 'abyss', 10000: 'snet-sensor-mgmt',
        10001: 'scp-config', 10002: 'documentum', 10003: 'documentum_s',
        10004: 'unknown', 10009: 'unknown', 10010: 'unknown', 10012: 'unknown',
        10024: 'unknown', 10025: 'unknown', 10082: 'amandaidx', 10180: 'unknown',
        10215: 'unknown', 10243: 'unknown', 10250: 'kubernetes-api',
        10443: 'unknown', 10566: 'unknown', 10616: 'unknown', 10617: 'unknown',
        10621: 'unknown', 10626: 'unknown', 10628: 'unknown', 10629: 'unknown',
        10778: 'unknown', 11110: 'unknown', 11111: 'vce', 11211: 'memcached',
        11967: 'sysinfo-sp', 12000: 'cce4x', 12174: 'unknown', 12265: 'unknown',
        12345: 'netbus', 13456: 'unknown', 13722: 'netbackup', 13782: 'netbackup',
        13783: 'unknown', 14000: 'scotty-ft', 14238: 'unknown', 14441: 'unknown',
        14442: 'unknown', 15000: 'hydap', 15002: 'onep-tls', 15003: 'unknown',
        15004: 'unknown', 15660: 'unknown', 15742: 'unknown', 16000: 'fmsas',
        16001: 'unknown', 16012: 'unknown', 16016: 'unknown', 16018: 'unknown',
        16080: 'unknown', 17877: 'unknown', 17988: 'unknown', 18040: 'unknown',
        18101: 'unknown', 18988: 'unknown', 19101: 'unknown', 19283: 'unknown',
        19315: 'unknown', 19350: 'unknown', 19780: 'unknown', 19801: 'unknown',
        19842: 'unknown', 20000: 'dnp', 20005: 'btx', 20031: 'bakbonenetvault',
        20221: 'unknown', 20222: 'unknown', 20828: 'unknown', 21571: 'unknown',
        22939: 'unknown', 23502: 'unknown', 24444: 'unknown', 24800: 'synergy',
        25734: 'unknown', 25735: 'unknown', 26214: 'unknown', 27000: 'flexlm',
        27017: 'mongodb', 27018: 'mongodb', 27019: 'mongodb', 27352: 'unknown',
        27353: 'unknown', 27355: 'unknown', 27356: 'unknown', 27715: 'unknown',
        28201: 'unknown', 30000: 'ndmps', 30718: 'unknown', 30951: 'unknown',
        31038: 'unknown', 31337: 'elite', 32768: 'omad', 32769: 'filenet-rpc',
        32770: 'sometimes-rpc', 32771: 'sometimes-rpc', 32772: 'sometimes-rpc',
        32773: 'sometimes-rpc', 32774: 'sometimes-rpc', 32775: 'sometimes-rpc',
        32776: 'sometimes-rpc', 32777: 'sometimes-rpc', 32778: 'sometimes-rpc',
        32779: 'sometimes-rpc', 32780: 'sometimes-rpc', 32781: 'unknown',
        32782: 'unknown', 32783: 'unknown', 32784: 'unknown', 33354: 'unknown',
        33899: 'unknown', 34571: 'unknown', 34572: 'unknown', 34573: 'unknown',
        35500: 'unknown', 38292: 'unknown', 40193: 'unknown', 40911: 'unknown',
        41511: 'unknown', 42510: 'unknown', 44176: 'unknown', 44442: 'unknown',
        44443: 'unknown', 44501: 'unknown', 45100: 'unknown', 48080: 'unknown',
        49152: 'unknown', 49153: 'unknown', 49154: 'unknown', 49155: 'unknown',
        49156: 'unknown', 49157: 'unknown', 49158: 'unknown', 49159: 'unknown',
        49160: 'unknown', 49161: 'unknown', 49163: 'unknown', 49165: 'unknown',
        49167: 'unknown', 49175: 'unknown', 49176: 'unknown', 49400: 'unknown',
        49999: 'unknown', 50000: 'ibm-db2', 50001: 'unknown', 50002: 'unknown',
        50003: 'unknown', 50006: 'unknown', 50300: 'unknown', 50389: 'unknown',
        50500: 'unknown', 50636: 'unknown', 50800: 'unknown', 51103: 'unknown',
        51493: 'unknown', 52673: 'unknown', 52822: 'unknown', 52848: 'unknown',
        52869: 'unknown', 54045: 'unknown', 54328: 'unknown', 55055: 'unknown',
        55056: 'unknown', 55555: 'unknown', 55600: 'unknown', 56737: 'unknown',
        56738: 'unknown', 57294: 'unknown', 57797: 'unknown', 58080: 'unknown',
        60020: 'unknown', 60443: 'unknown', 61532: 'unknown', 61900: 'unknown',
        62078: 'unknown', 63331: 'unknown', 64623: 'unknown', 64680: 'unknown',
        65000: 'unknown', 65129: 'unknown', 65389: 'unknown',
    }

    # Service risk scores
    SERVICE_RISK = {
        'telnet': 9, 'ftp': 6, 'ssh': 3, 'rdp': 7, 'vnc': 7, 'smb': 7,
        'mssql': 6, 'mysql': 5, 'postgresql': 4, 'mongodb': 6, 'redis': 7,
        'winrm': 8, 'ldap': 6, 'kerberos': 5, 'http': 4, 'https': 2,
        'smtp': 4, 'dns': 3, 'nfs': 6, 'rpcbind': 5, 'msrpc': 5,
        'elasticsearch': 6, 'oracle': 6, 'netbios': 5,
    }

    def __init__(self, timeout: float = 2.0, threads: int = 50, stealth: str = 'normal'):
        """
        Initialize DeepScanner with optional stealth profile

        Args:
            timeout: Connection timeout in seconds
            threads: Max concurrent threads (overridden by stealth profile)
            stealth: Stealth profile - 'paranoid', 'sneaky', 'polite', 'normal', 'aggressive', 'insane'
        """
        self.stealth_engine = StealthEngine(stealth)
        self.timeout = self.stealth_engine.get_timeout() if stealth != 'normal' else timeout
        self.threads = self.stealth_engine.get_threads() if stealth != 'normal' else threads
        self.stealth_mode = stealth
        self.results = []

    def deep_scan(self, target: str, scan_type: str = 'common', stealth: str = None, verbose: bool = True, log_callback=None) -> ScanResult:
        """
        Perform a deep scan on target with optional stealth override

        Args:
            target: IP or hostname to scan
            scan_type: 'quick', 'common', or 'full'
            stealth: Override stealth profile for this scan
            verbose: Show detailed port scanning progress
            log_callback: Optional callback for logging (takes message string)
        """
        start_time = datetime.now()

        def vlog(msg):
            """Verbose logging"""
            if verbose:
                if log_callback:
                    log_callback(msg)
                else:
                    print(f"[SCAN] {msg}")

        # Use scan-specific stealth or default
        if stealth:
            self.stealth_engine = StealthEngine(stealth)
            self.timeout = self.stealth_engine.get_timeout()
            self.threads = self.stealth_engine.get_threads()

        # Clean target and resolve hostname to IP
        clean = clean_target(target)
        try:
            ip = socket.gethostbyname(clean)
            vlog(f"Resolved {clean} -> {ip}")
        except socket.gaierror:
            ip = clean
            vlog(f"Using directly: {ip}")

        # Select ports based on scan type
        if scan_type == 'full':
            ports = self.FULL_PORTS
        elif scan_type == 'quick':
            ports = self.COMMON_PORTS[:15]
        else:
            ports = self.COMMON_PORTS

        total_ports = len(ports)
        vlog(f"Scan type: {scan_type.upper()} - {total_ports} ports")
        vlog(f"Threads: {self.threads} | Timeout: {self.timeout}s | Stealth: {self.stealth_mode}")

        # Show port ranges
        sorted_ports = sorted(ports)
        vlog(f"Port range: {min(sorted_ports)}-{max(sorted_ports)}")
        vlog(f"Key ports: {sorted_ports[:10]}...{sorted_ports[-5:]}")

        # Randomize port order if stealth requires
        ports = self.stealth_engine.randomize_list(list(ports))

        # Scan ports concurrently with stealth controls
        services = []
        scanned = 0
        open_count = 0
        last_pct = 0

        with ThreadPoolExecutor(max_workers=self.threads) as executor:
            futures = {executor.submit(self._scan_port_stealth, ip, port): port for port in ports}
            for future in as_completed(futures):
                scanned += 1
                result = future.result()
                if result:
                    services.append(result)
                    open_count += 1
                    vlog(f"  [OPEN] Port {result['port']}/{result.get('protocol', 'tcp')} - {result.get('service', 'unknown')} {result.get('version', '')}")

                # Progress update every 10%
                pct = (scanned * 100) // total_ports
                if pct >= last_pct + 10:
                    last_pct = pct
                    vlog(f"  Progress: {pct}% ({scanned}/{total_ports} ports, {open_count} open)")

        # Sort by port number
        services.sort(key=lambda x: x['port'])

        # Final scan summary
        scan_time = (datetime.now() - start_time).total_seconds()
        vlog(f"Scan complete: {total_ports} ports in {scan_time:.1f}s")
        vlog(f"Results: {len(services)} open ports found")
        if services:
            open_ports = [str(s['port']) for s in services]
            vlog(f"Open ports: {', '.join(open_ports)}")

        # OS fingerprinting based on services
        os_fp = self._fingerprint_os(services)
        if os_fp.get('os'):
            vlog(f"OS Detection: {os_fp.get('os', 'Unknown')} ({os_fp.get('confidence', 0)}% confidence)")

        result = ScanResult(
            target=target,
            ip=ip,
            timestamp=datetime.now().isoformat(),
            services=services,
            os_fingerprint=os_fp,
            scan_time=scan_time
        )

        self.results.append(result)
        return result

    def _scan_port_stealth(self, ip: str, port: int) -> Optional[Dict]:
        """Scan a single port with stealth controls"""
        # Apply stealth delays and rate limiting
        self.stealth_engine.wait()
        return self._scan_port(ip, port)

    def _scan_port(self, ip: str, port: int) -> Optional[Dict]:
        """Scan a single port"""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            result = sock.connect_ex((ip, port))

            if result == 0:
                # Port is open, get service info
                service_name = self.PORT_SERVICE_MAP.get(port, 'unknown')
                banner = self._grab_banner(sock, ip, port, service_name)
                version = self._extract_version(banner, service_name)
                risk = self._calculate_risk(service_name, version, banner)

                sock.close()

                return {
                    'port': port,
                    'service': service_name,
                    'version': version,
                    'banner': banner[:200] if banner else '',
                    'state': 'open',
                    'protocol': 'tcp',
                    'risk': risk,
                    'cves': self._quick_cve_match(service_name, version)
                }
            sock.close()
        except Exception:
            pass
        return None

    def _grab_banner(self, sock: socket.socket, ip: str, port: int, service: str) -> str:
        """Grab service banner"""
        banner = ''
        try:
            # For HTTP/HTTPS, send a request
            if service in ['http', 'https', 'http-proxy', 'https-alt'] or port in [80, 443, 8080, 8443]:
                if port in [443, 8443] or service in ['https', 'https-alt']:
                    ctx = ssl.create_default_context()
                    ctx.check_hostname = False
                    ctx.verify_mode = ssl.CERT_NONE
                    sock = ctx.wrap_socket(sock, server_hostname=ip)
                sock.send(b'HEAD / HTTP/1.1\r\nHost: ' + ip.encode() + b'\r\nConnection: close\r\n\r\n')
                banner = sock.recv(1024).decode('utf-8', errors='ignore')

            # For other services, try to receive banner
            else:
                # Send probe for specific services
                if service == 'redis':
                    sock.send(b'INFO\r\n')
                elif service == 'mysql':
                    pass  # MySQL sends greeting automatically
                elif service == 'smtp':
                    pass  # SMTP sends greeting automatically
                elif service == 'ftp':
                    pass  # FTP sends greeting automatically

                sock.settimeout(1.5)
                banner = sock.recv(1024).decode('utf-8', errors='ignore')
        except Exception:
            pass
        return banner

    def _extract_version(self, banner: str, service: str) -> str:
        """Extract version from banner"""
        if not banner:
            return ''

        # Check service-specific patterns
        patterns = self.SERVICE_PATTERNS.get(service, [])
        for pattern, name in patterns:
            match = re.search(pattern, banner, re.I)
            if match:
                version = match.group(1) if match.lastindex else ''
                return f"{name} {version}".strip()

        # Generic version extraction
        version_match = re.search(r'(\d+\.\d+(?:\.\d+)?(?:[.-]\w+)?)', banner)
        if version_match:
            return version_match.group(1)

        # Server header extraction for HTTP
        server_match = re.search(r'Server:\s*([^\r\n]+)', banner, re.I)
        if server_match:
            return server_match.group(1)[:50]

        return ''

    def _calculate_risk(self, service: str, version: str, banner: str) -> int:
        """Calculate risk score for service"""
        base_risk = self.SERVICE_RISK.get(service, 3)

        # Increase risk for old versions
        if version:
            v_lower = version.lower()
            if any(old in v_lower for old in ['1.0', '2.0', '3.0', '4.0', '5.0', '5.5', '5.6']):
                base_risk += 2
            if 'openssh' in v_lower and any(x in v_lower for x in ['4.', '5.', '6.', '7.0', '7.1']):
                base_risk += 2
            if 'apache/2.2' in v_lower or 'apache/2.0' in v_lower:
                base_risk += 2
            if 'nginx/1.0' in v_lower or 'nginx/1.1' in v_lower or 'nginx/1.2' in v_lower:
                base_risk += 1

        # Increase risk for certain banners
        if banner:
            b_lower = banner.lower()
            if 'debug' in b_lower or 'test' in b_lower:
                base_risk += 1
            if 'root' in b_lower or 'admin' in b_lower:
                base_risk += 1

        return min(10, base_risk)

    def _quick_cve_match(self, service: str, version: str) -> List[str]:
        """Quick CVE matching based on service/version"""
        cves = []
        if not version:
            return cves

        v_lower = (service + ' ' + version).lower()

        # Common CVE patterns
        cve_patterns = {
            'openssh 7.': ['CVE-2016-10009', 'CVE-2016-10010'],
            'openssh 6.': ['CVE-2015-5600', 'CVE-2016-0777'],
            'openssh 5.': ['CVE-2010-4478', 'CVE-2012-0814'],
            'apache/2.4.49': ['CVE-2021-41773', 'CVE-2021-42013'],
            'apache/2.4.50': ['CVE-2021-42013'],
            'apache/2.2': ['CVE-2017-3167', 'CVE-2017-3169'],
            'nginx/1.0': ['CVE-2013-2028'],
            'nginx/1.2': ['CVE-2013-2028'],
            'mysql 5.5': ['CVE-2012-2122', 'CVE-2016-6662'],
            'mysql 5.6': ['CVE-2016-6662', 'CVE-2017-3600'],
            'mysql 5.7': ['CVE-2017-3600'],
            'mariadb 5': ['CVE-2016-6662'],
            'redis 3.': ['CVE-2015-8080', 'CVE-2016-8339'],
            'redis 4.': ['CVE-2018-11218', 'CVE-2018-11219'],
            'redis 5.': ['CVE-2020-14147'],
            'mongodb 3.': ['CVE-2017-2665'],
            'iis/6': ['CVE-2017-7269'],
            'iis/7': ['CVE-2010-3972'],
            'proftpd 1.3.3': ['CVE-2010-4221'],
            'proftpd 1.3.5': ['CVE-2015-3306'],
            'vsftpd 2.3.4': ['CVE-2011-2523'],
            'exim 4.87': ['CVE-2019-15846'],
            'exim 4.9': ['CVE-2019-16928'],
            'postfix': ['CVE-2020-35512'],
            'elasticsearch 1.': ['CVE-2015-1427'],
            'elasticsearch 6.': ['CVE-2018-3831'],
        }

        for pattern, cve_list in cve_patterns.items():
            if pattern in v_lower:
                cves.extend(cve_list)

        # Service-specific CVEs (no version needed)
        service_cves = {
            'telnet': ['CVE-2020-10188'],
            'smb': ['CVE-2017-0144', 'CVE-2020-0796'],
            'rdp': ['CVE-2019-0708'],
            'winrm': ['CVE-2021-31166'],
        }

        if service in service_cves:
            cves.extend(service_cves[service])

        return list(set(cves))[:5]

    def _fingerprint_os(self, services: List[Dict]) -> Dict:
        """Fingerprint OS based on detected services"""
        windows_indicators = ['msrpc', 'smb', 'rdp', 'winrm', 'mssql', 'netbios']
        linux_indicators = ['ssh', 'nfs', 'rpcbind']

        windows_score = 0
        linux_score = 0

        for svc in services:
            service = svc.get('service', '')
            banner = svc.get('banner', '').lower()
            version = svc.get('version', '').lower()

            if service in windows_indicators:
                windows_score += 2
            if service in linux_indicators:
                linux_score += 2

            if 'windows' in banner or 'microsoft' in banner or 'iis' in version:
                windows_score += 3
            if 'ubuntu' in banner or 'debian' in banner or 'centos' in banner or 'linux' in banner:
                linux_score += 3
            if 'openssh' in version:
                linux_score += 1

        if windows_score > linux_score:
            return {'os': 'Windows', 'confidence': min(95, 50 + windows_score * 5)}
        elif linux_score > windows_score:
            return {'os': 'Linux', 'confidence': min(95, 50 + linux_score * 5)}
        else:
            return {'os': 'Unknown', 'confidence': 30}

    def scan_range(self, network: str) -> List[ScanResult]:
        """Scan a network range (CIDR)"""
        import ipaddress
        results = []
        try:
            net = ipaddress.ip_network(network, strict=False)
            hosts = list(net.hosts())[:254]  # Limit to /24

            with ThreadPoolExecutor(max_workers=10) as executor:
                futures = {executor.submit(self.deep_scan, str(ip), 'quick'): ip for ip in hosts}
                for future in as_completed(futures):
                    try:
                        result = future.result()
                        if result.services:
                            results.append(result)
                    except:
                        pass
        except:
            pass
        return results


###############################################################################
# AUTOMATED PENETRATION TESTING ENGINE
###############################################################################

@dataclass
class PentestResult:
    """Complete pentest result"""
    target: str
    ip: str
    start_time: str
    end_time: str
    duration: float
    phases: Dict[str, Any]
    vulnerabilities: List[Dict]
    exploits_attempted: List[Dict]
    risk_score: int
    executive_summary: str
    recommendations: List[str]


class AutoPentest:
    """
    Fully Automated Penetration Testing Engine

    Phases:
    1. RECON - DNS, WHOIS, subdomain enumeration
    2. SCAN - Port scanning, service detection
    3. ENUMERATE - Deep service probing
    4. VULN_ASSESS - Vulnerability identification
    5. EXPLOIT - Safe exploitation attempts
    6. POST_EXPLOIT - Privilege enumeration
    7. REPORT - Comprehensive reporting
    """

    def __init__(self, callback=None, stealth: str = 'normal'):
        """
        Initialize AutoPentest

        Args:
            callback: Progress callback function(phase, message, percent)
            stealth: Stealth profile - 'paranoid', 'sneaky', 'polite', 'normal', 'aggressive', 'insane'
        """
        self.callback = callback or (lambda phase, msg, pct: None)
        self.stealth_mode = stealth
        self.stealth_engine = StealthEngine(stealth)
        self.scanner = DeepScanner(stealth=stealth)
        self.results = {}
        self.vulns = []
        self.exploits = []

    def log(self, phase: str, message: str, percent: int = None):
        """Log progress. If percent is None, only log message without progress update."""
        if percent is not None:
            self.callback(phase, message, percent)
        else:
            # Log-only mode - pass -1 to indicate no progress update
            self.callback(phase, message, -1)

    def run(self, target: str, aggressive: bool = True) -> PentestResult:
        """Execute full automated pentest"""
        start = datetime.now()
        self.log('INIT', f'Starting automated pentest against {target}', 0)

        # Clean and resolve target
        clean = clean_target(target)
        ip = safe_resolve(clean)

        self.results = {
            'target': target,
            'ip': ip,
            'recon': {},
            'scan': {},
            'enum': {},
            'vulns': [],
            'exploits': [],
            'post': {}
        }

        # Phase 1: Reconnaissance
        self.log('RECON', 'Phase 1: Reconnaissance', 5)
        self._phase_recon(target, ip)

        # Phase 2: Port Scanning
        self.log('SCAN', 'Phase 2: Port Scanning', 15)
        scan_type = 'full' if aggressive else 'common'
        self._phase_scan(ip, scan_type)

        # Phase 3: Service Enumeration
        self.log('ENUM', 'Phase 3: Service Enumeration', 35)
        self._phase_enumerate()

        # Phase 4: Vulnerability Assessment
        self.log('VULN', 'Phase 4: Vulnerability Assessment', 50)
        self._phase_vuln_assess()

        # Phase 5: Exploitation
        self.log('EXPLOIT', 'Phase 5: Exploitation Attempts', 70)
        self._phase_exploit(aggressive)

        # Phase 6: Post-Exploitation
        self.log('POST', 'Phase 6: Post-Exploitation', 85)
        self._phase_post_exploit()

        # Phase 7: Reporting
        self.log('REPORT', 'Phase 7: Generating Report', 95)
        result = self._generate_report(target, ip, start)

        self.log('COMPLETE', 'Pentest Complete', 100)
        return result

    def _phase_recon(self, target: str, ip: str):
        """Reconnaissance phase"""
        recon = {
            'dns': {},
            'whois': {},
            'subdomains': [],
            'headers': {},
            'robots': '',
            'technologies': []
        }

        # DNS Enumeration
        self.log('RECON', 'Performing DNS enumeration...', 6)
        recon['dns'] = self._dns_enum(target)

        # WHOIS lookup (simulated - real would need whois library)
        self.log('RECON', 'WHOIS lookup...', 8)
        recon['whois'] = self._whois_lookup(target)

        # Subdomain enumeration
        self.log('RECON', 'Subdomain enumeration...', 10)
        recon['subdomains'] = self._subdomain_enum(target)

        # HTTP headers & tech detection
        self.log('RECON', 'Technology fingerprinting...', 12)
        recon['headers'], recon['technologies'] = self._http_fingerprint(ip)

        # Robots.txt
        self.log('RECON', 'Checking robots.txt...', 14)
        recon['robots'] = self._fetch_robots(ip)

        self.results['recon'] = recon

    def _dns_enum(self, target: str) -> Dict:
        """DNS enumeration"""
        dns_info = {
            'a_records': [],
            'mx_records': [],
            'ns_records': [],
            'txt_records': [],
            'cname': []
        }

        try:
            # A records
            dns_info['a_records'].append(socket.gethostbyname(target))

            # Try to get all IPs
            try:
                ips = socket.getaddrinfo(target, None, socket.AF_INET)
                dns_info['a_records'] = list(set([ip[4][0] for ip in ips]))
            except:
                pass

            # Common DNS record checks via socket
            for prefix in ['mail', 'smtp', 'mx', 'ns1', 'ns2', 'www', 'ftp', 'vpn', 'remote']:
                try:
                    ip = socket.gethostbyname(f'{prefix}.{target}')
                    if prefix in ['mail', 'smtp', 'mx']:
                        dns_info['mx_records'].append(f'{prefix}.{target} -> {ip}')
                    elif prefix in ['ns1', 'ns2']:
                        dns_info['ns_records'].append(f'{prefix}.{target} -> {ip}')
                except:
                    pass

        except Exception as e:
            dns_info['error'] = str(e)

        return dns_info

    def _whois_lookup(self, target: str) -> Dict:
        """WHOIS lookup (basic socket-based)"""
        whois_info = {'raw': '', 'registrar': '', 'creation': '', 'expiry': ''}

        try:
            # Get TLD
            parts = target.split('.')
            if len(parts) >= 2:
                tld = parts[-1]
                whois_server = f'whois.{tld}' if tld not in ['com', 'net', 'org'] else 'whois.verisign-grs.com'

                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(5)
                sock.connect((whois_server, 43))
                sock.send((target + '\r\n').encode())

                response = b''
                while True:
                    data = sock.recv(4096)
                    if not data:
                        break
                    response += data
                sock.close()

                whois_info['raw'] = response.decode('utf-8', errors='ignore')[:2000]

                # Parse key fields
                for line in whois_info['raw'].split('\n'):
                    line_lower = line.lower()
                    if 'registrar:' in line_lower:
                        whois_info['registrar'] = line.split(':', 1)[-1].strip()
                    elif 'creation' in line_lower or 'created' in line_lower:
                        whois_info['creation'] = line.split(':', 1)[-1].strip()
                    elif 'expir' in line_lower:
                        whois_info['expiry'] = line.split(':', 1)[-1].strip()
        except:
            pass

        return whois_info

    def _subdomain_enum(self, target: str) -> List[Dict]:
        """Subdomain enumeration"""
        subdomains = []
        common_subs = [
            'www', 'mail', 'ftp', 'localhost', 'webmail', 'smtp', 'pop', 'ns1', 'ns2',
            'vpn', 'admin', 'portal', 'api', 'dev', 'staging', 'test', 'beta', 'app',
            'mobile', 'm', 'shop', 'store', 'secure', 'login', 'auth', 'sso', 'cdn',
            'static', 'assets', 'img', 'images', 'media', 'video', 'docs', 'wiki',
            'blog', 'news', 'support', 'help', 'forum', 'community', 'git', 'gitlab',
            'jenkins', 'ci', 'jira', 'confluence', 'slack', 'teams', 'office', 'exchange',
            'owa', 'autodiscover', 'remote', 'rdp', 'ssh', 'sftp', 'backup', 'db',
            'database', 'mysql', 'postgres', 'mongo', 'redis', 'elastic', 'kibana',
            'grafana', 'prometheus', 'nagios', 'zabbix', 'monitor', 'status', 'health',
            'metrics', 'analytics', 'track', 'log', 'logs', 'syslog', 'splunk', 'elk',
            'proxy', 'gateway', 'firewall', 'vpn', 'ipsec', 'openvpn', 'wireguard'
        ]

        def check_subdomain(sub):
            fqdn = f'{sub}.{target}'
            try:
                ip = socket.gethostbyname(fqdn)
                return {'subdomain': fqdn, 'ip': ip, 'status': 'active'}
            except:
                return None

        with ThreadPoolExecutor(max_workers=50) as executor:
            futures = {executor.submit(check_subdomain, sub): sub for sub in common_subs}
            for future in as_completed(futures):
                result = future.result()
                if result:
                    subdomains.append(result)

        return subdomains

    def _http_fingerprint(self, ip: str) -> Tuple[Dict, List[str]]:
        """HTTP fingerprinting and technology detection"""
        headers = {}
        technologies = []

        for port in [80, 443, 8080, 8443]:
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(3)
                sock.connect((ip, port))

                if port in [443, 8443]:
                    ctx = ssl.create_default_context()
                    ctx.check_hostname = False
                    ctx.verify_mode = ssl.CERT_NONE
                    sock = ctx.wrap_socket(sock)

                request = f'GET / HTTP/1.1\r\nHost: {ip}\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n'
                sock.send(request.encode())
                response = sock.recv(4096).decode('utf-8', errors='ignore')
                sock.close()

                # Parse headers
                for line in response.split('\r\n'):
                    if ':' in line:
                        key, val = line.split(':', 1)
                        headers[key.strip()] = val.strip()

                # Technology detection
                resp_lower = response.lower()
                tech_patterns = {
                    'Apache': 'apache', 'Nginx': 'nginx', 'IIS': 'microsoft-iis',
                    'PHP': 'x-powered-by: php', 'ASP.NET': 'asp.net', 'Node.js': 'node',
                    'Express': 'express', 'Django': 'django', 'Flask': 'flask',
                    'Ruby on Rails': 'x-powered-by: phusion', 'WordPress': 'wp-',
                    'Drupal': 'drupal', 'Joomla': 'joomla', 'Laravel': 'laravel',
                    'Spring': 'spring', 'Tomcat': 'tomcat', 'JBoss': 'jboss',
                    'WebLogic': 'weblogic', 'CloudFlare': 'cloudflare', 'AWS': 'amazons3',
                    'Varnish': 'varnish', 'HAProxy': 'haproxy'
                }

                for tech, pattern in tech_patterns.items():
                    if pattern in resp_lower:
                        technologies.append(tech)

                if technologies:
                    break

            except:
                pass

        return headers, list(set(technologies))

    def _fetch_robots(self, ip: str) -> str:
        """Fetch robots.txt"""
        for port in [80, 443]:
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(3)
                sock.connect((ip, port))

                if port == 443:
                    ctx = ssl.create_default_context()
                    ctx.check_hostname = False
                    ctx.verify_mode = ssl.CERT_NONE
                    sock = ctx.wrap_socket(sock)

                sock.send(f'GET /robots.txt HTTP/1.1\r\nHost: {ip}\r\nConnection: close\r\n\r\n'.encode())
                response = sock.recv(4096).decode('utf-8', errors='ignore')
                sock.close()

                if '200 OK' in response:
                    # Extract body
                    parts = response.split('\r\n\r\n', 1)
                    if len(parts) > 1:
                        return parts[1][:1000]
            except:
                pass
        return ''

    def _phase_scan(self, ip: str, scan_type: str, verbose: bool = True):
        """Port scanning phase"""
        self.log('SCAN', f'Scanning ports ({scan_type} mode)...', 20)

        # Create a log callback that routes to our log method
        def scan_log(msg):
            self.log('SCAN', msg, None)  # None = don't update progress bar

        scan_result = self.scanner.deep_scan(
            ip,
            scan_type,
            verbose=verbose,
            log_callback=scan_log
        )

        self.results['scan'] = {
            'ip': scan_result.ip,
            'services': scan_result.services,
            'os': scan_result.os_fingerprint,
            'scan_time': scan_result.scan_time,
            'open_ports': len(scan_result.services)
        }

        self.log('SCAN', f'Scan complete: {len(scan_result.services)} open ports in {scan_result.scan_time:.1f}s', 30)

    def _phase_enumerate(self):
        """Deep service enumeration"""
        services = self.results['scan'].get('services', [])
        enum_results = {}

        for i, svc in enumerate(services):
            port = svc['port']
            service = svc['service']
            self.log('ENUM', f'Enumerating {service} on port {port}...', 35 + (i * 10 // len(services)) if services else 35)

            enum_results[port] = self._enumerate_service(svc)

        self.results['enum'] = enum_results

    def _enumerate_service(self, svc: Dict) -> Dict:
        """Deep enumeration of a single service"""
        port = svc['port']
        service = svc['service']
        ip = self.results['ip']

        enum = {
            'service': service,
            'port': port,
            'details': {},
            'potential_vulns': [],
            'interesting_findings': []
        }

        try:
            if service in ['http', 'https', 'http-proxy', 'https-alt'] or port in [80, 443, 8080, 8443]:
                enum['details'] = self._enum_http(ip, port, service)
            elif service == 'ssh':
                enum['details'] = self._enum_ssh(ip, port)
            elif service == 'ftp':
                enum['details'] = self._enum_ftp(ip, port)
            elif service == 'smb':
                enum['details'] = self._enum_smb(ip, port)
            elif service in ['mysql', 'mssql', 'postgresql', 'mongodb', 'redis']:
                enum['details'] = self._enum_database(ip, port, service)
            elif service == 'smtp':
                enum['details'] = self._enum_smtp(ip, port)
            elif service == 'dns':
                enum['details'] = self._enum_dns(ip)
            elif service in ['rdp', 'vnc']:
                enum['details'] = self._enum_remote(ip, port, service)
        except Exception as e:
            enum['error'] = str(e)

        return enum

    def _enum_http(self, ip: str, port: int, service: str) -> Dict:
        """HTTP/HTTPS enumeration"""
        details = {
            'server': '',
            'title': '',
            'interesting_paths': [],
            'forms': False,
            'cookies': [],
            'security_headers': {},
            'potential_vulns': []
        }

        use_ssl = port in [443, 8443] or 'https' in service

        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(5)
            sock.connect((ip, port))

            if use_ssl:
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                sock = ctx.wrap_socket(sock)

            sock.send(f'GET / HTTP/1.1\r\nHost: {ip}\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n'.encode())
            response = sock.recv(8192).decode('utf-8', errors='ignore')
            sock.close()

            # Parse response
            lines = response.split('\r\n')
            for line in lines:
                if line.startswith('Server:'):
                    details['server'] = line.split(':', 1)[1].strip()
                elif line.startswith('Set-Cookie:'):
                    details['cookies'].append(line.split(':', 1)[1].strip())
                elif line.startswith('X-') or line.startswith('Content-Security-Policy') or line.startswith('Strict-Transport'):
                    key = line.split(':', 1)[0].strip()
                    details['security_headers'][key] = line.split(':', 1)[1].strip() if ':' in line else ''

            # Check title
            title_match = re.search(r'<title[^>]*>([^<]+)</title>', response, re.I)
            if title_match:
                details['title'] = title_match.group(1).strip()

            # Check for forms (potential for injection)
            if '<form' in response.lower():
                details['forms'] = True
                details['potential_vulns'].append('Forms detected - test for XSS/SQLi')

            # Missing security headers
            important_headers = ['X-Frame-Options', 'X-Content-Type-Options', 'X-XSS-Protection',
                               'Content-Security-Policy', 'Strict-Transport-Security']
            for h in important_headers:
                if h not in details['security_headers']:
                    details['potential_vulns'].append(f'Missing {h} header')

            # Check interesting paths
            paths_to_check = [
                '/admin', '/login', '/wp-admin', '/phpmyadmin', '/.git/config',
                '/.env', '/backup', '/config', '/api', '/swagger', '/graphql',
                '/actuator', '/console', '/manager', '/debug', '/trace'
            ]

            for path in paths_to_check:
                try:
                    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    sock.settimeout(2)
                    sock.connect((ip, port))
                    if use_ssl:
                        sock = ctx.wrap_socket(sock)
                    sock.send(f'GET {path} HTTP/1.1\r\nHost: {ip}\r\nConnection: close\r\n\r\n'.encode())
                    resp = sock.recv(1024).decode('utf-8', errors='ignore')
                    sock.close()

                    if '200 OK' in resp or '301' in resp or '302' in resp or '401' in resp:
                        details['interesting_paths'].append(path)
                except:
                    pass

        except Exception as e:
            details['error'] = str(e)

        return details

    def _enum_ssh(self, ip: str, port: int) -> Dict:
        """SSH enumeration"""
        details = {'version': '', 'auth_methods': [], 'potential_vulns': []}

        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(5)
            sock.connect((ip, port))
            banner = sock.recv(1024).decode('utf-8', errors='ignore')
            sock.close()

            details['version'] = banner.strip()

            # Check for old versions
            if 'OpenSSH' in banner:
                version_match = re.search(r'OpenSSH[_\s]*([\d.]+)', banner)
                if version_match:
                    ver = version_match.group(1)
                    major = int(ver.split('.')[0])
                    if major < 7:
                        details['potential_vulns'].append(f'Old OpenSSH version {ver} - multiple CVEs')
                    if major < 8:
                        details['potential_vulns'].append('Consider upgrading to OpenSSH 8.x+')

            if 'dropbear' in banner.lower():
                details['potential_vulns'].append('Dropbear SSH - check for CVE-2018-15599')

        except Exception as e:
            details['error'] = str(e)

        return details

    def _enum_ftp(self, ip: str, port: int) -> Dict:
        """FTP enumeration"""
        details = {'version': '', 'anonymous': False, 'potential_vulns': []}

        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(5)
            sock.connect((ip, port))
            banner = sock.recv(1024).decode('utf-8', errors='ignore')
            details['version'] = banner.strip()

            # Test anonymous login
            sock.send(b'USER anonymous\r\n')
            resp = sock.recv(1024).decode('utf-8', errors='ignore')
            if '331' in resp:
                sock.send(b'PASS anonymous@\r\n')
                resp = sock.recv(1024).decode('utf-8', errors='ignore')
                if '230' in resp:
                    details['anonymous'] = True
                    details['potential_vulns'].append('Anonymous FTP login allowed!')

            sock.close()

            # Check known vulns
            if 'vsftpd 2.3.4' in banner.lower():
                details['potential_vulns'].append('vsftpd 2.3.4 backdoor (CVE-2011-2523)')
            if 'proftpd 1.3.3' in banner.lower():
                details['potential_vulns'].append('ProFTPD 1.3.3c backdoor')

        except Exception as e:
            details['error'] = str(e)

        return details

    def _enum_smb(self, ip: str, port: int) -> Dict:
        """SMB enumeration"""
        details = {'version': '', 'signing': 'unknown', 'null_session': False, 'shares': [], 'potential_vulns': []}

        try:
            # Basic SMB connection test
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(5)
            sock.connect((ip, port))

            # SMB Negotiate Request (simplified)
            negotiate = bytes([
                0x00, 0x00, 0x00, 0x85,  # NetBIOS header
                0xff, 0x53, 0x4d, 0x42,  # SMB
                0x72,  # Negotiate
            ]) + b'\x00' * 128

            sock.send(negotiate)
            response = sock.recv(1024)
            sock.close()

            if response and len(response) > 4:
                if b'SMB' in response:
                    details['version'] = 'SMBv1 supported (potential EternalBlue)'
                    details['potential_vulns'].append('SMBv1 detected - check for MS17-010 (EternalBlue)')

            # Check for common SMB vulns based on OS
            os_info = self.results['scan'].get('os', {})
            if os_info.get('os') == 'Windows':
                details['potential_vulns'].extend([
                    'Check for MS17-010 (EternalBlue)',
                    'Check for CVE-2020-0796 (SMBGhost)',
                    'Test for null session enumeration'
                ])

        except Exception as e:
            details['error'] = str(e)

        return details

    def _enum_database(self, ip: str, port: int, service: str) -> Dict:
        """Database enumeration"""
        details = {'version': '', 'auth_required': True, 'potential_vulns': []}

        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(5)
            sock.connect((ip, port))

            if service == 'mysql':
                response = sock.recv(1024)
                if response:
                    # Parse MySQL greeting
                    if len(response) > 5:
                        version_end = response.find(b'\x00', 5)
                        if version_end > 5:
                            details['version'] = response[5:version_end].decode('utf-8', errors='ignore')

                    if '5.5' in details['version'] or '5.6' in details['version']:
                        details['potential_vulns'].append('MySQL auth bypass (CVE-2012-2122)')

            elif service == 'redis':
                sock.send(b'INFO\r\n')
                response = sock.recv(4096).decode('utf-8', errors='ignore')
                if 'redis_version' in response:
                    details['auth_required'] = False
                    details['potential_vulns'].append('Redis requires no authentication!')

                    version_match = re.search(r'redis_version:([\d.]+)', response)
                    if version_match:
                        details['version'] = version_match.group(1)

            elif service == 'mongodb':
                # MongoDB wire protocol query
                sock.send(b'\x41\x00\x00\x00\x3a\x30\x00\x00\xff\xff\xff\xff\xd4\x07\x00\x00\x00\x00\x00\x00admin.$cmd\x00\x00\x00\x00\x00\xff\xff\xff\xff\x1b\x00\x00\x00\x01serverStatus\x00\x00\x00\x00\x00\x00\x00\xf0\x3f\x00')
                response = sock.recv(4096)
                if response and b'version' in response:
                    details['auth_required'] = False
                    details['potential_vulns'].append('MongoDB requires no authentication!')

            sock.close()

        except Exception as e:
            details['error'] = str(e)

        return details

    def _enum_smtp(self, ip: str, port: int) -> Dict:
        """SMTP enumeration"""
        details = {'version': '', 'vrfy': False, 'expn': False, 'relay': False, 'potential_vulns': []}

        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(5)
            sock.connect((ip, port))
            banner = sock.recv(1024).decode('utf-8', errors='ignore')
            details['version'] = banner.strip()

            # EHLO
            sock.send(b'EHLO test.com\r\n')
            response = sock.recv(1024).decode('utf-8', errors='ignore')

            # Test VRFY
            sock.send(b'VRFY root\r\n')
            vrfy_resp = sock.recv(1024).decode('utf-8', errors='ignore')
            if '250' in vrfy_resp or '252' in vrfy_resp:
                details['vrfy'] = True
                details['potential_vulns'].append('VRFY command enabled - user enumeration possible')

            # Test EXPN
            sock.send(b'EXPN root\r\n')
            expn_resp = sock.recv(1024).decode('utf-8', errors='ignore')
            if '250' in expn_resp:
                details['expn'] = True
                details['potential_vulns'].append('EXPN command enabled - mailing list enumeration')

            sock.send(b'QUIT\r\n')
            sock.close()

            # Check for known vulns
            if 'exim' in banner.lower():
                details['potential_vulns'].append('Check for Exim RCE vulnerabilities')

        except Exception as e:
            details['error'] = str(e)

        return details

    def _enum_dns(self, ip: str) -> Dict:
        """DNS enumeration"""
        details = {'version': '', 'recursion': False, 'zone_transfer': False, 'potential_vulns': []}

        try:
            # DNS version query
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(5)

            # version.bind query
            query = b'\x00\x01\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07version\x04bind\x00\x00\x10\x00\x03'
            sock.sendto(query, (ip, 53))
            response, _ = sock.recvfrom(1024)
            sock.close()

            if response:
                # Check for recursion
                flags = response[2:4]
                if flags[1] & 0x80:
                    details['recursion'] = True
                    details['potential_vulns'].append('DNS recursion enabled - potential amplification')

        except Exception as e:
            details['error'] = str(e)

        return details

    def _enum_remote(self, ip: str, port: int, service: str) -> Dict:
        """RDP/VNC enumeration"""
        details = {'version': '', 'encryption': 'unknown', 'potential_vulns': []}

        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(5)
            sock.connect((ip, port))

            if service == 'vnc':
                response = sock.recv(1024).decode('utf-8', errors='ignore')
                details['version'] = response.strip()

                if 'RFB 003.003' in response:
                    details['potential_vulns'].append('Old VNC protocol - weak authentication')

            elif service == 'rdp':
                # Basic RDP detection
                details['version'] = 'RDP'
                details['potential_vulns'].extend([
                    'Check for BlueKeep (CVE-2019-0708)',
                    'Check for NLA bypass vulnerabilities',
                    'Test for weak credentials'
                ])

            sock.close()

        except Exception as e:
            details['error'] = str(e)

        return details

    def _phase_vuln_assess(self):
        """Vulnerability assessment phase"""
        vulns = []

        services = self.results['scan'].get('services', [])
        enum_results = self.results.get('enum', {})

        for svc in services:
            port = svc['port']
            service = svc['service']
            version = svc.get('version', '')
            cves = svc.get('cves', [])

            # Add CVEs from scan
            for cve in cves:
                vulns.append({
                    'type': 'CVE',
                    'id': cve,
                    'service': service,
                    'port': port,
                    'severity': self._get_cve_severity(cve),
                    'description': f'{cve} affecting {service}',
                    'verified': False
                })

            # Add potential vulns from enumeration
            enum_data = enum_results.get(port, {})
            for vuln in enum_data.get('potential_vulns', []):
                vulns.append({
                    'type': 'CONFIG',
                    'id': f'CONF-{port}',
                    'service': service,
                    'port': port,
                    'severity': 'MEDIUM',
                    'description': vuln,
                    'verified': True
                })

            # Service-specific vulnerability checks
            vulns.extend(self._check_service_vulns(svc, enum_data))

        self.results['vulns'] = vulns
        self.vulns = vulns

        self.log('VULN', f'Found {len(vulns)} potential vulnerabilities', 65)

    def _get_cve_severity(self, cve: str) -> str:
        """Get CVE severity"""
        critical_cves = ['CVE-2017-0144', 'CVE-2019-0708', 'CVE-2020-0796', 'CVE-2021-44228',
                        'CVE-2021-41773', 'CVE-2024-3094', 'CVE-2023-4966', 'CVE-2024-21887']
        high_cves = ['CVE-2016-5195', 'CVE-2021-3156', 'CVE-2021-4034']

        if cve in critical_cves:
            return 'CRITICAL'
        elif cve in high_cves:
            return 'HIGH'
        return 'MEDIUM'

    def _check_service_vulns(self, svc: Dict, enum_data: Dict) -> List[Dict]:
        """Check for service-specific vulnerabilities"""
        vulns = []
        service = svc['service']
        port = svc['port']
        version = svc.get('version', '').lower()
        banner = svc.get('banner', '').lower()

        # SSH checks
        if service == 'ssh':
            if 'openssh' in version:
                if any(v in version for v in ['4.', '5.', '6.', '7.0', '7.1', '7.2']):
                    vulns.append({
                        'type': 'VERSION', 'id': 'SSH-OLD', 'service': service, 'port': port,
                        'severity': 'HIGH', 'description': f'Outdated OpenSSH version: {version}', 'verified': True
                    })

        # FTP checks
        elif service == 'ftp':
            if enum_data.get('details', {}).get('anonymous'):
                vulns.append({
                    'type': 'CONFIG', 'id': 'FTP-ANON', 'service': service, 'port': port,
                    'severity': 'HIGH', 'description': 'Anonymous FTP access allowed', 'verified': True
                })

        # Redis checks
        elif service == 'redis':
            if not enum_data.get('details', {}).get('auth_required', True):
                vulns.append({
                    'type': 'CONFIG', 'id': 'REDIS-NOAUTH', 'service': service, 'port': port,
                    'severity': 'CRITICAL', 'description': 'Redis accessible without authentication', 'verified': True
                })

        # MongoDB checks
        elif service == 'mongodb':
            if not enum_data.get('details', {}).get('auth_required', True):
                vulns.append({
                    'type': 'CONFIG', 'id': 'MONGO-NOAUTH', 'service': service, 'port': port,
                    'severity': 'CRITICAL', 'description': 'MongoDB accessible without authentication', 'verified': True
                })

        # SMB checks
        elif service == 'smb':
            if 'smbv1' in str(enum_data).lower():
                vulns.append({
                    'type': 'PROTOCOL', 'id': 'SMB-V1', 'service': service, 'port': port,
                    'severity': 'CRITICAL', 'description': 'SMBv1 enabled - vulnerable to EternalBlue', 'verified': True
                })

        # Telnet checks
        elif service == 'telnet':
            vulns.append({
                'type': 'PROTOCOL', 'id': 'TELNET', 'service': service, 'port': port,
                'severity': 'HIGH', 'description': 'Telnet transmits credentials in cleartext', 'verified': True
            })

        return vulns

    def _phase_exploit(self, aggressive: bool):
        """Exploitation phase - safe exploit attempts"""
        exploits = []

        if not aggressive:
            self.log('EXPLOIT', 'Skipping exploitation (non-aggressive mode)', 75)
            self.results['exploits'] = []
            return

        services = self.results['scan'].get('services', [])

        for svc in services:
            port = svc['port']
            service = svc['service']

            self.log('EXPLOIT', f'Testing exploits for {service}:{port}...', 72)

            # Safe exploit tests
            if service == 'ftp':
                result = self._exploit_ftp_anon(self.results['ip'], port)
                if result['success']:
                    exploits.append(result)

            elif service == 'redis':
                result = self._exploit_redis_noauth(self.results['ip'], port)
                if result['success']:
                    exploits.append(result)

            elif service == 'mongodb':
                result = self._exploit_mongo_noauth(self.results['ip'], port)
                if result['success']:
                    exploits.append(result)

            elif service in ['http', 'https'] or port in [80, 443, 8080]:
                results = self._exploit_web(self.results['ip'], port, service)
                exploits.extend([r for r in results if r['success']])

            elif service == 'smb':
                result = self._exploit_smb_null(self.results['ip'], port)
                if result['success']:
                    exploits.append(result)

        self.results['exploits'] = exploits
        self.exploits = exploits

        self.log('EXPLOIT', f'Successful exploits: {len(exploits)}', 80)

    def _exploit_ftp_anon(self, ip: str, port: int) -> Dict:
        """Test FTP anonymous access"""
        result = {'name': 'FTP Anonymous Access', 'port': port, 'success': False, 'data': []}

        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(5)
            sock.connect((ip, port))
            sock.recv(1024)

            sock.send(b'USER anonymous\r\n')
            sock.recv(1024)
            sock.send(b'PASS anonymous@test.com\r\n')
            response = sock.recv(1024).decode('utf-8', errors='ignore')

            if '230' in response:
                result['success'] = True

                # List files
                sock.send(b'PASV\r\n')
                pasv_resp = sock.recv(1024).decode('utf-8', errors='ignore')

                sock.send(b'LIST\r\n')
                sock.recv(4096)

                result['data'] = ['Anonymous login successful']

            sock.send(b'QUIT\r\n')
            sock.close()

        except:
            pass

        return result

    def _exploit_redis_noauth(self, ip: str, port: int) -> Dict:
        """Test Redis no-auth access"""
        result = {'name': 'Redis No Authentication', 'port': port, 'success': False, 'data': []}

        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(5)
            sock.connect((ip, port))

            sock.send(b'INFO\r\n')
            response = sock.recv(4096).decode('utf-8', errors='ignore')

            if 'redis_version' in response:
                result['success'] = True

                # Get keys count
                sock.send(b'DBSIZE\r\n')
                dbsize = sock.recv(1024).decode('utf-8', errors='ignore')

                result['data'] = [
                    'Redis accessible without authentication',
                    f'Response: {response[:200]}'
                ]

            sock.close()

        except:
            pass

        return result

    def _exploit_mongo_noauth(self, ip: str, port: int) -> Dict:
        """Test MongoDB no-auth access"""
        result = {'name': 'MongoDB No Authentication', 'port': port, 'success': False, 'data': []}

        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(5)
            sock.connect((ip, port))

            # Simple MongoDB query
            query = b'\x48\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\xd4\x07\x00\x00\x00\x00\x00\x00admin.$cmd\x00\x00\x00\x00\x00\x01\x00\x00\x00\x21\x00\x00\x00\x02whatsmyuri\x00\x01\x00\x00\x00\x00\x00'
            sock.send(query)
            response = sock.recv(4096)

            if response and len(response) > 10:
                result['success'] = True
                result['data'] = ['MongoDB accessible without authentication']

            sock.close()

        except:
            pass

        return result

    def _exploit_web(self, ip: str, port: int, service: str) -> List[Dict]:
        """Web vulnerability tests"""
        results = []
        use_ssl = port in [443, 8443] or 'https' in service

        # Directory traversal test
        traversal = self._test_path_traversal(ip, port, use_ssl)
        if traversal['success']:
            results.append(traversal)

        # Common file disclosure
        disclosure = self._test_file_disclosure(ip, port, use_ssl)
        if disclosure['success']:
            results.append(disclosure)

        return results

    def _test_path_traversal(self, ip: str, port: int, use_ssl: bool) -> Dict:
        """Test for path traversal"""
        result = {'name': 'Path Traversal', 'port': port, 'success': False, 'data': []}

        payloads = [
            '/../../../etc/passwd',
            '/....//....//....//etc/passwd',
            '/%2e%2e/%2e%2e/%2e%2e/etc/passwd',
            '/..%252f..%252f..%252fetc/passwd'
        ]

        for payload in payloads:
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(3)
                sock.connect((ip, port))

                if use_ssl:
                    ctx = ssl.create_default_context()
                    ctx.check_hostname = False
                    ctx.verify_mode = ssl.CERT_NONE
                    sock = ctx.wrap_socket(sock)

                sock.send(f'GET {payload} HTTP/1.1\r\nHost: {ip}\r\nConnection: close\r\n\r\n'.encode())
                response = sock.recv(4096).decode('utf-8', errors='ignore')
                sock.close()

                if 'root:' in response or 'nobody:' in response:
                    result['success'] = True
                    result['data'] = [f'Path traversal successful with: {payload}']
                    return result

            except:
                pass

        return result

    def _test_file_disclosure(self, ip: str, port: int, use_ssl: bool) -> Dict:
        """Test for sensitive file disclosure"""
        result = {'name': 'Sensitive File Disclosure', 'port': port, 'success': False, 'data': []}

        files = ['/.git/config', '/.env', '/web.config', '/.htaccess', '/backup.sql', '/dump.sql']

        for f in files:
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(2)
                sock.connect((ip, port))

                if use_ssl:
                    ctx = ssl.create_default_context()
                    ctx.check_hostname = False
                    ctx.verify_mode = ssl.CERT_NONE
                    sock = ctx.wrap_socket(sock)

                sock.send(f'GET {f} HTTP/1.1\r\nHost: {ip}\r\nConnection: close\r\n\r\n'.encode())
                response = sock.recv(2048).decode('utf-8', errors='ignore')
                sock.close()

                if '200 OK' in response:
                    result['success'] = True
                    result['data'].append(f'Exposed: {f}')

            except:
                pass

        return result

    def _exploit_smb_null(self, ip: str, port: int) -> Dict:
        """Test SMB null session"""
        result = {'name': 'SMB Null Session', 'port': port, 'success': False, 'data': []}

        # This is a basic check - real implementation would need impacket
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(5)
            sock.connect((ip, port))

            # Send basic NetBIOS session request
            session_request = b'\x00\x00\x00\x44\xff\x53\x4d\x42\x72\x00\x00\x00\x00\x18\x43\xc8'
            session_request += b'\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xfe\xff'
            session_request += b'\x00\x00\x00\x00\x00\x21\x00\x02NT LM 0.12\x00'

            sock.send(session_request)
            response = sock.recv(1024)

            if response and b'SMB' in response:
                result['data'] = ['SMB negotiation successful - further testing needed']

            sock.close()

        except:
            pass

        return result

    def _phase_post_exploit(self):
        """Post-exploitation enumeration"""
        post = {
            'credentials_found': [],
            'sensitive_data': [],
            'lateral_movement': [],
            'persistence_options': []
        }

        # Analyze successful exploits for post-exploitation opportunities
        for exploit in self.results.get('exploits', []):
            if exploit['success']:
                if 'Redis' in exploit['name']:
                    post['persistence_options'].append('Redis: Can write SSH keys or cron jobs')
                    post['lateral_movement'].append('Redis: Can use for data exfiltration')

                elif 'MongoDB' in exploit['name']:
                    post['sensitive_data'].append('MongoDB: Check for sensitive collections')

                elif 'FTP' in exploit['name']:
                    post['sensitive_data'].append('FTP: Check for sensitive files')

                elif 'Path Traversal' in exploit['name']:
                    post['sensitive_data'].append('LFI: Can read /etc/shadow, SSH keys, configs')
                    post['credentials_found'].append('LFI: Check /etc/passwd for users')

        # Based on services found
        services = self.results['scan'].get('services', [])
        for svc in services:
            if svc['service'] == 'ssh':
                post['lateral_movement'].append(f"SSH on port {svc['port']}: Potential lateral movement")
            elif svc['service'] in ['rdp', 'winrm']:
                post['lateral_movement'].append(f"{svc['service'].upper()} on port {svc['port']}: Windows lateral movement")
            elif svc['service'] == 'smb':
                post['lateral_movement'].append('SMB: psexec, wmiexec, smbexec potential')

        self.results['post'] = post

    def _generate_report(self, target: str, ip: str, start_time: datetime) -> PentestResult:
        """Generate comprehensive pentest report"""
        end_time = datetime.now()
        duration = (end_time - start_time).total_seconds()

        # Calculate risk score
        risk_score = self._calculate_risk_score()

        # Executive summary
        exec_summary = self._generate_executive_summary()

        # Recommendations
        recommendations = self._generate_recommendations()

        return PentestResult(
            target=target,
            ip=ip,
            start_time=start_time.isoformat(),
            end_time=end_time.isoformat(),
            duration=duration,
            phases=self.results,
            vulnerabilities=self.vulns,
            exploits_attempted=self.exploits,
            risk_score=risk_score,
            executive_summary=exec_summary,
            recommendations=recommendations
        )

    def _calculate_risk_score(self) -> int:
        """Calculate overall risk score (0-100)"""
        score = 0

        # Vulnerability scoring
        for vuln in self.vulns:
            if vuln['severity'] == 'CRITICAL':
                score += 20
            elif vuln['severity'] == 'HIGH':
                score += 10
            elif vuln['severity'] == 'MEDIUM':
                score += 5

        # Successful exploits add to score
        score += len(self.exploits) * 15

        # Open high-risk services
        services = self.results['scan'].get('services', [])
        for svc in services:
            if svc['risk'] >= 7:
                score += 5

        return min(100, score)

    def _generate_executive_summary(self) -> str:
        """Generate executive summary"""
        services = self.results['scan'].get('services', [])
        critical = sum(1 for v in self.vulns if v['severity'] == 'CRITICAL')
        high = sum(1 for v in self.vulns if v['severity'] == 'HIGH')

        # Safely get OS info
        os_info = self.results.get('scan', {}).get('os', {})
        os_name = os_info.get('os', 'Unknown') if isinstance(os_info, dict) else str(os_info) if os_info else 'Unknown'

        summary = f"""
EXECUTIVE SUMMARY
=================
Target: {self.results['target']} ({self.results['ip']})
OS Detection: {os_name}

Open Ports: {len(services)}
Vulnerabilities Found: {len(self.vulns)} ({critical} Critical, {high} High)
Successful Exploits: {len(self.exploits)}

"""
        if critical > 0:
            summary += "CRITICAL: Immediate action required. Critical vulnerabilities were found.\n"
        if len(self.exploits) > 0:
            summary += "WARNING: Some vulnerabilities were successfully exploited.\n"

        return summary

    def _generate_recommendations(self) -> List[str]:
        """Generate security recommendations"""
        recs = []

        # Based on vulns
        for vuln in self.vulns:
            if vuln['severity'] == 'CRITICAL':
                recs.append(f"[CRITICAL] Remediate {vuln['id']}: {vuln['description']}")

        # Based on services
        services = self.results['scan'].get('services', [])
        service_names = [s['service'] for s in services]

        if 'telnet' in service_names:
            recs.append("[HIGH] Disable Telnet and use SSH instead")
        if 'ftp' in service_names:
            recs.append("[MEDIUM] Replace FTP with SFTP or FTPS")
        if 'smb' in service_names:
            recs.append("[HIGH] Disable SMBv1, enable SMB signing")

        # General recommendations
        recs.extend([
            "[INFO] Implement network segmentation",
            "[INFO] Enable comprehensive logging and monitoring",
            "[INFO] Conduct regular vulnerability assessments",
            "[INFO] Implement least privilege access controls"
        ])

        return recs[:15]  # Top 15 recommendations

    def generate_html_report(self, result: PentestResult) -> str:
        """Generate comprehensive HTML report with all scan data"""

        # Build timeline from phases
        timeline_html = self._generate_timeline_html(result)
        recon_html = self._generate_recon_html(result)
        enum_html = self._generate_enum_html(result)
        post_html = self._generate_post_html(result)

        html = f"""<!DOCTYPE html>
<html>
<head>
    <title>Pentest Report - {result.target}</title>
    <style>
        * {{ box-sizing: border-box; }}
        body {{ font-family: 'Segoe UI', Arial, sans-serif; margin: 0; padding: 20px; background: #0a0a0a; color: #e0e0e0; }}
        .container {{ max-width: 1400px; margin: 0 auto; }}
        h1 {{ color: #9b59b6; border-bottom: 2px solid #9b59b6; padding-bottom: 10px; }}
        h2 {{ color: #8e44ad; margin-top: 30px; border-left: 4px solid #8e44ad; padding-left: 15px; }}
        h3 {{ color: #a569bd; }}
        h4 {{ color: #bb8fce; margin-top: 20px; }}
        .summary-box {{ background: linear-gradient(135deg, #1a1a2e 0%, #16213e 100%); padding: 20px; border-radius: 8px; margin: 20px 0; border-left: 4px solid #9b59b6; }}
        .critical {{ color: #e74c3c; font-weight: bold; }}
        .high {{ color: #e67e22; font-weight: bold; }}
        .medium {{ color: #f1c40f; }}
        .low {{ color: #3498db; }}
        .info {{ color: #95a5a6; }}
        .success {{ color: #2ecc71; }}
        table {{ width: 100%; border-collapse: collapse; margin: 15px 0; background: #16213e; border-radius: 8px; overflow: hidden; }}
        th, td {{ padding: 12px; text-align: left; border-bottom: 1px solid #333; }}
        th {{ background: #1a1a2e; color: #9b59b6; font-weight: 600; }}
        tr:hover {{ background: #1f2940; }}
        .risk-score {{ font-size: 72px; font-weight: bold; text-align: center; padding: 30px; }}
        .risk-critical {{ color: #e74c3c; text-shadow: 0 0 20px rgba(231,76,60,0.5); }}
        .risk-high {{ color: #e67e22; text-shadow: 0 0 20px rgba(230,126,34,0.5); }}
        .risk-medium {{ color: #f1c40f; text-shadow: 0 0 20px rgba(241,196,15,0.5); }}
        .risk-low {{ color: #2ecc71; text-shadow: 0 0 20px rgba(46,204,113,0.5); }}
        pre {{ background: #16213e; padding: 15px; border-radius: 4px; overflow-x: auto; font-size: 12px; border: 1px solid #333; }}
        code {{ background: #1a1a2e; padding: 2px 6px; border-radius: 3px; font-family: 'Consolas', monospace; }}
        .phase {{ background: linear-gradient(135deg, #16213e 0%, #1a1a2e 100%); padding: 20px; margin: 15px 0; border-radius: 8px; border-left: 4px solid #3498db; }}
        .phase-header {{ display: flex; justify-content: space-between; align-items: center; margin-bottom: 10px; }}
        .phase-number {{ background: #9b59b6; color: white; padding: 5px 12px; border-radius: 20px; font-size: 12px; font-weight: bold; }}
        .exploit-success {{ background: linear-gradient(135deg, #1a4d2e 0%, #0d3320 100%); border-left: 4px solid #2ecc71; }}
        .exploit-failed {{ background: linear-gradient(135deg, #4d1a1a 0%, #330d0d 100%); border-left: 4px solid #e74c3c; }}
        .vuln-card {{ background: #1a1a2e; padding: 20px; margin: 15px 0; border-radius: 8px; border-left: 4px solid #e67e22; }}
        .vuln-card.critical {{ border-left-color: #e74c3c; background: linear-gradient(135deg, #2d1a1a 0%, #1a1a2e 100%); }}
        .vuln-card.high {{ border-left-color: #e67e22; }}
        .vuln-card.medium {{ border-left-color: #f1c40f; }}
        .stat-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 20px; margin: 20px 0; }}
        .stat-box {{ background: #16213e; padding: 20px; border-radius: 8px; text-align: center; }}
        .stat-number {{ font-size: 36px; font-weight: bold; color: #9b59b6; }}
        .stat-label {{ color: #888; font-size: 12px; text-transform: uppercase; margin-top: 5px; }}
        .timeline {{ position: relative; padding-left: 30px; }}
        .timeline::before {{ content: ''; position: absolute; left: 10px; top: 0; bottom: 0; width: 2px; background: #333; }}
        .timeline-item {{ position: relative; padding: 15px 0; }}
        .timeline-item::before {{ content: ''; position: absolute; left: -24px; top: 20px; width: 12px; height: 12px; border-radius: 50%; background: #9b59b6; border: 2px solid #1a1a2e; }}
        .timeline-item.success::before {{ background: #2ecc71; }}
        .timeline-item.warning::before {{ background: #f1c40f; }}
        .timeline-item.error::before {{ background: #e74c3c; }}
        .timeline-time {{ color: #666; font-size: 11px; font-family: 'Consolas', monospace; }}
        .timeline-content {{ background: #16213e; padding: 10px 15px; border-radius: 6px; margin-top: 5px; }}
        .tag {{ display: inline-block; padding: 3px 8px; border-radius: 4px; font-size: 11px; margin: 2px; }}
        .tag-tech {{ background: #2980b9; color: white; }}
        .tag-cve {{ background: #c0392b; color: white; }}
        .tag-port {{ background: #27ae60; color: white; }}
        .collapsible {{ cursor: pointer; padding: 15px; background: #16213e; border: none; width: 100%; text-align: left; color: #e0e0e0; border-radius: 8px; margin-top: 10px; }}
        .collapsible:hover {{ background: #1f2940; }}
        .collapsible::after {{ content: '\\25BC'; float: right; }}
        .collapsible.active::after {{ content: '\\25B2'; }}
        .collapse-content {{ max-height: 0; overflow: hidden; transition: max-height 0.3s; background: #0d1117; border-radius: 0 0 8px 8px; }}
        .collapse-content.show {{ max-height: 2000px; }}
        .nav-toc {{ position: fixed; right: 20px; top: 100px; background: #16213e; padding: 15px; border-radius: 8px; max-width: 200px; font-size: 12px; }}
        .nav-toc a {{ color: #9b59b6; text-decoration: none; display: block; padding: 5px 0; }}
        .nav-toc a:hover {{ color: #bb8fce; }}
        @media (max-width: 1600px) {{ .nav-toc {{ display: none; }} }}
        .badge {{ display: inline-block; padding: 4px 10px; border-radius: 12px; font-size: 11px; font-weight: bold; }}
        .badge-critical {{ background: #e74c3c; color: white; }}
        .badge-high {{ background: #e67e22; color: white; }}
        .badge-medium {{ background: #f1c40f; color: #333; }}
        .badge-low {{ background: #3498db; color: white; }}
        .badge-info {{ background: #95a5a6; color: white; }}
        .grid-2 {{ display: grid; grid-template-columns: 1fr 1fr; gap: 20px; }}
        @media (max-width: 900px) {{ .grid-2 {{ grid-template-columns: 1fr; }} }}
        .finding-box {{ background: #16213e; border-radius: 8px; padding: 15px; margin: 10px 0; }}
        .finding-title {{ font-weight: bold; color: #bb8fce; margin-bottom: 10px; }}
        .raw-data {{ font-family: 'Consolas', monospace; font-size: 11px; white-space: pre-wrap; word-break: break-all; }}
    </style>
    <script>
        function toggleCollapse(el) {{
            el.classList.toggle('active');
            var content = el.nextElementSibling;
            content.classList.toggle('show');
        }}
    </script>
</head>
<body>
    <!-- Navigation TOC -->
    <nav class="nav-toc">
        <strong style="color: #9b59b6;">Contents</strong>
        <a href="#summary">Executive Summary</a>
        <a href="#stats">Statistics</a>
        <a href="#timeline">Timeline</a>
        <a href="#recon">Reconnaissance</a>
        <a href="#ports">Ports & Services</a>
        <a href="#enum">Enumeration</a>
        <a href="#vulns">Vulnerabilities</a>
        <a href="#exploits">Exploits</a>
        <a href="#post">Post-Exploitation</a>
        <a href="#recommendations">Recommendations</a>
    </nav>

    <div class="container">
        <h1>🔮 Automated Penetration Test Report</h1>
        <p style="color: #888; margin-top: -10px;">Generated by Purple Surface Attack Scan v4.0</p>

        <!-- Target Info Header -->
        <div class="summary-box" id="summary">
            <div class="grid-2">
                <div>
                    <h3 style="margin-top: 0;">Target Information</h3>
                    <p><strong>Target:</strong> <code>{result.target}</code></p>
                    <p><strong>IP Address:</strong> <code>{result.ip}</code></p>
                    <p><strong>Scan Duration:</strong> {result.duration:.2f} seconds</p>
                    <p><strong>Start Time:</strong> {result.start_time}</p>
                    <p><strong>End Time:</strong> {result.end_time}</p>
                </div>
                <div style="text-align: center;">
                    <h3 style="margin-top: 0;">Risk Score</h3>
                    <div class="risk-score {'risk-critical' if result.risk_score >= 75 else 'risk-high' if result.risk_score >= 50 else 'risk-medium' if result.risk_score >= 25 else 'risk-low'}">
                        {result.risk_score}<span style="font-size: 24px;">/100</span>
                    </div>
                    <p style="color: #888;">{'CRITICAL - Immediate Action Required' if result.risk_score >= 75 else 'HIGH - Significant Risk' if result.risk_score >= 50 else 'MEDIUM - Moderate Risk' if result.risk_score >= 25 else 'LOW - Acceptable Risk'}</p>
                </div>
            </div>
        </div>

        <!-- Statistics Grid -->
        <div class="stat-grid" id="stats">
            <div class="stat-box">
                <div class="stat-number">{len(result.phases.get('scan', dict()).get('services', []))}</div>
                <div class="stat-label">Open Ports</div>
            </div>
            <div class="stat-box">
                <div class="stat-number" style="color: #e74c3c;">{len([v for v in result.vulnerabilities if v.get('severity') == 'CRITICAL'])}</div>
                <div class="stat-label">Critical Vulns</div>
            </div>
            <div class="stat-box">
                <div class="stat-number" style="color: #e67e22;">{len([v for v in result.vulnerabilities if v.get('severity') == 'HIGH'])}</div>
                <div class="stat-label">High Vulns</div>
            </div>
            <div class="stat-box">
                <div class="stat-number" style="color: #2ecc71;">{len(result.exploits_attempted)}</div>
                <div class="stat-label">Successful Exploits</div>
            </div>
        </div>

        <!-- Executive Summary -->
        <div class="summary-box">
            <h2 style="margin-top: 0;">Executive Summary</h2>
            <pre style="background: transparent; border: none; padding: 0; white-space: pre-wrap;">{result.executive_summary}</pre>
        </div>

        <!-- Timeline -->
        <h2 id="timeline">📅 Scan Timeline</h2>
        {timeline_html}

        <!-- Reconnaissance Data -->
        <h2 id="recon">🔍 Phase 1: Reconnaissance</h2>
        {recon_html}

        <!-- Ports & Services -->
        <h2 id="ports">🔌 Phase 2: Port Scanning</h2>
        <table>
            <tr>
                <th>Port</th>
                <th>Protocol</th>
                <th>Service</th>
                <th>Version</th>
                <th>Banner</th>
                <th>CVEs</th>
                <th>Risk</th>
            </tr>
"""

        services = result.phases.get('scan', {}).get('services', [])
        for svc in services:
            risk_class = 'critical' if svc['risk'] >= 8 else 'high' if svc['risk'] >= 6 else 'medium' if svc['risk'] >= 4 else 'low'
            cves = svc.get('cves', [])
            cve_html = ' '.join([f'<span class="tag tag-cve">{cve}</span>' for cve in cves[:3]]) if cves else '<span class="info">None</span>'
            if len(cves) > 3:
                cve_html += f' <span class="info">+{len(cves)-3} more</span>'
            banner = svc.get('banner', '')[:50] + ('...' if len(svc.get('banner', '')) > 50 else '')
            html += f"""<tr>
                <td><span class="tag tag-port">{svc['port']}</span></td>
                <td>TCP</td>
                <td><strong>{svc['service']}</strong></td>
                <td>{svc.get('version', 'Unknown')}</td>
                <td><code style="font-size: 10px;">{banner or 'N/A'}</code></td>
                <td>{cve_html}</td>
                <td><span class="badge badge-{risk_class}">{svc['risk']}/10</span></td>
            </tr>\n"""

        html += """</table>

        <!-- Enumeration Results -->
        <h2 id="enum">📋 Phase 3: Service Enumeration</h2>
"""
        html += enum_html

        # Vulnerabilities
        html += """
        <h2 id="vulns">⚠️ Phase 4: Vulnerability Assessment</h2>
"""

        if result.vulnerabilities:
            # Group by severity
            for severity in ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']:
                vulns_by_sev = [v for v in result.vulnerabilities if v.get('severity') == severity]
                if vulns_by_sev:
                    html += f'<h3 class="{severity.lower()}">{severity} ({len(vulns_by_sev)})</h3>\n'
                    for vuln in vulns_by_sev:
                        html += f"""
        <div class="vuln-card {severity.lower()}">
            <div style="display: flex; justify-content: space-between; align-items: start;">
                <div>
                    <h4 style="margin: 0;">{vuln['id']}</h4>
                    <p style="margin: 5px 0;"><strong>Service:</strong> {vuln['service']} on port {vuln['port']}</p>
                </div>
                <span class="badge badge-{severity.lower()}">{severity}</span>
            </div>
            <p><strong>Description:</strong> {vuln['description']}</p>
            <p><strong>Verified:</strong> {'<span class="success">✓ Confirmed</span>' if vuln.get('verified') else '<span class="info">Unconfirmed</span>'}</p>
            {'<p><strong>CVSS Score:</strong> ' + str(vuln.get('cvss', 'N/A')) + '</p>' if vuln.get('cvss') else ''}
            {'<p><strong>Reference:</strong> <a href="https://nvd.nist.gov/vuln/detail/' + vuln['id'] + '" target="_blank">' + vuln['id'] + '</a></p>' if vuln['id'].startswith('CVE-') else ''}
        </div>
"""
        else:
            html += '<p class="info">No vulnerabilities detected.</p>'

        # Exploits
        html += """
        <h2 id="exploits">💥 Phase 5: Exploitation Results</h2>
"""

        if result.exploits_attempted:
            html += '<div class="stat-grid">'
            for exp in result.exploits_attempted:
                html += f"""
            <div class="phase exploit-success">
                <div class="phase-header">
                    <h3 class="success" style="margin: 0;">✓ {exp['name']}</h3>
                    <span class="badge badge-critical">EXPLOITED</span>
                </div>
                <p><strong>Target Port:</strong> {exp['port']}</p>
                <p><strong>Technique:</strong> {exp.get('technique', 'Unknown')}</p>
                <button class="collapsible" onclick="toggleCollapse(this)">View Details</button>
                <div class="collapse-content">
                    <div style="padding: 15px;">
                        <p><strong>Data Retrieved:</strong></p>
                        <pre class="raw-data">{chr(10).join(exp.get('data', ['No data']))}</pre>
                    </div>
                </div>
            </div>
"""
            html += '</div>'
        else:
            html += '<div class="phase"><p class="info">No successful exploits. The target appears to be well-hardened against automated attacks.</p></div>'

        # Post-Exploitation
        html += """
        <h2 id="post">🎯 Phase 6: Post-Exploitation Analysis</h2>
"""
        html += post_html

        # Recommendations
        html += """
        <h2 id="recommendations">📝 Recommendations</h2>
        <div class="summary-box">
"""

        for i, rec in enumerate(result.recommendations, 1):
            if '[CRITICAL]' in rec:
                badge = '<span class="badge badge-critical">CRITICAL</span>'
            elif '[HIGH]' in rec:
                badge = '<span class="badge badge-high">HIGH</span>'
            elif '[MEDIUM]' in rec:
                badge = '<span class="badge badge-medium">MEDIUM</span>'
            else:
                badge = '<span class="badge badge-info">INFO</span>'

            rec_text = rec.replace('[CRITICAL]', '').replace('[HIGH]', '').replace('[MEDIUM]', '').replace('[INFO]', '').strip()
            html += f'<p>{badge} {rec_text}</p>\n'

        html += """
        </div>

        <!-- Raw Data Export -->
        <h2>📦 Raw Data</h2>
        <button class="collapsible" onclick="toggleCollapse(this)">View Raw JSON Data</button>
        <div class="collapse-content">
            <pre class="raw-data" style="max-height: 500px; overflow: auto;">"""

        import json
        try:
            raw_json = json.dumps(asdict(result), indent=2, default=str)
        except:
            raw_json = str(result.phases)
        html += raw_json

        html += """</pre>
        </div>

        <!-- Disclaimer -->
        <div class="summary-box" style="margin-top: 40px; border-left-color: #e74c3c;">
            <h2 style="margin-top: 0; color: #e74c3c;">⚠️ Legal Disclaimer</h2>
            <p>This report was generated by an automated penetration testing tool for <strong>authorized security assessments only</strong>.</p>
            <ul>
                <li>All testing activities must be performed with explicit written authorization</li>
                <li>Findings should be validated by a qualified security professional</li>
                <li>Unauthorized access to computer systems is illegal under CFAA and similar laws</li>
                <li>This tool is for educational and authorized testing purposes only</li>
            </ul>
        </div>

        <footer style="text-align: center; margin-top: 40px; padding: 20px; color: #666; border-top: 1px solid #333;">
            <p>🔮 Generated by <strong>Purple Surface Attack Scan v4.0</strong></p>
            <p style="font-size: 11px;">Automated Pentest Engine | Report generated on """ + datetime.now().strftime('%Y-%m-%d %H:%M:%S') + """</p>
        </footer>
    </div>
</body>
</html>
"""
        return html

    def _generate_timeline_html(self, result: PentestResult) -> str:
        """Generate timeline HTML from scan phases"""
        html = '<div class="timeline">'

        phase_info = [
            ('INIT', 'Scan Initialized', 'info'),
            ('RECON', 'Reconnaissance Complete', 'success' if result.phases.get('recon') else 'info'),
            ('SCAN', 'Port Scan Complete', 'success' if result.phases.get('scan', {}).get('services') else 'warning'),
            ('ENUM', 'Enumeration Complete', 'success' if result.phases.get('enum') else 'info'),
            ('VULN', 'Vulnerability Assessment Complete', 'warning' if result.vulnerabilities else 'success'),
            ('EXPLOIT', 'Exploitation Phase Complete', 'success' if result.exploits_attempted else 'info'),
            ('POST', 'Post-Exploitation Complete', 'success' if result.phases.get('post') else 'info'),
            ('REPORT', 'Report Generated', 'success'),
        ]

        for phase, desc, status in phase_info:
            html += f'''
            <div class="timeline-item {status}">
                <div class="timeline-time">{phase}</div>
                <div class="timeline-content">
                    <strong>{desc}</strong>
                </div>
            </div>'''

        html += '</div>'
        return html

    def _generate_recon_html(self, result: PentestResult) -> str:
        """Generate reconnaissance section HTML"""
        recon = result.phases.get('recon', {})
        html = '<div class="grid-2">'

        # DNS Info
        dns = recon.get('dns', {})
        html += '''<div class="finding-box">
            <div class="finding-title">🌐 DNS Records</div>'''
        if dns:
            for record_type, records in dns.items():
                if records:
                    html += f'<p><strong>{record_type}:</strong> '
                    if isinstance(records, list):
                        html += ', '.join([f'<code>{r}</code>' for r in records[:5]])
                        if len(records) > 5:
                            html += f' <span class="info">+{len(records)-5} more</span>'
                    else:
                        html += f'<code>{records}</code>'
                    html += '</p>'
        else:
            html += '<p class="info">No DNS records retrieved</p>'
        html += '</div>'

        # WHOIS Info
        whois = recon.get('whois', {})
        html += '''<div class="finding-box">
            <div class="finding-title">📋 WHOIS Information</div>'''
        if whois:
            for key, value in list(whois.items())[:6]:
                html += f'<p><strong>{key}:</strong> {value}</p>'
        else:
            html += '<p class="info">No WHOIS data retrieved</p>'
        html += '</div>'

        # Subdomains
        subdomains = recon.get('subdomains', [])
        html += '''<div class="finding-box">
            <div class="finding-title">🔗 Subdomains Discovered</div>'''
        if subdomains:
            html += '<p>'
            for sub in subdomains[:10]:
                html += f'<span class="tag tag-tech">{sub}</span> '
            if len(subdomains) > 10:
                html += f'<span class="info">+{len(subdomains)-10} more</span>'
            html += '</p>'
        else:
            html += '<p class="info">No subdomains discovered</p>'
        html += '</div>'

        # Technologies
        techs = recon.get('technologies', [])
        html += '''<div class="finding-box">
            <div class="finding-title">🛠️ Technologies Detected</div>'''
        if techs:
            html += '<p>'
            for tech in techs:
                html += f'<span class="tag tag-tech">{tech}</span> '
            html += '</p>'
        else:
            html += '<p class="info">No technologies fingerprinted</p>'
        html += '</div>'

        # HTTP Headers
        headers = recon.get('headers', {})
        html += '''<div class="finding-box">
            <div class="finding-title">📨 HTTP Headers</div>'''
        if headers:
            html += '<pre class="raw-data" style="max-height: 150px; overflow: auto;">'
            for key, value in headers.items():
                html += f'{key}: {value}\n'
            html += '</pre>'
        else:
            html += '<p class="info">No HTTP headers retrieved</p>'
        html += '</div>'

        # Robots.txt
        robots = recon.get('robots', '')
        html += '''<div class="finding-box">
            <div class="finding-title">🤖 robots.txt</div>'''
        if robots:
            html += f'<pre class="raw-data" style="max-height: 150px; overflow: auto;">{robots}</pre>'
        else:
            html += '<p class="info">No robots.txt found</p>'
        html += '</div>'

        html += '</div>'
        return html

    def _generate_enum_html(self, result: PentestResult) -> str:
        """Generate enumeration section HTML"""
        enum = result.phases.get('enum', {})
        html = ''

        if not enum:
            return '<div class="phase"><p class="info">No detailed enumeration data collected.</p></div>'

        for service, data in enum.items():
            service_str = str(service)
            html += f'''<div class="phase">
                <div class="phase-header">
                    <h4 style="margin: 0;">{service_str.upper()} Enumeration</h4>
                    <span class="phase-number">{service_str}</span>
                </div>'''

            if isinstance(data, dict):
                for key, value in data.items():
                    if isinstance(value, list):
                        html += f'<p><strong>{key}:</strong></p><ul>'
                        for item in value[:10]:
                            html += f'<li><code>{item}</code></li>'
                        if len(value) > 10:
                            html += f'<li class="info">... +{len(value)-10} more</li>'
                        html += '</ul>'
                    elif isinstance(value, dict):
                        html += f'<p><strong>{key}:</strong></p><pre class="raw-data">'
                        for k, v in value.items():
                            html += f'{k}: {v}\n'
                        html += '</pre>'
                    else:
                        html += f'<p><strong>{key}:</strong> <code>{value}</code></p>'
            elif isinstance(data, list):
                html += '<ul>'
                for item in data[:15]:
                    html += f'<li><code>{item}</code></li>'
                html += '</ul>'
            else:
                html += f'<p><code>{data}</code></p>'

            html += '</div>'

        return html

    def _generate_post_html(self, result: PentestResult) -> str:
        """Generate post-exploitation section HTML"""
        post = result.phases.get('post', {})

        if not post:
            return '<div class="phase"><p class="info">No post-exploitation analysis performed (no successful exploits to leverage).</p></div>'

        html = '<div class="grid-2">'

        # Lateral Movement Opportunities
        lateral = post.get('lateral_movement', [])
        html += '''<div class="finding-box">
            <div class="finding-title">🔄 Lateral Movement Opportunities</div>'''
        if lateral:
            for lm in lateral:
                if isinstance(lm, dict):
                    html += f'<p>• <strong>{lm.get("type", "Unknown")}:</strong> {lm.get("description", "")}</p>'
                else:
                    html += f'<p>• {lm}</p>'
        else:
            html += '<p class="info">No lateral movement paths identified</p>'
        html += '</div>'

        # Persistence Opportunities
        persistence = post.get('persistence', [])
        html += '''<div class="finding-box">
            <div class="finding-title">🔒 Persistence Mechanisms</div>'''
        if persistence:
            for p in persistence:
                if isinstance(p, dict):
                    html += f'<p>• <strong>{p.get("type", "Unknown")}:</strong> {p.get("description", "")}</p>'
                else:
                    html += f'<p>• {p}</p>'
        else:
            html += '<p class="info">No persistence mechanisms identified</p>'
        html += '</div>'

        # Privilege Escalation
        privesc = post.get('privilege_escalation', [])
        html += '''<div class="finding-box">
            <div class="finding-title">⬆️ Privilege Escalation Paths</div>'''
        if privesc:
            for pe in privesc:
                if isinstance(pe, dict):
                    html += f'<p>• <strong>{pe.get("type", "Unknown")}:</strong> {pe.get("description", "")}</p>'
                else:
                    html += f'<p>• {pe}</p>'
        else:
            html += '<p class="info">No privilege escalation paths identified</p>'
        html += '</div>'

        # Data Exfil Points
        exfil = post.get('data_exfiltration', [])
        html += '''<div class="finding-box">
            <div class="finding-title">📤 Data Exfiltration Points</div>'''
        if exfil:
            for ex in exfil:
                if isinstance(ex, dict):
                    html += f'<p>• <strong>{ex.get("type", "Unknown")}:</strong> {ex.get("description", "")}</p>'
                else:
                    html += f'<p>• {ex}</p>'
        else:
            html += '<p class="info">No data exfiltration points identified</p>'
        html += '</div>'

        html += '</div>'
        return html


if __name__ == '__main__':
    import sys

    if len(sys.argv) > 1 and sys.argv[1] == '--pentest':
        target = sys.argv[2] if len(sys.argv) > 2 else 'scanme.nmap.org'

        def progress(phase, msg, pct):
            print(f'[{phase}] {msg} ({pct}%)')

        pentest = AutoPentest(callback=progress)
        result = pentest.run(target, aggressive=True)

        print('\n' + '='*60)
        print(result.executive_summary)
        print(f'Risk Score: {result.risk_score}/100')
        print(f'Vulnerabilities: {len(result.vulnerabilities)}')
        print(f'Successful Exploits: {len(result.exploits_attempted)}')

        # Save HTML report
        html = pentest.generate_html_report(result)
        with open(f'pentest_report_{target.replace(".", "_")}.html', 'w') as f:
            f.write(html)
        print(f'\nHTML report saved!')

    else:
        target = sys.argv[1] if len(sys.argv) > 1 else 'scanme.nmap.org'
        scanner = DeepScanner(timeout=2.0, threads=30)
        print(f'Scanning {target}...')
        result = scanner.deep_scan(target, 'common')
        print(f'\nFound {len(result.services)} open ports:')
        for svc in result.services:
            print(f"  {svc['port']}/tcp - {svc['service']} - {svc['version']} (Risk: {svc['risk']})")
            if svc['cves']:
                print(f"    CVEs: {', '.join(svc['cves'])}")
        print(f"\nOS: {result.os_fingerprint['os']} ({result.os_fingerprint['confidence']}% confidence)")
        print(f"Scan time: {result.scan_time:.2f}s")
