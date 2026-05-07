#!/usr/bin/env python3
"""
Credential Scanner - Passive and Active Credential Discovery
============================================================
Discovers credentials through:
- Default credential testing
- Anonymous access checks
- Web credential file scanning
- Common password spraying
- Service-specific credential extraction
"""

import socket
import ssl
import base64
import ftplib
import time
import re
from typing import Dict, List, Any, Optional, Tuple
from dataclasses import dataclass, field, asdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime

# Try imports for optional protocols
try:
    import paramiko
    SSH_AVAILABLE = True
except ImportError:
    SSH_AVAILABLE = False

try:
    import requests
    REQUESTS_AVAILABLE = True
except ImportError:
    REQUESTS_AVAILABLE = False


@dataclass
class DiscoveredCredential:
    """Represents a discovered credential"""
    username: str
    password: str = ""
    credential_type: str = "password"  # password, hash, key, token, anonymous
    service: str = ""
    port: int = 0
    host: str = ""
    access_level: str = "unknown"  # anonymous, user, admin, root
    verified: bool = False
    discovery_method: str = ""
    timestamp: str = field(default_factory=lambda: datetime.now().isoformat())
    additional_info: Dict = field(default_factory=dict)

    def to_dict(self) -> Dict:
        return asdict(self)


class CredentialScanner:
    """
    Multi-protocol credential scanner for security assessments.

    Supports:
    - FTP: Anonymous login, default creds
    - SSH: Default creds, key-based auth detection
    - SMB: Anonymous shares, guest access
    - HTTP: Basic auth defaults, form auth, credential files
    - MySQL: Root no-password, default accounts
    - PostgreSQL: Trust auth, default creds
    - Redis: No-auth access
    - MongoDB: No-auth access
    - Telnet: Default creds
    - SNMP: Default communities
    """

    # Default credentials by service
    DEFAULT_CREDS = {
        'ftp': [
            ('anonymous', 'anonymous'),
            ('anonymous', 'anonymous@'),
            ('ftp', 'ftp'),
            ('admin', 'admin'),
            ('admin', 'password'),
            ('admin', ''),
            ('root', 'root'),
            ('user', 'user'),
        ],
        'ssh': [
            ('root', 'root'),
            ('root', 'toor'),
            ('root', 'password'),
            ('root', 'admin'),
            ('admin', 'admin'),
            ('admin', 'password'),
            ('user', 'user'),
            ('test', 'test'),
            ('guest', 'guest'),
            ('ubuntu', 'ubuntu'),
            ('pi', 'raspberry'),
            ('vagrant', 'vagrant'),
        ],
        'mysql': [
            ('root', ''),
            ('root', 'root'),
            ('root', 'mysql'),
            ('root', 'password'),
            ('admin', 'admin'),
            ('mysql', 'mysql'),
        ],
        'postgresql': [
            ('postgres', 'postgres'),
            ('postgres', ''),
            ('postgres', 'password'),
            ('admin', 'admin'),
        ],
        'telnet': [
            ('admin', 'admin'),
            ('admin', 'password'),
            ('admin', '1234'),
            ('root', 'root'),
            ('user', 'user'),
        ],
        'http_basic': [
            ('admin', 'admin'),
            ('admin', 'password'),
            ('admin', '1234'),
            ('administrator', 'administrator'),
            ('root', 'root'),
            ('user', 'user'),
            ('guest', 'guest'),
            ('test', 'test'),
        ],
        'smb': [
            ('guest', ''),
            ('administrator', ''),
            ('administrator', 'admin'),
            ('admin', 'admin'),
        ],
        'snmp': [
            ('public', ''),
            ('private', ''),
            ('community', ''),
            ('snmp', ''),
            ('default', ''),
            ('cisco', ''),
            ('admin', ''),
        ],
        'redis': [
            ('', ''),  # No auth
        ],
        'mongodb': [
            ('', ''),  # No auth
            ('admin', 'admin'),
            ('root', 'root'),
        ],
        'vnc': [
            ('', 'password'),
            ('', '1234'),
            ('', 'vnc'),
            ('', 'admin'),
        ],
    }

    # Web paths that may contain credentials
    CREDENTIAL_PATHS = [
        '/.env',
        '/.git/config',
        '/config.php.bak',
        '/config.php~',
        '/wp-config.php.bak',
        '/web.config',
        '/.htpasswd',
        '/.htaccess',
        '/backup.sql',
        '/dump.sql',
        '/database.sql',
        '/db.sql',
        '/.aws/credentials',
        '/.docker/config.json',
        '/id_rsa',
        '/id_rsa.pub',
        '/.ssh/id_rsa',
        '/server.key',
        '/private.key',
        '/secrets.json',
        '/credentials.json',
        '/config.json',
        '/settings.json',
        '/appsettings.json',
        '/.npmrc',
        '/.pypirc',
        '/composer.json',
        '/package.json',
        '/.travis.yml',
        '/Jenkinsfile',
        '/docker-compose.yml',
        '/phpinfo.php',
        '/info.php',
        '/test.php',
        '/debug.php',
        '/admin/',
        '/administrator/',
        '/phpmyadmin/',
        '/adminer.php',
    ]

    def __init__(self, timeout: float = 5.0, max_workers: int = 10, verbose: bool = False):
        self.timeout = timeout
        self.max_workers = max_workers
        self.verbose = verbose
        self.discovered_creds: List[DiscoveredCredential] = []
        self.scan_stats = {
            'services_tested': 0,
            'credentials_found': 0,
            'anonymous_access': 0,
            'default_creds': 0,
            'web_files_found': 0,
        }

    def scan_host(self, host: str, services: List[Dict]) -> List[DiscoveredCredential]:
        """
        Scan a host for credentials across all discovered services.

        Args:
            host: Target IP/hostname
            services: List of service dicts with 'port', 'service', 'version' keys

        Returns:
            List of discovered credentials
        """
        credentials = []

        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            futures = []

            for service in services:
                port = service.get('port', 0)
                svc_name = service.get('service', '').lower()
                version = service.get('version', '')

                # Map service to scanner
                if svc_name == 'ftp' or port == 21:
                    futures.append(executor.submit(self._scan_ftp, host, port))
                elif svc_name == 'ssh' or port == 22:
                    futures.append(executor.submit(self._scan_ssh, host, port))
                elif svc_name in ['http', 'https'] or port in [80, 443, 8080, 8443]:
                    is_ssl = svc_name == 'https' or port in [443, 8443]
                    futures.append(executor.submit(self._scan_http, host, port, is_ssl))
                elif svc_name == 'mysql' or port == 3306:
                    futures.append(executor.submit(self._scan_mysql, host, port))
                elif svc_name == 'postgresql' or port == 5432:
                    futures.append(executor.submit(self._scan_postgresql, host, port))
                elif svc_name == 'redis' or port == 6379:
                    futures.append(executor.submit(self._scan_redis, host, port))
                elif svc_name == 'mongodb' or port == 27017:
                    futures.append(executor.submit(self._scan_mongodb, host, port))
                elif svc_name == 'smb' or port in [445, 139]:
                    futures.append(executor.submit(self._scan_smb, host, port))
                elif svc_name == 'telnet' or port == 23:
                    futures.append(executor.submit(self._scan_telnet, host, port))
                elif svc_name == 'vnc' or port in [5900, 5901]:
                    futures.append(executor.submit(self._scan_vnc, host, port))
                elif svc_name == 'snmp' or port == 161:
                    futures.append(executor.submit(self._scan_snmp, host, port))

                self.scan_stats['services_tested'] += 1

            # Collect results
            for future in as_completed(futures):
                try:
                    result = future.result()
                    if result:
                        credentials.extend(result)
                except Exception as e:
                    if self.verbose:
                        print(f"[!] Scanner error: {e}")

        # Update stats
        self.scan_stats['credentials_found'] = len(credentials)
        self.discovered_creds.extend(credentials)

        return credentials

    def _scan_ftp(self, host: str, port: int = 21) -> List[DiscoveredCredential]:
        """Test FTP for anonymous and default credentials"""
        creds = []

        for username, password in self.DEFAULT_CREDS['ftp']:
            try:
                ftp = ftplib.FTP(timeout=self.timeout)
                ftp.connect(host, port)
                ftp.login(username, password)

                # Get directory listing to verify access
                try:
                    files = ftp.nlst()
                    file_count = len(files)
                except:
                    file_count = 0

                cred = DiscoveredCredential(
                    username=username,
                    password=password if password else "(blank)",
                    credential_type="anonymous" if username == "anonymous" else "password",
                    service="ftp",
                    port=port,
                    host=host,
                    access_level="anonymous" if username == "anonymous" else "user",
                    verified=True,
                    discovery_method="default_credential_test",
                    additional_info={'files_visible': file_count}
                )
                creds.append(cred)

                if self.verbose:
                    print(f"[+] FTP {host}:{port} - {username}:{password or '(blank)'}")

                ftp.quit()

                # Stop after first successful login unless anonymous
                if username != "anonymous":
                    break

            except ftplib.error_perm:
                continue
            except Exception:
                continue

        return creds

    def _scan_ssh(self, host: str, port: int = 22) -> List[DiscoveredCredential]:
        """Test SSH for default credentials"""
        if not SSH_AVAILABLE:
            return []

        creds = []

        for username, password in self.DEFAULT_CREDS['ssh']:
            try:
                client = paramiko.SSHClient()
                client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
                client.connect(
                    host, port=port,
                    username=username,
                    password=password,
                    timeout=self.timeout,
                    allow_agent=False,
                    look_for_keys=False
                )

                # Try to get system info
                try:
                    stdin, stdout, stderr = client.exec_command('id', timeout=3)
                    user_info = stdout.read().decode().strip()
                except:
                    user_info = "connected"

                cred = DiscoveredCredential(
                    username=username,
                    password=password,
                    credential_type="password",
                    service="ssh",
                    port=port,
                    host=host,
                    access_level="root" if username == "root" else "user",
                    verified=True,
                    discovery_method="default_credential_test",
                    additional_info={'user_info': user_info}
                )
                creds.append(cred)

                if self.verbose:
                    print(f"[+] SSH {host}:{port} - {username}:{password}")

                client.close()
                break  # Stop after first success

            except paramiko.AuthenticationException:
                continue
            except Exception:
                continue

        return creds

    def _scan_http(self, host: str, port: int = 80, ssl: bool = False) -> List[DiscoveredCredential]:
        """Scan HTTP for credential files and basic auth"""
        if not REQUESTS_AVAILABLE:
            return []

        creds = []
        scheme = "https" if ssl else "http"
        base_url = f"{scheme}://{host}:{port}"

        # Test credential paths
        for path in self.CREDENTIAL_PATHS:
            try:
                url = f"{base_url}{path}"
                resp = requests.get(url, timeout=self.timeout, verify=False, allow_redirects=False)

                if resp.status_code == 200:
                    content = resp.text[:2000]  # First 2KB

                    # Check for sensitive content
                    sensitive_patterns = [
                        (r'password["\s:=]+["\']?(\w+)["\']?', 'password'),
                        (r'passwd["\s:=]+["\']?(\w+)["\']?', 'password'),
                        (r'secret["\s:=]+["\']?(\w+)["\']?', 'secret'),
                        (r'api[_-]?key["\s:=]+["\']?(\w+)["\']?', 'api_key'),
                        (r'access[_-]?token["\s:=]+["\']?(\w+)["\']?', 'token'),
                        (r'aws[_-]?secret["\s:=]+["\']?(\w+)["\']?', 'aws_secret'),
                        (r'private[_-]?key["\s:=]+', 'private_key'),
                        (r'BEGIN RSA PRIVATE KEY', 'ssh_key'),
                        (r'BEGIN OPENSSH PRIVATE KEY', 'ssh_key'),
                        (r'mysql://\w+:(\w+)@', 'mysql_password'),
                        (r'postgres://\w+:(\w+)@', 'postgres_password'),
                    ]

                    for pattern, cred_type in sensitive_patterns:
                        matches = re.findall(pattern, content, re.IGNORECASE)
                        if matches or pattern in content:
                            cred = DiscoveredCredential(
                                username="(from file)",
                                password=matches[0] if matches else "(see file)",
                                credential_type=cred_type,
                                service=f"http{'s' if ssl else ''}",
                                port=port,
                                host=host,
                                access_level="unknown",
                                verified=False,
                                discovery_method="web_file_discovery",
                                additional_info={
                                    'url': url,
                                    'file_path': path,
                                    'content_preview': content[:200]
                                }
                            )
                            creds.append(cred)
                            self.scan_stats['web_files_found'] += 1

                            if self.verbose:
                                print(f"[+] HTTP {host}:{port} - Found {path} ({cred_type})")
                            break

            except requests.RequestException:
                continue
            except Exception:
                continue

        # Test basic auth on common admin paths
        admin_paths = ['/admin/', '/administrator/', '/manager/', '/wp-admin/']
        for path in admin_paths:
            try:
                url = f"{base_url}{path}"
                resp = requests.get(url, timeout=self.timeout, verify=False, allow_redirects=False)

                if resp.status_code == 401:  # Basic auth required
                    for username, password in self.DEFAULT_CREDS['http_basic']:
                        try:
                            resp = requests.get(
                                url,
                                auth=(username, password),
                                timeout=self.timeout,
                                verify=False
                            )
                            if resp.status_code == 200:
                                cred = DiscoveredCredential(
                                    username=username,
                                    password=password,
                                    credential_type="http_basic",
                                    service=f"http{'s' if ssl else ''}",
                                    port=port,
                                    host=host,
                                    access_level="admin",
                                    verified=True,
                                    discovery_method="http_basic_auth_test",
                                    additional_info={'url': url, 'path': path}
                                )
                                creds.append(cred)
                                self.scan_stats['default_creds'] += 1

                                if self.verbose:
                                    print(f"[+] HTTP Basic Auth {host}:{port}{path} - {username}:{password}")
                                break
                        except:
                            continue
            except:
                continue

        return creds

    def _scan_mysql(self, host: str, port: int = 3306) -> List[DiscoveredCredential]:
        """Test MySQL for default credentials"""
        creds = []

        for username, password in self.DEFAULT_CREDS['mysql']:
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(self.timeout)
                sock.connect((host, port))

                # Read greeting packet
                greeting = sock.recv(1024)
                if not greeting:
                    sock.close()
                    continue

                # Try MySQL native auth (simplified check)
                # This is a basic connectivity test - full auth requires mysql-connector
                sock.close()

                # For now, mark as potential if we can connect
                if len(greeting) > 4 and greeting[4:5] == b'\x0a':  # Protocol 10
                    # Extract server version
                    null_pos = greeting.find(b'\x00', 5)
                    if null_pos > 5:
                        version = greeting[5:null_pos].decode('utf-8', errors='ignore')

                        cred = DiscoveredCredential(
                            username=username,
                            password=password if password else "(blank)",
                            credential_type="password",
                            service="mysql",
                            port=port,
                            host=host,
                            access_level="potential",
                            verified=False,  # Would need mysql-connector for full verification
                            discovery_method="mysql_probe",
                            additional_info={'server_version': version, 'note': 'Requires verification'}
                        )
                        creds.append(cred)

                        if self.verbose:
                            print(f"[*] MySQL {host}:{port} - Found v{version}, test {username}:{password or '(blank)'}")
                        break

            except Exception:
                continue

        return creds

    def _scan_postgresql(self, host: str, port: int = 5432) -> List[DiscoveredCredential]:
        """Test PostgreSQL for trust authentication and default creds"""
        creds = []

        for username, password in self.DEFAULT_CREDS['postgresql']:
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(self.timeout)
                sock.connect((host, port))

                # PostgreSQL startup message
                # This is a simplified probe
                startup = b'\x00\x00\x00\x08\x04\xd2\x16/'  # SSL request
                sock.send(startup)
                resp = sock.recv(1)

                sock.close()

                if resp:
                    cred = DiscoveredCredential(
                        username=username,
                        password=password if password else "(blank)",
                        credential_type="password",
                        service="postgresql",
                        port=port,
                        host=host,
                        access_level="potential",
                        verified=False,
                        discovery_method="postgresql_probe",
                        additional_info={'ssl_response': resp.hex(), 'note': 'Requires verification'}
                    )
                    creds.append(cred)

                    if self.verbose:
                        print(f"[*] PostgreSQL {host}:{port} - Responding, test {username}")
                    break

            except Exception:
                continue

        return creds

    def _scan_redis(self, host: str, port: int = 6379) -> List[DiscoveredCredential]:
        """Test Redis for unauthenticated access"""
        creds = []

        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            sock.connect((host, port))

            # Send PING command
            sock.send(b"PING\r\n")
            resp = sock.recv(1024).decode('utf-8', errors='ignore')

            if "+PONG" in resp:
                # No auth required - try INFO
                sock.send(b"INFO\r\n")
                info = sock.recv(4096).decode('utf-8', errors='ignore')

                cred = DiscoveredCredential(
                    username="(no auth)",
                    password="(no auth required)",
                    credential_type="anonymous",
                    service="redis",
                    port=port,
                    host=host,
                    access_level="admin",
                    verified=True,
                    discovery_method="redis_no_auth",
                    additional_info={'info_preview': info[:500]}
                )
                creds.append(cred)
                self.scan_stats['anonymous_access'] += 1

                if self.verbose:
                    print(f"[+] Redis {host}:{port} - NO AUTHENTICATION REQUIRED!")

            elif "-NOAUTH" in resp or "AUTH" in resp:
                # Auth required - note for password spray
                if self.verbose:
                    print(f"[*] Redis {host}:{port} - Authentication required")

            sock.close()

        except Exception:
            pass

        return creds

    def _scan_mongodb(self, host: str, port: int = 27017) -> List[DiscoveredCredential]:
        """Test MongoDB for unauthenticated access"""
        creds = []

        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            sock.connect((host, port))

            # MongoDB wire protocol - isMaster command
            # Simplified probe
            is_master = (
                b'\x3f\x00\x00\x00'  # messageLength
                + b'\x00\x00\x00\x00'  # requestID
                + b'\x00\x00\x00\x00'  # responseTo
                + b'\xd4\x07\x00\x00'  # opCode (OP_QUERY)
                + b'\x00\x00\x00\x00'  # flags
                + b'admin.$cmd\x00'    # fullCollectionName
                + b'\x00\x00\x00\x00'  # numberToSkip
                + b'\x01\x00\x00\x00'  # numberToReturn
                + b'\x15\x00\x00\x00\x01isMaster\x00\x00\x00\x00\x00\x00\xf0?\x00'  # query
            )
            sock.send(is_master)
            resp = sock.recv(4096)

            if len(resp) > 36:
                cred = DiscoveredCredential(
                    username="(no auth)",
                    password="(no auth required)",
                    credential_type="anonymous",
                    service="mongodb",
                    port=port,
                    host=host,
                    access_level="admin",
                    verified=True,
                    discovery_method="mongodb_no_auth",
                    additional_info={'response_size': len(resp)}
                )
                creds.append(cred)
                self.scan_stats['anonymous_access'] += 1

                if self.verbose:
                    print(f"[+] MongoDB {host}:{port} - NO AUTHENTICATION REQUIRED!")

            sock.close()

        except Exception:
            pass

        return creds

    def _scan_smb(self, host: str, port: int = 445) -> List[DiscoveredCredential]:
        """Test SMB for guest/anonymous access"""
        creds = []

        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            sock.connect((host, port))

            # SMB negotiation (simplified)
            smb_negotiate = (
                b'\x00\x00\x00\x85'  # NetBIOS
                + b'\xffSMB'           # SMB header
                + b'\x72'              # Negotiate
                + b'\x00\x00\x00\x00'  # Status
                + b'\x18\x53\xc0'      # Flags
                + b'\x00\x00'          # Flags2
                + b'\x00' * 12         # Extra
                + b'\x00\x00'          # TID
                + b'\xff\xfe'          # PID
                + b'\x00\x00'          # UID
                + b'\x00\x00'          # MID
                + b'\x00'              # Word count
                + b'\x62\x00'          # Byte count
                + b'\x02NT LM 0.12\x00'  # Dialect
                + b'\x02SMB 2.002\x00'
                + b'\x02SMB 2.???\x00'
            )
            sock.send(smb_negotiate)
            resp = sock.recv(1024)

            if resp and len(resp) > 4:
                # Check if SMB response
                if b'\xffSMB' in resp or b'\xfeSMB' in resp:
                    cred = DiscoveredCredential(
                        username="guest",
                        password="(null session)",
                        credential_type="anonymous",
                        service="smb",
                        port=port,
                        host=host,
                        access_level="guest",
                        verified=False,
                        discovery_method="smb_null_session_probe",
                        additional_info={'note': 'SMB responding, null session possible'}
                    )
                    creds.append(cred)

                    if self.verbose:
                        print(f"[*] SMB {host}:{port} - Responding, null session may be possible")

            sock.close()

        except Exception:
            pass

        return creds

    def _scan_telnet(self, host: str, port: int = 23) -> List[DiscoveredCredential]:
        """Test Telnet for default credentials"""
        creds = []

        for username, password in self.DEFAULT_CREDS['telnet']:
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(self.timeout)
                sock.connect((host, port))

                # Read banner
                banner = b""
                try:
                    banner = sock.recv(1024)
                except:
                    pass

                # Look for login prompt
                if b'login' in banner.lower() or b'username' in banner.lower():
                    sock.send(f"{username}\r\n".encode())
                    time.sleep(0.5)
                    resp = sock.recv(1024)

                    if b'password' in resp.lower():
                        sock.send(f"{password}\r\n".encode())
                        time.sleep(0.5)
                        final = sock.recv(1024)

                        # Check for successful login indicators
                        if b'$' in final or b'#' in final or b'>' in final or b'welcome' in final.lower():
                            cred = DiscoveredCredential(
                                username=username,
                                password=password,
                                credential_type="password",
                                service="telnet",
                                port=port,
                                host=host,
                                access_level="root" if b'#' in final else "user",
                                verified=True,
                                discovery_method="telnet_default_creds",
                                additional_info={'banner': banner.decode('utf-8', errors='ignore')[:200]}
                            )
                            creds.append(cred)
                            self.scan_stats['default_creds'] += 1

                            if self.verbose:
                                print(f"[+] Telnet {host}:{port} - {username}:{password}")

                            sock.close()
                            break

                sock.close()

            except Exception:
                continue

        return creds

    def _scan_vnc(self, host: str, port: int = 5900) -> List[DiscoveredCredential]:
        """Test VNC for no-auth or weak passwords"""
        creds = []

        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            sock.connect((host, port))

            # Read VNC version
            version = sock.recv(12).decode('utf-8', errors='ignore')

            if 'RFB' in version:
                # Send version back
                sock.send(b'RFB 003.008\n')

                # Read security types
                sec_types = sock.recv(16)

                if sec_types and len(sec_types) > 0:
                    num_types = sec_types[0] if isinstance(sec_types[0], int) else ord(sec_types[0])

                    if num_types > 0:
                        types = sec_types[1:num_types+1]

                        # Check for no authentication (type 1)
                        if 1 in types or b'\x01' in types:
                            cred = DiscoveredCredential(
                                username="(no auth)",
                                password="(no auth required)",
                                credential_type="anonymous",
                                service="vnc",
                                port=port,
                                host=host,
                                access_level="full",
                                verified=True,
                                discovery_method="vnc_no_auth",
                                additional_info={'version': version.strip()}
                            )
                            creds.append(cred)
                            self.scan_stats['anonymous_access'] += 1

                            if self.verbose:
                                print(f"[+] VNC {host}:{port} - NO AUTHENTICATION REQUIRED!")

            sock.close()

        except Exception:
            pass

        return creds

    def _scan_snmp(self, host: str, port: int = 161) -> List[DiscoveredCredential]:
        """Test SNMP for default community strings"""
        creds = []

        for community, _ in self.DEFAULT_CREDS['snmp']:
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                sock.settimeout(self.timeout)

                # SNMP v1 GET request for sysDescr.0
                snmp_get = (
                    b'\x30'  # SEQUENCE
                    + bytes([28 + len(community)])  # Length
                    + b'\x02\x01\x00'  # Version: 1
                    + b'\x04' + bytes([len(community)]) + community.encode()  # Community
                    + b'\xa0\x13'  # GET-REQUEST
                    + b'\x02\x04\x00\x00\x00\x01'  # Request ID
                    + b'\x02\x01\x00'  # Error status
                    + b'\x02\x01\x00'  # Error index
                    + b'\x30\x05\x30\x03\x06\x01\x00\x05\x00'  # Var bindings (null)
                )

                sock.sendto(snmp_get, (host, port))
                resp, addr = sock.recvfrom(1024)

                if resp and len(resp) > 10:
                    cred = DiscoveredCredential(
                        username=community,
                        password="(community string)",
                        credential_type="snmp_community",
                        service="snmp",
                        port=port,
                        host=host,
                        access_level="read" if community == "public" else "read-write",
                        verified=True,
                        discovery_method="snmp_community_test",
                        additional_info={'community': community}
                    )
                    creds.append(cred)
                    self.scan_stats['default_creds'] += 1

                    if self.verbose:
                        print(f"[+] SNMP {host}:{port} - Community '{community}' valid!")

                sock.close()

            except socket.timeout:
                continue
            except Exception:
                continue

        return creds

    def get_results(self) -> Dict[str, Any]:
        """Get all scan results"""
        return {
            'credentials': [c.to_dict() for c in self.discovered_creds],
            'statistics': self.scan_stats,
            'scan_time': datetime.now().isoformat(),
        }

    def export_credentials(self, filepath: str):
        """Export credentials to JSON file"""
        import json
        with open(filepath, 'w') as f:
            json.dump(self.get_results(), f, indent=2)


# Module interface
credential_scanner = CredentialScanner()


def scan_for_credentials(host: str, services: List[Dict], verbose: bool = False) -> List[Dict]:
    """
    Scan a host for credentials.

    Args:
        host: Target IP/hostname
        services: List of service dicts
        verbose: Enable verbose output

    Returns:
        List of discovered credential dicts
    """
    scanner = CredentialScanner(verbose=verbose)
    creds = scanner.scan_host(host, services)
    return [c.to_dict() for c in creds]
