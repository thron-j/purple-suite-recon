import paramiko
import socket
from typing import Optional, Dict, Any, List
import sys
sys.path.insert(0, '/'.join(__file__.split('/')[:-3]))

try:
    from console_logger import ConsoleLogger, LogLevel
except ImportError:
    ConsoleLogger = None

class SSHLoginScanner:
    def __init__(self, logger=None):
        self.name = "SSH Login Scanner"
        self.description = "SSH credential testing and real authentication scanner"
        self.target_os = "Linux/Unix"
        self.ports = [22]
        self.logger = logger or (ConsoleLogger() if ConsoleLogger else None)
        self.default_usernames = ['root', 'admin', 'user', 'ubuntu', 'debian', 'centos', 'ec2-user', 'pi']
        self.default_passwords = ['', 'password', 'admin', 'root', '123456', 'test', 'toor']
        
    def scan(self, target: str, usernames: List[str] = None, passwords: List[str] = None, port: int = 22) -> Dict[str, Any]:
        results = {
            "target": target,
            "module": self.name,
            "status": "pending",
            "details": {},
            "credentials_found": []
        }
        
        if not usernames:
            usernames = self.default_usernames
        if not passwords:
            passwords = self.default_passwords
        
        try:
            if not self._check_ssh_open(target, port):
                results["status"] = "failed"
                results["details"]["reason"] = "SSH service not responding"
                return results
            
            if self.logger:
                self.logger.log(f"SSH port {port} open on {target}", LogLevel.SUCCESS, indent=1)
            
            banner = self._grab_ssh_banner(target, port)
            if banner:
                results["details"]["ssh_banner"] = banner
                if self.logger:
                    self.logger.log(f"SSH Banner: {banner}", LogLevel.INFO, indent=2)
            
            found_credentials = self._test_credentials(target, port, usernames, passwords)
            results["credentials_found"] = found_credentials
            
            if found_credentials:
                results["status"] = "successful"
                results["details"]["credentials_found"] = True
                results["details"]["count"] = len(found_credentials)
                if self.logger:
                    self.logger.log(f"Found {len(found_credentials)} valid credentials", LogLevel.SUCCESS, indent=1)
                    for cred in found_credentials:
                        self.logger.log(f"Valid: {cred['username']}:{cred['password']}", LogLevel.SUCCESS, indent=2)
            else:
                results["status"] = "safe"
                results["details"]["reason"] = "No default credentials accepted"
            
        except Exception as e:
            results["status"] = "failed"
            results["details"]["error"] = str(e)
            if self.logger:
                self.logger.log(f"SSH scanning error: {e}", LogLevel.ERROR)
        
        return results
    
    def _check_ssh_open(self, target: str, port: int) -> bool:
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(3)
            result = sock.connect_ex((target, port))
            sock.close()
            return result == 0
        except:
            return False
    
    def _grab_ssh_banner(self, target: str, port: int) -> Optional[str]:
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(3)
            sock.connect((target, port))
            banner = sock.recv(1024).decode('utf-8', errors='ignore').strip()
            sock.close()
            return banner if banner else None
        except:
            return None
    
    def _test_credentials(self, target: str, port: int, usernames: List[str], passwords: List[str]) -> List[Dict[str, str]]:
        found = []
        
        for username in usernames:
            for password in passwords:
                if self._try_ssh_login(target, port, username, password):
                    found.append({
                        "username": username,
                        "password": password if password else "(blank)"
                    })
                    if self.logger:
                        self.logger.log(f"[+] SSH Login Success: {username}:{password or '(blank)'}", LogLevel.SUCCESS, indent=2)
        
        return found
    
    def _try_ssh_login(self, target: str, port: int, username: str, password: str) -> bool:
        try:
            ssh = paramiko.SSHClient()
            ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            ssh.connect(
                target, 
                port=port, 
                username=username, 
                password=password, 
                timeout=3,
                allow_agent=False,
                look_for_keys=False
            )
            
            try:
                stdin, stdout, stderr = ssh.exec_command('id', timeout=2)
                id_output = stdout.read().decode().strip()
            except:
                id_output = "connected"
            
            ssh.close()
            return True
        except paramiko.AuthenticationException:
            return False
        except Exception:
            return False

auxiliary_module = SSHLoginScanner()
