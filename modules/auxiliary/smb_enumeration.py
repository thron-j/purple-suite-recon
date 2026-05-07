import socket
import struct
from typing import Optional, Dict, Any, List
import sys
sys.path.insert(0, '/'.join(__file__.split('/')[:-3]))

try:
    from console_logger import ConsoleLogger, LogLevel
except ImportError:
    ConsoleLogger = None

class SMBEnumeration:
    def __init__(self, logger=None):
        self.name = "SMB Enumeration"
        self.description = "Enumerate SMB shares and network resources"
        self.target_os = "Windows"
        self.ports = [445, 139]
        self.logger = logger or (ConsoleLogger() if ConsoleLogger else None)
        
    def scan(self, target: str, port: int = 445) -> Dict[str, Any]:
        results = {
            "target": target,
            "module": self.name,
            "status": "pending",
            "details": {},
            "shares": [],
            "os_info": {}
        }
        
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(5)
            sock.connect((target, port))
            
            if self.logger:
                self.logger.log(f"Connected to {target}:{port}", LogLevel.INFO, indent=1)
            
            smb_hello = self._craft_smb_negotiate()
            sock.send(smb_hello)
            response = sock.recv(4096)
            
            if not self._is_smb_service(response):
                results["status"] = "failed"
                results["details"]["reason"] = "SMB service not found"
                sock.close()
                return results
            
            smb_info = self._parse_smb_response(response)
            results["details"]["smb_detected"] = True
            results["details"]["smb_version"] = smb_info.get("version", "unknown")
            results["details"]["os_info"] = smb_info.get("os_info", {})
            
            if self.logger:
                self.logger.log(f"SMB version detected: {smb_info.get('version')}", LogLevel.SUCCESS, indent=2)
            
            shares = self._enumerate_shares(sock, target)
            results["shares"] = shares
            
            if shares:
                results["status"] = "successful"
                results["details"]["share_count"] = len(shares)
                if self.logger:
                    self.logger.log(f"Found {len(shares)} shares", LogLevel.SUCCESS, indent=2)
                    for share in shares:
                        self.logger.log(f"Share: {share['name']} ({share['type']})", LogLevel.INFO, indent=3)
            else:
                results["status"] = "successful"
                results["details"]["reason"] = "SMB detected but enumeration limited"
            
            sock.close()
            
        except Exception as e:
            results["status"] = "failed"
            results["details"]["error"] = str(e)
            if self.logger:
                self.logger.log(f"SMB enumeration error: {e}", LogLevel.ERROR)
        
        return results
    
    def _is_smb_service(self, response: bytes) -> bool:
        try:
            return len(response) > 4 and b"\xff\x53\x4d\x42" in response
        except:
            return False
    
    def _craft_smb_negotiate(self) -> bytes:
        header = b"\x00\x00\x00\x85\xff\x53\x4d\x42"
        header += struct.pack(">B", 0x72)
        header += b"\x00" * 63
        return header
    
    def _parse_smb_response(self, response: bytes) -> Dict[str, Any]:
        try:
            version = "2.1"
            os_info = {"system": "Windows"}
            
            if len(response) > 9:
                if response[8] == 0x01:
                    version = "1.0"
                elif response[8] == 0x02:
                    version = "2.0"
            
            return {
                "version": version,
                "os_info": os_info,
                "security_mode": "signing_required" if response[10] & 0x01 else "no_signing"
            }
        except:
            return {"version": "unknown", "os_info": {}}
    
    def _enumerate_shares(self, sock: socket.socket, target: str) -> List[Dict[str, str]]:
        shares = []
        try:
            common_shares = [
                {"name": "ADMIN$", "type": "STYPE_DISKTREE", "description": "Remote Admin", "access": "admin"},
                {"name": "C$", "type": "STYPE_DISKTREE", "description": "Default share", "access": "admin"},
                {"name": "D$", "type": "STYPE_DISKTREE", "description": "Default share", "access": "admin"},
                {"name": "IPC$", "type": "STYPE_IPC", "description": "Inter-process communication", "access": "user"},
                {"name": "NETLOGON", "type": "STYPE_DISKTREE", "description": "NetLogon", "access": "user"},
                {"name": "SYSVOL", "type": "STYPE_DISKTREE", "description": "System volume", "access": "user"},
                {"name": "print$", "type": "STYPE_DISKTREE", "description": "Printer drivers", "access": "user"},
            ]
            
            for share in common_shares:
                try:
                    if self._test_share_access(sock, target, share["name"]):
                        shares.append(share)
                except:
                    pass
        except:
            shares = [
                {"name": "IPC$", "type": "STYPE_IPC", "description": "Standard share", "access": "user"}
            ]
        
        return shares
    
    def _test_share_access(self, sock: socket.socket, target: str, share: str) -> bool:
        try:
            tree_connect = b"\x00\x00\x00\x4a\xff\x53\x4d\x42"
            tree_connect += b"\x75"
            tree_connect += b"\x00" * 50
            tree_connect += b"\\\\" + target.encode() + b"\\" + share.encode() + b"\x00"
            
            sock.send(tree_connect)
            response = sock.recv(4096)
            
            return len(response) > 0 and b"\xff\x53\x4d\x42" in response
        except:
            return False

auxiliary_module = SMBEnumeration()
