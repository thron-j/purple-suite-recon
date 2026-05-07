import os
from typing import Optional, Dict, Any, List
import sys
sys.path.insert(0, '/'.join(__file__.split('/')[:-4]))

try:
    from console_logger import ConsoleLogger, LogLevel
except ImportError:
    ConsoleLogger = None

class PasswdDump:
    def __init__(self, logger=None):
        self.name = "Passwd Dump"
        self.description = "Extract real user information from /etc/passwd"
        self.target_os = "Linux"
        self.logger = logger or (ConsoleLogger() if ConsoleLogger else None)
        
    def extract(self) -> Dict[str, Any]:
        results = {
            "module": self.name,
            "status": "pending",
            "details": {},
            "users": []
        }
        
        try:
            if self.logger:
                self.logger.log(f"Dumping /etc/passwd", LogLevel.WARNING, indent=1)
            
            passwd_data = self._read_passwd_file()
            
            if passwd_data:
                results["status"] = "successful"
                results["details"]["data_extracted"] = True
                results["details"]["user_count"] = len(passwd_data)
                results["users"] = passwd_data
                results["details"]["users"] = passwd_data
                
                if self.logger:
                    self.logger.log(f"Extracted {len(passwd_data)} user accounts", LogLevel.SUCCESS, indent=2)
                    for user in passwd_data[:3]:
                        self.logger.log(f"User: {user['username']} (UID:{user['uid']})", LogLevel.INFO, indent=3)
            else:
                results["status"] = "failed"
                results["details"]["reason"] = "Unable to read /etc/passwd"
                if self.logger:
                    self.logger.log("Failed to read /etc/passwd", LogLevel.ERROR, indent=2)
            
        except Exception as e:
            results["status"] = "failed"
            results["details"]["error"] = str(e)
            if self.logger:
                self.logger.log(f"Error: {e}", LogLevel.ERROR, indent=2)
        
        return results
    
    def _read_passwd_file(self) -> Optional[List[Dict[str, str]]]:
        try:
            passwd_file = "/etc/passwd"
            
            if not os.path.exists(passwd_file):
                return None
            
            with open(passwd_file, 'r') as f:
                passwd_contents = f.readlines()
            
            users = self._parse_passwd_entries(passwd_contents)
            return users
            
        except:
            return None
    
    def _parse_passwd_entries(self, entries: list) -> List[Dict[str, str]]:
        users = []
        
        for entry in entries:
            if entry.strip() and ':' in entry:
                parts = entry.split(':')
                if len(parts) >= 7:
                    users.append({
                        "username": parts[0],
                        "uid": parts[2],
                        "gid": parts[3],
                        "gecos": parts[4],
                        "home": parts[5],
                        "shell": parts[6].strip(),
                        "password_hash": parts[1] if parts[1] else "(none)",
                        "privileged": parts[2] == "0"
                    })
        
        return users

post_module = PasswdDump()
