import subprocess
import json
import socket
from typing import Optional, Dict, Any, List
from datetime import datetime

class LDAPBloodHound:
    def __init__(self):
        self.name = "LDAP Enumeration + BloodHound Export"
        self.description = "Enumerate Active Directory via LDAP and export data in BloodHound format"
        self.target_os = "Windows"
        self.ad_data = {
            'users': [],
            'computers': [],
            'groups': [],
            'sessions': [],
            'gpos': [],
            'trusts': []
        }
        
    def enumerate_ad(self, domain: str, dc: Optional[str] = None, 
                     collect_sessions: bool = False) -> Dict[str, Any]:
        """
        Enumerate Active Directory for BloodHound collection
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
                    results["details"]["reason"] = "Unable to locate DC"
                    return results
            
            results["details"]["domain_controller"] = dc
            
            self._enumerate_users(domain, dc)
            self._enumerate_computers(domain, dc)
            self._enumerate_groups(domain, dc)
            self._enumerate_group_memberships(domain, dc)
            self._enumerate_gpos(domain, dc)
            self._enumerate_trusts(domain, dc)
            
            if collect_sessions:
                self._enumerate_sessions(domain, dc)
            
            results["status"] = "successful"
            results["details"]["users"] = len(self.ad_data['users'])
            results["details"]["computers"] = len(self.ad_data['computers'])
            results["details"]["groups"] = len(self.ad_data['groups'])
            results["details"]["gpos"] = len(self.ad_data['gpos'])
            results["details"]["trusts"] = len(self.ad_data['trusts'])
            
        except Exception as e:
            results["status"] = "failed"
            results["details"]["error"] = str(e)
        
        return results
    
    def _find_domain_controller(self, domain: str) -> Optional[str]:
        """Locate domain controller"""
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
        return None
    
    def _enumerate_users(self, domain: str, dc: str):
        """Enumerate users via LDAP"""
        try:
            ps_script = f"""
$domain = "{domain}"
$dc = "{dc}"

$root = New-Object System.DirectoryServices.DirectoryEntry("LDAP://$dc/DC=$($domain.Replace('.',',DC='))")
$searcher = New-Object System.DirectoryServices.DirectorySearcher($root)
$searcher.Filter = "(&(objectClass=user)(objectCategory=person))"
$searcher.PropertiesToLoad.Add("sAMAccountName") | Out-Null
$searcher.PropertiesToLoad.Add("objectSid") | Out-Null
$searcher.PropertiesToLoad.Add("userAccountControl") | Out-Null
$searcher.PropertiesToLoad.Add("lastLogonTimestamp") | Out-Null
$searcher.PropertiesToLoad.Add("pwdLastSet") | Out-Null
$searcher.PropertiesToLoad.Add("mail") | Out-Null
$searcher.PropertiesToLoad.Add("displayName") | Out-Null

$users = @()
foreach ($result in $searcher.FindAll()) {{
    $entry = $result.GetDirectoryEntry()
    $username = $entry.Properties["sAMAccountName"][0]
    $sid = [System.Security.Principal.SecurityIdentifier]::new($entry.Properties["objectSid"][0], 0).Value
    $uac = $entry.Properties["userAccountControl"][0]
    $enabled = ($uac -band 0x2) -eq 0
    
    $users += @{{
        sAMAccountName = $username
        objectSid = $sid
        enabled = $enabled
        isAdmin = if ($uac -band 0x10) {{ $true }} else {{ $false }}
    }}
}}

$users | ConvertTo-Json -Depth 2
"""
            
            result = subprocess.run(
                ['powershell', '-Command', ps_script],
                capture_output=True,
                text=True,
                timeout=30
            )
            
            if result.returncode == 0:
                data = json.loads(result.stdout)
                self.ad_data['users'] = data if isinstance(data, list) else [data]
                
        except:
            pass
    
    def _enumerate_computers(self, domain: str, dc: str):
        """Enumerate computers via LDAP"""
        try:
            ps_script = f"""
$domain = "{domain}"
$dc = "{dc}"

$root = New-Object System.DirectoryServices.DirectoryEntry("LDAP://$dc/DC=$($domain.Replace('.',',DC='))")
$searcher = New-Object System.DirectoryServices.DirectorySearcher($root)
$searcher.Filter = "(&(objectClass=computer)(objectCategory=computer))"
$searcher.PropertiesToLoad.Add("sAMAccountName") | Out-Null
$searcher.PropertiesToLoad.Add("objectSid") | Out-Null
$searcher.PropertiesToLoad.Add("operatingSystem") | Out-Null
$searcher.PropertiesToLoad.Add("dNSHostName") | Out-Null

$computers = @()
foreach ($result in $searcher.FindAll()) {{
    $entry = $result.GetDirectoryEntry()
    $computers += @{{
        sAMAccountName = $entry.Properties["sAMAccountName"][0]
        objectSid = [System.Security.Principal.SecurityIdentifier]::new($entry.Properties["objectSid"][0], 0).Value
        operatingSystem = $entry.Properties["operatingSystem"][0]
        dNSHostName = $entry.Properties["dNSHostName"][0]
    }}
}}

$computers | ConvertTo-Json -Depth 2
"""
            
            result = subprocess.run(
                ['powershell', '-Command', ps_script],
                capture_output=True,
                text=True,
                timeout=30
            )
            
            if result.returncode == 0:
                data = json.loads(result.stdout)
                self.ad_data['computers'] = data if isinstance(data, list) else [data]
                
        except:
            pass
    
    def _enumerate_groups(self, domain: str, dc: str):
        """Enumerate groups via LDAP"""
        try:
            ps_script = f"""
$domain = "{domain}"
$dc = "{dc}"

$root = New-Object System.DirectoryServices.DirectoryEntry("LDAP://$dc/DC=$($domain.Replace('.',',DC='))")
$searcher = New-Object System.DirectoryServices.DirectorySearcher($root)
$searcher.Filter = "(objectClass=group)"
$searcher.PropertiesToLoad.Add("sAMAccountName") | Out-Null
$searcher.PropertiesToLoad.Add("objectSid") | Out-Null
$searcher.PropertiesToLoad.Add("groupType") | Out-Null

$groups = @()
foreach ($result in $searcher.FindAll()) {{
    $entry = $result.GetDirectoryEntry()
    $groups += @{{
        sAMAccountName = $entry.Properties["sAMAccountName"][0]
        objectSid = [System.Security.Principal.SecurityIdentifier]::new($entry.Properties["objectSid"][0], 0).Value
        groupType = $entry.Properties["groupType"][0]
    }}
}}

$groups | ConvertTo-Json -Depth 2
"""
            
            result = subprocess.run(
                ['powershell', '-Command', ps_script],
                capture_output=True,
                text=True,
                timeout=30
            )
            
            if result.returncode == 0:
                data = json.loads(result.stdout)
                self.ad_data['groups'] = data if isinstance(data, list) else [data]
                
        except:
            pass
    
    def _enumerate_group_memberships(self, domain: str, dc: str):
        """Enumerate group memberships"""
        try:
            for group in self.ad_data['groups'][:20]:
                ps_script = f"""
$groupSid = "{group.get('objectSid', '')}"
$domain = "{domain}"
$dc = "{dc}"

$root = New-Object System.DirectoryServices.DirectoryEntry("LDAP://$dc/DC=$($domain.Replace('.',',DC='))")
$searcher = New-Object System.DirectoryServices.DirectorySearcher($root)
$searcher.Filter = "(memberOf=CN=*)"

foreach ($result in $searcher.FindAll()) {{
    $entry = $result.GetDirectoryEntry()
    $entry.Properties["sAMAccountName"][0]
}}
"""
                
                result = subprocess.run(
                    ['powershell', '-Command', ps_script],
                    capture_output=True,
                    text=True,
                    timeout=15
                )
                
        except:
            pass
    
    def _enumerate_gpos(self, domain: str, dc: str):
        """Enumerate Group Policy Objects"""
        try:
            ps_script = f"""
$domain = "{domain}"
$dc = "{dc}"

$root = New-Object System.DirectoryServices.DirectoryEntry("LDAP://$dc/CN=Policies,CN=System,DC=$($domain.Replace('.',',DC='))")
$searcher = New-Object System.DirectoryServices.DirectorySearcher($root)
$searcher.Filter = "(objectClass=groupPolicyContainer)"
$searcher.PropertiesToLoad.Add("cn") | Out-Null
$searcher.PropertiesToLoad.Add("displayName") | Out-Null

$gpos = @()
foreach ($result in $searcher.FindAll()) {{
    $entry = $result.GetDirectoryEntry()
    $gpos += @{{
        cn = $entry.Properties["cn"][0]
        displayName = $entry.Properties["displayName"][0]
    }}
}}

$gpos | ConvertTo-Json -Depth 2
"""
            
            result = subprocess.run(
                ['powershell', '-Command', ps_script],
                capture_output=True,
                text=True,
                timeout=30
            )
            
            if result.returncode == 0:
                data = json.loads(result.stdout)
                self.ad_data['gpos'] = data if isinstance(data, list) else [data]
                
        except:
            pass
    
    def _enumerate_trusts(self, domain: str, dc: str):
        """Enumerate domain trusts"""
        try:
            ps_script = f"""
$domain = "{domain}"

[System.DirectoryServices.ActiveDirectory.Domain]::GetCurrentDomain().GetAllTrustRelationships() | 
ForEach-Object {{
    @{{
        sourceName = $_.SourceName
        targetName = $_.TargetName
        trustType = $_.TrustType.ToString()
        trustDirection = $_.TrustDirection.ToString()
    }}
}} | ConvertTo-Json -Depth 2
"""
            
            result = subprocess.run(
                ['powershell', '-Command', ps_script],
                capture_output=True,
                text=True,
                timeout=30
            )
            
            if result.returncode == 0:
                data = json.loads(result.stdout)
                self.ad_data['trusts'] = data if isinstance(data, list) else [data]
                
        except:
            pass
    
    def _enumerate_sessions(self, domain: str, dc: str):
        """Enumerate active sessions on computers"""
        try:
            for computer in self.ad_data['computers'][:10]:
                hostname = computer.get('sAMAccountName', '').rstrip('$')
                
                ps_script = f"""
Get-WmiObject -ComputerName {hostname} -Class Win32_LoggedInUser -ErrorAction SilentlyContinue |
Select-Object Antecedent | ConvertTo-Json
"""
                
                result = subprocess.run(
                    ['powershell', '-Command', ps_script],
                    capture_output=True,
                    text=True,
                    timeout=10
                )
                
                if result.returncode == 0:
                    self.ad_data['sessions'].append({
                        'computer': hostname,
                        'sessions': result.stdout
                    })
                    
        except:
            pass
    
    def export_bloodhound_format(self, output_path: str) -> bool:
        """Export collected data in BloodHound JSON format"""
        try:
            bloodhound_data = {
                'meta': {
                    'type': 'update',
                    'version': 4,
                    'count': len(self.ad_data['users']) + len(self.ad_data['computers']),
                    'timestamp': int(datetime.now().timestamp() * 1000)
                },
                'users': self._format_bloodhound_users(),
                'computers': self._format_bloodhound_computers(),
                'groups': self._format_bloodhound_groups()
            }
            
            with open(output_path, 'w') as f:
                json.dump(bloodhound_data, f, indent=2)
            
            return True
            
        except Exception as e:
            return False
    
    def _format_bloodhound_users(self) -> List[Dict]:
        """Format user data for BloodHound"""
        formatted = []
        for user in self.ad_data['users']:
            formatted.append({
                'name': f"{user.get('sAMAccountName', '')}@",
                'objectid': user.get('objectSid', ''),
                'enabled': user.get('enabled', True),
                'properties': {
                    'name': user.get('sAMAccountName', ''),
                    'enabled': user.get('enabled', True)
                }
            })
        return formatted
    
    def _format_bloodhound_computers(self) -> List[Dict]:
        """Format computer data for BloodHound"""
        formatted = []
        for computer in self.ad_data['computers']:
            hostname = computer.get('sAMAccountName', '').rstrip('$')
            formatted.append({
                'name': f"{hostname}.@",
                'objectid': computer.get('objectSid', ''),
                'properties': {
                    'name': hostname,
                    'operatingsystem': computer.get('operatingSystem', '')
                }
            })
        return formatted
    
    def _format_bloodhound_groups(self) -> List[Dict]:
        """Format group data for BloodHound"""
        formatted = []
        for group in self.ad_data['groups']:
            formatted.append({
                'name': f"{group.get('sAMAccountName', '')}@",
                'objectid': group.get('objectSid', ''),
                'properties': {
                    'name': group.get('sAMAccountName', '')
                }
            })
        return formatted
    
    def identify_attack_paths(self) -> Dict[str, List]:
        """Identify potential attack paths"""
        paths = {
            'admin_users': [],
            'unprotected_admins': [],
            'lateral_movement': [],
            'privilege_escalation': []
        }
        
        for user in self.ad_data['users']:
            if user.get('isAdmin'):
                paths['admin_users'].append(user.get('sAMAccountName'))
                paths['unprotected_admins'].append(user.get('sAMAccountName'))
        
        return paths


bloodhound_module = LDAPBloodHound()
