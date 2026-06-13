"""
Advanced IOC (Indicators of Compromise) Extraction Module
Extracts hashes, strings, IPs, domains, email addresses, and other IoCs from files
"""

import re
import hashlib
import json
from typing import Dict, List, Set, Tuple
from collections import defaultdict
import struct


class IOCExtractor:
    """Advanced IOC extraction from static file analysis"""
    
    # IP patterns (IPv4 and IPv6)
    IPV4_PATTERN = r'\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b'
    
    # Domain and URL patterns
    DOMAIN_PATTERN = r'(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}'
    URL_PATTERN = r'(?:https?|ftp)://[^\s/$.?#].[^\s]*'
    
    # Email pattern
    EMAIL_PATTERN = r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}'
    
    # File path patterns
    WINDOWS_PATH_PATTERN = r'[C-Zc-z]:\\(?:[^\\/:*?"<>|\r\n]+\\)*[^\\/:*?"<>|\r\n]*'
    REGISTRY_PATH_PATTERN = r'(?:HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER|HKCU|HKLM)\\[^\x00]*'
    
    # Common malicious strings/commands
    MALICIOUS_STRINGS = {
        'cmd.exe': {'category': 'command_execution', 'risk': 'HIGH'},
        'powershell': {'category': 'command_execution', 'risk': 'HIGH'},
        'rundll32': {'category': 'execution', 'risk': 'HIGH'},
        'schtasks': {'category': 'persistence', 'risk': 'HIGH'},
        'taskkill': {'category': 'defense_evasion', 'risk': 'MEDIUM'},
        'reg add': {'category': 'persistence', 'risk': 'HIGH'},
        'reg delete': {'category': 'defense_evasion', 'risk': 'MEDIUM'},
        'wmic': {'category': 'execution', 'risk': 'HIGH'},
        'certutil': {'category': 'defense_evasion', 'risk': 'HIGH'},
        'bitsadmin': {'category': 'command_execution', 'risk': 'HIGH'},
        'netsh': {'category': 'defense_evasion', 'risk': 'MEDIUM'},
        'systeminfo': {'category': 'discovery', 'risk': 'LOW'},
        'ipconfig': {'category': 'discovery', 'risk': 'LOW'},
        'whoami': {'category': 'discovery', 'risk': 'LOW'},
        'net user': {'category': 'discovery', 'risk': 'MEDIUM'},
        'net share': {'category': 'discovery', 'risk': 'MEDIUM'},
        'net group': {'category': 'discovery', 'risk': 'MEDIUM'},
        'nslookup': {'category': 'discovery', 'risk': 'LOW'},
        'tracert': {'category': 'discovery', 'risk': 'LOW'},
        'ping': {'category': 'discovery', 'risk': 'LOW'},
        'psexec': {'category': 'execution', 'risk': 'HIGH'},
        'mimikatz': {'category': 'credential_access', 'risk': 'CRITICAL'},
        'procdump': {'category': 'credential_access', 'risk': 'HIGH'},
        'launchctl': {'category': 'persistence', 'risk': 'HIGH'},
        'launchd': {'category': 'persistence', 'risk': 'HIGH'},
    }
    
    # Suspicious API names (for PE imports)
    SUSPICIOUS_APIS = {
        'CreateRemoteThread': {'category': 'process_injection', 'risk': 'CRITICAL'},
        'WriteProcessMemory': {'category': 'process_injection', 'risk': 'CRITICAL'},
        'ReadProcessMemory': {'category': 'process_injection', 'risk': 'CRITICAL'},
        'VirtualAllocEx': {'category': 'process_injection', 'risk': 'CRITICAL'},
        'SetWindowsHookEx': {'category': 'persistence', 'risk': 'CRITICAL'},
        'GetProcAddress': {'category': 'execution', 'risk': 'MEDIUM'},
        'LoadLibrary': {'category': 'execution', 'risk': 'MEDIUM'},
        'GetModuleHandle': {'category': 'execution', 'risk': 'MEDIUM'},
        'ShellExecute': {'category': 'execution', 'risk': 'HIGH'},
        'WinExec': {'category': 'execution', 'risk': 'HIGH'},
        'CreateProcess': {'category': 'execution', 'risk': 'HIGH'},
        'RegCreateKeyEx': {'category': 'persistence', 'risk': 'HIGH'},
        'RegSetValueEx': {'category': 'persistence', 'risk': 'HIGH'},
        'InternetConnect': {'category': 'command_and_control', 'risk': 'HIGH'},
        'InternetOpenUrl': {'category': 'command_and_control', 'risk': 'HIGH'},
        'URLDownloadToFile': {'category': 'command_and_control', 'risk': 'HIGH'},
        'WSASocket': {'category': 'command_and_control', 'risk': 'MEDIUM'},
        'connect': {'category': 'command_and_control', 'risk': 'MEDIUM'},
        'send': {'category': 'command_and_control', 'risk': 'MEDIUM'},
        'recv': {'category': 'command_and_control', 'risk': 'MEDIUM'},
        'SetFilePointer': {'category': 'execution', 'risk': 'LOW'},
        'CreateFile': {'category': 'execution', 'risk': 'LOW'},
    }
    
    # TLD reputation
    SUSPICIOUS_TLDS = {'ru', 'kp', 'ir', 'xyz', 'tk', 'ml', 'ga', 'cf'}
    
    def __init__(self):
        self.iocs = defaultdict(list)
        self.ip_locations = {}
        self.domain_categories = {}
    
    def extract_all_iocs(self, file_path: str, pe_metadata: Dict = None, 
                        strings_output: str = None) -> Dict:
        """Extract all IOCs from file"""
        results = {
            'hashes': self._extract_hashes(file_path),
            'ips': self._extract_ips(strings_output or ''),
            'domains': self._extract_domains(strings_output or ''),
            'emails': self._extract_emails(strings_output or ''),
            'urls': self._extract_urls(strings_output or ''),
            'file_paths': self._extract_file_paths(strings_output or ''),
            'registry_keys': self._extract_registry_keys(strings_output or ''),
            'command_lines': self._extract_commands(strings_output or ''),
            'suspicious_apis': self._extract_apis(pe_metadata or {}),
            'suspicious_strings': self._extract_suspicious_strings(strings_output or ''),
            'ioc_summary': self._generate_ioc_summary(file_path, pe_metadata, strings_output),
        }
        return results
    
    def _extract_hashes(self, file_path: str) -> Dict[str, str]:
        """Extract file hashes"""
        try:
            with open(file_path, 'rb') as f:
                content = f.read()
            
            return {
                'md5': hashlib.md5(content).hexdigest(),
                'sha1': hashlib.sha1(content).hexdigest(),
                'sha256': hashlib.sha256(content).hexdigest(),
                'sha512': hashlib.sha512(content).hexdigest(),
                'file_size': len(content),
            }
        except Exception as e:
            return {'error': str(e)}
    
    def _extract_ips(self, content: str) -> List[Dict]:
        """Extract IPv4 addresses with context"""
        ips = []
        ip_set = set()
        
        matches = re.finditer(self.IPV4_PATTERN, content)
        for match in matches:
            ip = match.group()
            if ip not in ip_set and not self._is_common_ip(ip):
                ip_set.add(ip)
                ips.append({
                    'ip': ip,
                    'type': 'IPv4',
                    'context': self._get_context(content, match.start()),
                    'suspicious': self._is_suspicious_ip(ip),
                })
        
        return list({v['ip']: v for v in ips}.values())  # Remove duplicates
    
    def _extract_domains(self, content: str) -> List[Dict]:
        """Extract domains with reputation assessment"""
        domains = []
        domain_set = set()
        
        matches = re.finditer(self.DOMAIN_PATTERN, content)
        for match in matches:
            domain = match.group().lower()
            if domain not in domain_set and not self._is_common_domain(domain):
                domain_set.add(domain)
                tld = domain.split('.')[-1]
                domains.append({
                    'domain': domain,
                    'tld': tld,
                    'suspicious_tld': tld in self.SUSPICIOUS_TLDS,
                    'context': self._get_context(content, match.start()),
                })
        
        return list({v['domain']: v for v in domains}.values())
    
    def _extract_emails(self, content: str) -> List[Dict]:
        """Extract email addresses"""
        emails = []
        email_set = set()
        
        matches = re.finditer(self.EMAIL_PATTERN, content)
        for match in matches:
            email = match.group().lower()
            if email not in email_set:
                email_set.add(email)
                emails.append({
                    'email': email,
                    'domain': email.split('@')[1],
                    'context': self._get_context(content, match.start()),
                })
        
        return list({v['email']: v for v in emails}.values())
    
    def _extract_urls(self, content: str) -> List[Dict]:
        """Extract URLs with classification"""
        urls = []
        url_set = set()
        
        matches = re.finditer(self.URL_PATTERN, content)
        for match in matches:
            url = match.group()
            if url not in url_set:
                url_set.add(url)
                urls.append({
                    'url': url,
                    'protocol': url.split(':')[0],
                    'context': self._get_context(content, match.start()),
                })
        
        return list({v['url']: v for v in urls}.values())
    
    def _extract_file_paths(self, content: str) -> List[Dict]:
        """Extract file paths (Windows and Unix)"""
        paths = []
        path_set = set()
        
        # Windows paths
        matches = re.finditer(self.WINDOWS_PATH_PATTERN, content)
        for match in matches:
            path = match.group()
            if path not in path_set and len(path) > 3:
                path_set.add(path)
                paths.append({
                    'path': path,
                    'os': 'Windows',
                    'suspicious': self._is_suspicious_path(path),
                    'context': self._get_context(content, match.start()),
                })
        
        return list({v['path']: v for v in paths}.values())
    
    def _extract_registry_keys(self, content: str) -> List[Dict]:
        """Extract Windows registry keys"""
        keys = []
        key_set = set()
        
        matches = re.finditer(self.REGISTRY_PATH_PATTERN, content)
        for match in matches:
            key = match.group()
            if key not in key_set and len(key) > 4:
                key_set.add(key)
                keys.append({
                    'key': key,
                    'hive': key.split('\\')[0],
                    'suspicious': self._is_suspicious_registry_key(key),
                    'context': self._get_context(content, match.start()),
                })
        
        return list({v['key']: v for v in keys}.values())
    
    def _extract_commands(self, content: str) -> List[Dict]:
        """Extract command execution patterns"""
        commands = []
        cmd_set = set()
        
        for cmd, info in self.MALICIOUS_STRINGS.items():
            pattern = re.compile(rf'{re.escape(cmd)}\s+[^\x00]*', re.IGNORECASE)
            matches = pattern.finditer(content)
            for match in matches:
                full_cmd = match.group()
                if full_cmd not in cmd_set:
                    cmd_set.add(full_cmd)
                    commands.append({
                        'command': full_cmd[:200],  # Truncate long commands
                        'base_command': cmd,
                        'category': info['category'],
                        'risk_level': info['risk'],
                        'context': self._get_context(content, match.start()),
                    })
        
        return commands
    
    def _extract_apis(self, pe_metadata: Dict) -> List[Dict]:
        """Extract suspicious API imports"""
        apis = []
        api_set = set()
        
        imports = pe_metadata.get('imports', {})
        for dll, functions in imports.items():
            for func in functions:
                if func in self.SUSPICIOUS_APIS and func not in api_set:
                    api_set.add(func)
                    info = self.SUSPICIOUS_APIS[func]
                    apis.append({
                        'api': func,
                        'dll': dll,
                        'category': info['category'],
                        'risk_level': info['risk'],
                    })
        
        return sorted(apis, key=lambda x: self._risk_to_score(x['risk_level']), reverse=True)
    
    def _extract_suspicious_strings(self, content: str) -> List[Dict]:
        """Extract suspicious strings and keywords"""
        suspicious = []
        string_set = set()
        
        for string, info in self.MALICIOUS_STRINGS.items():
            if string.lower() in content.lower():
                if string not in string_set:
                    string_set.add(string)
                    suspicious.append({
                        'string': string,
                        'category': info['category'],
                        'risk_level': info['risk'],
                        'occurrences': content.lower().count(string.lower()),
                    })
        
        return sorted(suspicious, key=lambda x: self._risk_to_score(x['risk_level']), reverse=True)
    
    def _generate_ioc_summary(self, file_path: str, pe_metadata: Dict = None, 
                             strings_output: str = None) -> Dict:
        """Generate comprehensive IOC summary"""
        summary = {
            'total_iocs': 0,
            'critical_iocs': [],
            'high_risk_iocs': [],
            'ioc_categories': defaultdict(int),
            'file_indicators': {
                'suspicious_apis_count': len(self._extract_apis(pe_metadata or {})),
                'suspicious_strings_count': len(self._extract_suspicious_strings(strings_output or '')),
            }
        }
        
        hashes = self._extract_hashes(file_path)
        ips = self._extract_ips(strings_output or '')
        domains = self._extract_domains(strings_output or '')
        commands = self._extract_commands(strings_output or '')
        apis = self._extract_apis(pe_metadata or {})
        
        summary['total_iocs'] = len(ips) + len(domains) + len(commands) + len(apis)
        summary['critical_iocs'] = [
            {'type': 'api', 'value': api['api']} for api in apis if api['risk_level'] == 'CRITICAL'
        ] + [
            {'type': 'command', 'value': cmd['command']} for cmd in commands if cmd['risk_level'] == 'CRITICAL'
        ]
        summary['high_risk_iocs'] = [
            {'type': 'ip', 'value': ip['ip']} for ip in ips
        ] + [
            {'type': 'domain', 'value': domain['domain']} for domain in domains if domain.get('suspicious_tld')
        ]
        
        summary['file_hashes'] = hashes
        summary['ioc_categories'] = {
            'ips': len(ips),
            'domains': len(domains),
            'apis': len(apis),
            'commands': len(commands),
        }
        
        return dict(summary)
    
    # Helper methods
    def _is_common_ip(self, ip: str) -> bool:
        """Check if IP is common/private"""
        private_ranges = ['127.', '192.168.', '10.', '172.16.']
        return any(ip.startswith(r) for r in private_ranges)
    
    def _is_common_domain(self, domain: str) -> bool:
        """Check if domain is common/legitimate"""
        common_domains = ['microsoft.com', 'apple.com', 'google.com', 'amazon.com', 
                         'github.com', 'stackoverflow.com', 'localhost', 'example.com']
        return domain in common_domains
    
    def _is_suspicious_ip(self, ip: str) -> bool:
        """Check if IP is suspicious"""
        # Known botnet/C2 ranges (simplified)
        return any(ip.startswith(prefix) for prefix in ['192.0.2.', '198.51.100.'])
    
    def _is_suspicious_path(self, path: str) -> bool:
        """Check if file path is suspicious"""
        suspicious_paths = ['\\appdata\\', '\\temp\\', '\\windows\\', '\\system32\\',
                           '\\users\\', '\\programdata\\', '\\startup\\']
        return any(sp in path.lower() for sp in suspicious_paths)
    
    def _is_suspicious_registry_key(self, key: str) -> bool:
        """Check if registry key is suspicious"""
        suspicious_keys = ['run', 'runonce', 'services', 'shell', 'currentversion',
                          'winlogon', 'policies', 'explorer']
        key_lower = key.lower()
        return any(sk in key_lower for sk in suspicious_keys)
    
    def _get_context(self, content: str, position: int, context_len: int = 50) -> str:
        """Get context around IOC"""
        start = max(0, position - context_len)
        end = min(len(content), position + context_len)
        context = content[start:end]
        # Clean non-printable characters
        return ''.join(c if c.isprintable() or c in '\n\r\t' else '.' for c in context)
    
    def _risk_to_score(self, risk: str) -> int:
        """Convert risk level to numeric score"""
        scores = {'CRITICAL': 4, 'HIGH': 3, 'MEDIUM': 2, 'LOW': 1}
        return scores.get(risk, 0)
