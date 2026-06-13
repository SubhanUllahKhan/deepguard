import logging
import os
import re
import base64
from utils.validators import calculate_file_hash, get_file_size

logger = logging.getLogger(__name__)


class ScriptAnalyzer:
    """Script and interpreted code analyzer.
    
    Analyzes JavaScript, PowerShell, VBScript, Batch, Python, Shell scripts
    for obfuscation, encoded payloads, and dangerous API usage.
    """

    def __init__(self):
        self.logger = logging.getLogger(__name__)

    def analyze(self, file_path):
        result = {
            'file_hash': calculate_file_hash(file_path),
            'file_size': get_file_size(file_path),
            'file_type': 'script',
            'script_language': self._detect_language(file_path),
            'obfuscation_indicators': [],
            'encoded_payloads': [],
            'dangerous_apis': [],
            'network_indicators': [],
            'file_operations': [],
            'risk_indicators': [],
        }

        try:
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read()
            
            # Check for obfuscation
            result['obfuscation_indicators'] = self._detect_obfuscation(content)
            
            # Check for encoded payloads
            result['encoded_payloads'] = self._detect_encoded_payloads(content)
            
            # Check for dangerous APIs
            result['dangerous_apis'] = self._detect_dangerous_apis(content, result['script_language'])
            
            # Check for network indicators
            result['network_indicators'] = self._extract_network_indicators(content)
            
            # Check for file operations
            result['file_operations'] = self._detect_file_operations(content)
            
            # Risk assessment
            if len(result['obfuscation_indicators']) > 0:
                result['risk_indicators'].append('Obfuscation detected')
            if len(result['encoded_payloads']) > 0:
                result['risk_indicators'].append('Encoded payloads detected')
            if len(result['dangerous_apis']) > 0:
                result['risk_indicators'].append(f"Uses {len(result['dangerous_apis'])} dangerous APIs")
            if len(result['network_indicators']) > 0:
                result['risk_indicators'].append(f"Contains {len(result['network_indicators'])} network indicators")
        
        except Exception as e:
            self.logger.warning(f'Script analysis failed: {e}')

        return result

    def _detect_language(self, file_path):
        ext = os.path.splitext(file_path)[1].lower()
        lang_map = {
            '.js': 'JavaScript',
            '.ps1': 'PowerShell',
            '.vbs': 'VBScript',
            '.bat': 'Batch',
            '.cmd': 'Batch',
            '.py': 'Python',
            '.sh': 'Shell',
            '.eml': 'Email',
            '.php': 'PHP',
            '.pl': 'Perl',
            '.rb': 'Ruby',
            '.go': 'Go',
        }
        return lang_map.get(ext, 'Unknown')

    def _detect_obfuscation(self, content):
        indicators = []
        
        # Check for URL encoding
        if '%2' in content or '%3' in content:
            indicators.append('URL encoding detected')
        
        # Check for hex encoding
        if re.search(r'\\x[0-9a-fA-F]{2}', content):
            indicators.append('Hex encoding detected')
        
        # Check for very long strings
        for line in content.split('\n'):
            if len(line) > 500 and not line.startswith('#'):
                indicators.append('Long obfuscated string detected')
                break
        
        # Check for variable name obfuscation (single letters or random)
        if re.search(r'\$[a-z]\s*=|var\s+[a-z]\s*=', content):
            indicators.append('Potential variable name obfuscation')
        
        return indicators

    def _detect_encoded_payloads(self, content):
        payloads = []
        
        # Base64 patterns
        b64_pattern = r'[A-Za-z0-9+/]{40,}={0,2}'
        for match in re.finditer(b64_pattern, content):
            try:
                decoded = base64.b64decode(match.group())
                if any(c < 32 and c not in [9, 10, 13] for c in decoded[:20]):
                    payloads.append(f'Base64 payload: {match.group()[:50]}...')
            except:
                pass
        
        # Check for eval-style encoding
        if 'eval(' in content or 'exec(' in content:
            payloads.append('eval/exec wrapper detected')
        
        return payloads[:5]  # Limit to first 5

    def _detect_dangerous_apis(self, content, language):
        dangerous = []
        
        # PowerShell dangerous commands
        ps_dangerous = [
            'DownloadString', 'DownloadFile', 'Invoke-WebRequest',
            'Invoke-Expression', 'IEX', 'cmd.exe', 'powershell.exe',
            'rundll32', 'regsvcs', 'regasm', 'InstallUtil'
        ]
        
        # JavaScript dangerous APIs
        js_dangerous = ['eval', 'Function', 'innerHTML', 'document.write']
        
        # VBScript dangerous
        vbs_dangerous = ['CreateObject', 'GetObject', 'Shell.Application', 'WScript.Shell']
        
        # Python dangerous
        py_dangerous = ['subprocess', 'os.system', 'eval', 'exec', '__import__']
        
        # PHP dangerous
        php_dangerous = [
            'eval', 'exec', 'system', 'shell_exec', 'passthru', 'proc_open', 'popen', 
            'base64_decode', 'fsockopen', 'pfsockopen'
        ]
        
        # Perl dangerous
        pl_dangerous = ['eval', 'system', 'exec', 'syscall', 'open', 'backticks']

        # Select based on language
        if language == 'PowerShell':
            check_list = ps_dangerous
        elif language == 'JavaScript':
            check_list = js_dangerous
        elif language == 'VBScript':
            check_list = vbs_dangerous
        elif language == 'Python':
            check_list = py_dangerous
        elif language == 'PHP':
            check_list = php_dangerous
        elif language == 'Perl':
            check_list = pl_dangerous
        else:
            check_list = ps_dangerous + js_dangerous + vbs_dangerous + py_dangerous + php_dangerous
        
        for api in check_list:
            if api.lower() in content.lower():
                dangerous.append(api)
        
        return dangerous

    def _extract_network_indicators(self, content):
        indicators = []
        
        # URLs
        urls = re.findall(r'https?://[^\s"\'<>]+', content)
        indicators.extend(urls[:5])
        
        # IPs
        ips = re.findall(r'\b(?:\d{1,3}\.){3}\d{1,3}\b', content)
        indicators.extend(ips[:5])
        
        # Domains
        domains = re.findall(r'\b(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}\b', content.lower())
        indicators.extend(domains[:5])
        
        return list(set(indicators))[:10]

    def _detect_file_operations(self, content):
        operations = []
        
        file_ops = [
            'WriteFile', 'CreateFile', 'DeleteFile', 'CopyFile',
            'GetTempPath', 'GetSystemDirectory', 'fopen', 'fwrite'
        ]
        
        for op in file_ops:
            if op.lower() in content.lower():
                operations.append(op)
        
        return operations
