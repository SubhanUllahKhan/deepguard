import logging
import os
from utils.validators import calculate_file_hash, get_file_size

logger = logging.getLogger(__name__)


class MemoryAnalyzer:
    """Memory dump analyzer (static extraction).
    
    Extracts strings and heuristic indicators from .dmp or .raw files.
    """

    def __init__(self):
        self.logger = logging.getLogger(__name__)

    def analyze(self, file_path):
        result = {
            'file_hash': calculate_file_hash(file_path),
            'file_size': get_file_size(file_path),
            'file_type': 'memory_dump',
            'strings_extracted': [],
            'executable_hints': [],
            'network_indicators': [],
            'process_hints': [],
            'risk_indicators': [],
        }

        try:
            with open(file_path, 'rb') as f:
                data = f.read(500000)  # Read first 500KB for sampling
            
            # Extract ASCII strings
            strings = self._extract_strings(data)
            result['strings_extracted'] = strings[:100]
            
            # Look for executable hints (PE/ELF headers)
            if b'MZ\x90\x00' in data:
                result['executable_hints'].append('PE executable signature detected')
                result['risk_indicators'].append('Contains executable code')
            
            if b'\x7fELF' in data:
                result['executable_hints'].append('ELF executable signature detected')
                result['risk_indicators'].append('Contains executable code')
            
            # Extract network indicators
            result['network_indicators'] = self._extract_network_indicators(strings)
            
            # Look for process/command hints
            result['process_hints'] = self._extract_process_hints(strings)
            
            if len(result['executable_hints']) > 0:
                result['risk_indicators'].append('Potential code execution traces')
            if len(result['network_indicators']) > 0:
                result['risk_indicators'].append(f"Found {len(result['network_indicators'])} network indicators")
            if len(result['process_hints']) > 0:
                result['risk_indicators'].append(f"Found {len(result['process_hints'])} process traces")
        
        except Exception as e:
            self.logger.warning(f'Memory analysis failed: {e}')

        return result

    def _extract_strings(self, data, min_len=4):
        """Extract ASCII strings from binary data."""
        strings = []
        current = []
        
        for byte in data:
            if 32 <= byte <= 126 or byte in [9, 10, 13]:  # Printable ASCII + whitespace
                current.append(chr(byte))
            else:
                if len(current) >= min_len:
                    s = ''.join(current).strip()
                    if s:
                        strings.append(s)
                current = []
        
        # Flush final string
        if len(current) >= min_len:
            s = ''.join(current).strip()
            if s:
                strings.append(s)
        
        return strings

    def _extract_network_indicators(self, strings):
        """Extract URLs, IPs, and domains from strings."""
        import re
        indicators = []
        
        for s in strings:
            # URLs
            if s.startswith('http://') or s.startswith('https://'):
                indicators.append(s)
            
            # IPs
            if re.match(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', s):
                indicators.append(s)
            
            # Domains
            if '.' in s and len(s) > 5 and len(s) < 100:
                if re.match(r'^[a-z0-9.-]+\.[a-z]{2,}', s, re.IGNORECASE):
                    indicators.append(s)
        
        return list(set(indicators))[:20]

    def _extract_process_hints(self, strings):
        """Extract process and command hints."""
        process_keywords = [
            'cmd.exe', 'powershell', 'bash', 'sh', 'python', 'svchost',
            'lsass', 'winlogon', 'services.exe', 'explorer.exe', 'rundll32'
        ]
        
        hints = []
        for s in strings:
            s_lower = s.lower()
            for keyword in process_keywords:
                if keyword in s_lower:
                    hints.append(s)
                    break
        
        return list(set(hints))[:20]
