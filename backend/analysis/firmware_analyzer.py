import logging
import os
from utils.validators import calculate_file_hash, get_file_size

logger = logging.getLogger(__name__)


class FirmwareAnalyzer:
    """Firmware and binary blob analyzer.
    
    Runs binwalk-like heuristics to search for filesystems and credentials.
    """

    def __init__(self):
        self.logger = logging.getLogger(__name__)

    def analyze(self, file_path):
        result = {
            'file_hash': calculate_file_hash(file_path),
            'file_size': get_file_size(file_path),
            'file_type': 'firmware',
            'detected_signatures': [],
            'embedded_filesystems': [],
            'strings_found': [],
            'credentials_hints': [],
            'risk_indicators': [],
        }

        try:
            # Try binwalk for analysis
            try:
                import binwalk
                
                for module in binwalk.scan(file_path, signature=True, quiet=True).results:
                    for result_item in module.results:
                        detected = {
                            'offset': hex(result_item.offset),
                            'description': result_item.description,
                        }
                        result['detected_signatures'].append(detected)
                
                result['risk_indicators'].append(f"Found {len(result['detected_signatures'])} signatures")
            
            except ImportError:
                self.logger.warning('binwalk not available for firmware analysis')
                # Fallback: search for common file signatures
                self._search_signatures(file_path, result)
            
            # Extract strings and search for credentials
            strings_and_creds = self._extract_strings_and_credentials(file_path)
            result['strings_found'] = strings_and_creds['strings']
            result['credentials_hints'] = strings_and_creds['credentials']
            
            if len(result['credentials_hints']) > 0:
                result['risk_indicators'].append(f"Found {len(result['credentials_hints'])} credential hints")

        except Exception as e:
            self.logger.warning(f'Firmware analysis failed: {e}')

        return result

    def _search_signatures(self, file_path, result):
        """Search for common file signatures (fallback for binwalk)."""
        signatures = {
            b'ustar\x00': 'TAR archive',
            b'\x1f\x8b\x08': 'GZIP data',
            b'BZh': 'BZIP2 data',
            b'7z\xbc\xaf\x27\x1c': '7-Zip archive',
            b'\x00\x00\x00\x00\x27\x05\x19\x56': 'Broadcom TRX',
            b'\xde\xad\xbe\xef': 'DEADBEEF magic',
            b'\xff\xd8\xff': 'JPEG image',
            b'\x89PNG': 'PNG image',
            b'PK\x03\x04': 'ZIP archive',
        }
        
        try:
            with open(file_path, 'rb') as f:
                data = f.read()
            
            for sig, desc in signatures.items():
                offset = data.find(sig)
                if offset >= 0:
                    result['detected_signatures'].append({
                        'offset': hex(offset),
                        'description': desc,
                    })
        except Exception as e:
            self.logger.debug(f'Signature search failed: {e}')

    def _extract_strings_and_credentials(self, file_path):
        """Extract ASCII strings and search for credential hints."""
        result = {'strings': [], 'credentials': []}
        
        try:
            with open(file_path, 'rb') as f:
                data = f.read(100000)  # First 100KB
            
            # Extract printable strings
            current = []
            for b in data:
                if 32 <= b <= 126:  # Printable ASCII
                    current.append(chr(b))
                else:
                    if len(current) > 4:
                        s = ''.join(current)
                        result['strings'].append(s)
                    current = []
            
            # Search for credential patterns
            for s in result['strings']:
                s_lower = s.lower()
                if any(keyword in s_lower for keyword in ['password', 'passwd', 'pwd', 'secret', 'key', 'token', 'api_key', 'credential']):
                    result['credentials'].append(s)
                elif any(pattern in s for pattern in ['ssh-rsa', 'BEGIN RSA', 'BEGIN PRIVATE']):
                    result['credentials'].append(f'Private key: {s[:50]}...')
        
        except Exception as e:
            self.logger.debug(f'String extraction failed: {e}')
        
        return result
