"""
PDF and Office Document Scanner
Detects malicious patterns, embedded objects, and suspicious content in documents
"""
import os
import json
import re
import hashlib
from typing import Dict, List, Any
import logging

logger = logging.getLogger(__name__)

class DocumentScanner:
    """Scan various document formats for malicious content"""
    
    # Suspicious keywords often found in malware
    SUSPICIOUS_KEYWORDS = [
        'powershell', 'cmd.exe', 'command', 'shell', 'exec', 'system',
        'WScript.Shell', 'CreateObject', 'rundll32', 'regsvr32',
        'certutil', 'bitsadmin', 'psexec', 'schtasks', 'taskkill',
        'net user', 'net group', 'ipconfig', 'whoami', 'systeminfo',
        'eval', 'exec', 'system', 'passthru', 'proc_open',
        'exploit', 'payload', 'backdoor', 'reverse shell'
    ]
    
    # Suspicious file types often embedded
    DANGEROUS_EMBEDS = {
        '.exe': 'Executable',
        '.dll': 'Dynamic Library',
        '.scr': 'Screensaver',
        '.bat': 'Batch Script',
        '.cmd': 'Command Script',
        '.ps1': 'PowerShell Script',
        '.vbs': 'VBScript',
        '.jar': 'Java Archive',
        '.zip': 'Compressed Archive',
        '.rar': 'Compressed Archive'
    }
    
    def __init__(self):
        self.risk_score = 0
        self.findings = []
    
    def scan_pdf(self, file_path: str) -> Dict[str, Any]:
        """Scan PDF file for malicious indicators"""
        results = {
            'file_type': 'pdf',
            'status': 'analyzed',
            'risk_score': 0,
            'findings': [],
            'embedded_objects': [],
            'suspicious_patterns': [],
            'metadata': {}
        }
        
        try:
            with open(file_path, 'rb') as f:
                file_content = f.read()
            
            # Check for PDF signature
            if not file_content.startswith(b'%PDF'):
                results['findings'].append({
                    'type': 'structure',
                    'severity': 'high',
                    'message': 'Invalid PDF signature - file may be masqueraded'
                })
                results['risk_score'] += 15
            
            # Convert to string for pattern matching
            try:
                content_str = file_content.decode('latin-1', errors='ignore')
            except:
                content_str = str(file_content)
            
            # Scan for suspicious patterns
            results['suspicious_patterns'] = self._detect_suspicious_patterns(content_str)
            results['risk_score'] += len(results['suspicious_patterns']) * 5
            
            # Check for embedded objects
            results['embedded_objects'] = self._detect_embedded_objects(file_content)
            results['risk_score'] += len(results['embedded_objects']) * 10
            
            # Check for JavaScript in PDF
            if self._has_javascript(content_str):
                results['findings'].append({
                    'type': 'script',
                    'severity': 'high',
                    'message': 'PDF contains JavaScript - potential for exploitation'
                })
                results['risk_score'] += 20
            
            # Check for suspicious actions
            if self._has_suspicious_actions(content_str):
                results['findings'].append({
                    'type': 'action',
                    'severity': 'high',
                    'message': 'PDF contains suspicious interactive actions'
                })
                results['risk_score'] += 15
            
            # Check for external references
            external_refs = self._find_external_references(content_str)
            if external_refs:
                results['findings'].append({
                    'type': 'external',
                    'severity': 'medium',
                    'message': f'PDF references external resources: {", ".join(external_refs[:3])}'
                })
                results['risk_score'] += 10
            
            # Extract metadata
            results['metadata'] = self._extract_pdf_metadata(content_str)
            
            # Cap risk score
            results['risk_score'] = min(results['risk_score'], 100)
            
        except Exception as e:
            logger.error(f"Error scanning PDF: {e}")
            results['error'] = str(e)
            results['status'] = 'error'
        
        return results
    
    def scan_office(self, file_path: str) -> Dict[str, Any]:
        """Scan Office documents for malicious indicators"""
        results = {
            'file_type': 'office',
            'status': 'analyzed',
            'risk_score': 0,
            'findings': [],
            'embedded_objects': [],
            'suspicious_patterns': [],
            'macros_detected': False,
            'metadata': {}
        }
        
        try:
            # Office files are ZIP archives
            ext = os.path.splitext(file_path)[1].lower()
            
            # Check if it's actually a ZIP
            with open(file_path, 'rb') as f:
                file_header = f.read(2)
                is_zip = file_header == b'PK'
            
            if not is_zip:
                results['findings'].append({
                    'type': 'structure',
                    'severity': 'high',
                    'message': 'Invalid Office file format - not a valid ZIP/Office file'
                })
                results['risk_score'] += 20
            
            # Read file content
            with open(file_path, 'rb') as f:
                file_content = f.read()
            
            content_str = file_content.decode('latin-1', errors='ignore')
            
            # Check for macros (.docm, .xlsm, .pptm have macros)
            if ext in {'.docm', '.xlsm', '.pptm', '.xlsb', '.xls', '.doc', '.ppt'}:
                if self._has_vba_macros(content_str, file_content):
                    results['macros_detected'] = True
                    results['findings'].append({
                        'type': 'macro',
                        'severity': 'high',
                        'message': 'VBA macros detected - potential for malicious automation'
                    })
                    results['risk_score'] += 25
            
            # Check for embedded objects
            embedded = self._detect_embedded_objects(file_content)
            results['embedded_objects'] = embedded
            
            # Dangerous embedded objects
            dangerous_embeds = [e for e in embedded if any(ext in e.get('type', '') for ext in self.DANGEROUS_EMBEDS.keys())]
            if dangerous_embeds:
                results['findings'].append({
                    'type': 'embed',
                    'severity': 'high',
                    'message': f'Dangerous embedded objects detected: {", ".join([e.get("type") for e in dangerous_embeds])}'
                })
                results['risk_score'] += 30
            
            # Check for suspicious patterns
            patterns = self._detect_suspicious_patterns(content_str)
            results['suspicious_patterns'] = patterns
            results['risk_score'] += len(patterns) * 3
            
            # Check for external connections
            external_refs = self._find_external_references(content_str)
            if external_refs:
                results['findings'].append({
                    'type': 'external',
                    'severity': 'medium',
                    'message': f'Document references external resources'
                })
                results['risk_score'] += 10
            
            # Cap risk score
            results['risk_score'] = min(results['risk_score'], 100)
            
        except Exception as e:
            logger.error(f"Error scanning Office document: {e}")
            results['error'] = str(e)
            results['status'] = 'error'
        
        return results
    
    def scan_archive(self, file_path: str) -> Dict[str, Any]:
        """Scan archive files for malicious content"""
        results = {
            'file_type': 'archive',
            'status': 'analyzed',
            'risk_score': 0,
            'findings': [],
            'files_in_archive': [],
            'suspicious_files': []
        }
        
        try:
            import zipfile
            
            file_size = os.path.getsize(file_path)
            
            # Check for suspicious file sizes (too small for legitimate files)
            if file_size < 100:  # Less than 100 bytes
                results['findings'].append({
                    'type': 'size',
                    'severity': 'medium',
                    'message': f'Suspiciously small archive ({file_size} bytes)'
                })
                results['risk_score'] += 5
            
            try:
                with zipfile.ZipFile(file_path, 'r') as zf:
                    for file_info in zf.filelist:
                        filename = file_info.filename
                        results['files_in_archive'].append(filename)
                        
                        # Check for suspicious file types
                        file_ext = os.path.splitext(filename)[1].lower()
                        if file_ext in self.DANGEROUS_EMBEDS:
                            results['suspicious_files'].append(filename)
                            results['findings'].append({
                                'type': 'content',
                                'severity': 'high',
                                'message': f'Archive contains dangerous file: {filename}'
                            })
                            results['risk_score'] += 20
                        
                        # Check for suspicious naming patterns
                        if any(keyword in filename.lower() for keyword in ['malware', 'virus', 'trojan', 'exploit', 'payload']):
                            results['findings'].append({
                                'type': 'naming',
                                'severity': 'medium',
                                'message': f'Suspicious filename detected: {filename}'
                            })
                            results['risk_score'] += 10
                        
                        # Check for hidden files
                        if filename.startswith('.'):
                            results['findings'].append({
                                'type': 'hidden',
                                'severity': 'low',
                                'message': f'Hidden file in archive: {filename}'
                            })
                            results['risk_score'] += 3
            
            except (zipfile.BadZipFile, RuntimeError):
                # Not a valid ZIP, might be encrypted or corrupted
                results['findings'].append({
                    'type': 'format',
                    'severity': 'medium',
                    'message': 'Archive is invalid, encrypted, or corrupted'
                })
                results['risk_score'] += 15
            
            # Cap risk score
            results['risk_score'] = min(results['risk_score'], 100)
            
        except Exception as e:
            logger.error(f"Error scanning archive: {e}")
            results['error'] = str(e)
            results['status'] = 'error'
        
        return results
    
    def scan_script(self, file_path: str) -> Dict[str, Any]:
        """Scan script files for malicious patterns"""
        results = {
            'file_type': 'script',
            'status': 'analyzed',
            'risk_score': 0,
            'findings': [],
            'suspicious_patterns': [],
            'detected_keywords': []
        }
        
        try:
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read()
            
            # Search for suspicious patterns and keywords
            for keyword in self.SUSPICIOUS_KEYWORDS:
                if keyword.lower() in content.lower():
                    results['detected_keywords'].append(keyword)
                    results['risk_score'] += 10
            
            patterns = self._detect_suspicious_patterns(content)
            results['suspicious_patterns'] = patterns
            results['risk_score'] += len(patterns) * 5
            
            # Cap risk score
            results['risk_score'] = min(results['risk_score'], 100)
            
        except Exception as e:
            logger.error(f"Error scanning script: {e}")
            results['error'] = str(e)
            results['status'] = 'error'
        
        return results
    
    # Helper methods
    
    def _detect_suspicious_patterns(self, content: str) -> List[Dict]:
        """Detect suspicious patterns in content"""
        patterns = []
        
        # Obfuscation patterns
        if re.search(r'(\{[^}]*\$env|\$[a-zA-Z]+\[[0-9]+\])', content):
            patterns.append({
                'type': 'obfuscation',
                'severity': 'high',
                'pattern': 'Character substitution/obfuscation detected'
            })
        
        # Base64 encoding
        if re.search(r'[A-Za-z0-9+/]{40,}={0,2}', content):
            patterns.append({
                'type': 'encoding',
                'severity': 'medium',
                'pattern': 'Base64 encoded content detected'
            })
        
        # Hex encoding
        if re.search(r'\\x[0-9a-fA-F]{2}', content):
            patterns.append({
                'type': 'encoding',
                'severity': 'medium',
                'pattern': 'Hex encoded content detected'
            })
        
        # Remote code execution patterns
        if re.search(r'(iex|invoke-expression|downloadstring|downloadfile)', content, re.IGNORECASE):
            patterns.append({
                'type': 'rce',
                'severity': 'critical',
                'pattern': 'Remote code execution pattern detected'
            })
        
        return patterns
    
    def _detect_embedded_objects(self, file_content: bytes) -> List[Dict]:
        """Detect embedded objects in file"""
        objects = []
        
        for ext, desc in self.DANGEROUS_EMBEDS.items():
            if ext.encode() in file_content or ext.upper().encode() in file_content:
                objects.append({
                    'type': ext,
                    'description': desc,
                    'detected': True
                })
        
        return objects
    
    def _has_javascript(self, content: str) -> bool:
        """Check if PDF contains JavaScript"""
        return bool(re.search(r'/JS|/JavaScript', content, re.IGNORECASE))
    
    def _has_suspicious_actions(self, content: str) -> bool:
        """Check for suspicious PDF actions"""
        suspicious_actions = ['/AA', '/OpenAction', '/SubmitForm', '/ImportData']
        return any(action in content for action in suspicious_actions)
    
    def _find_external_references(self, content: str) -> List[str]:
        """Find external references (URLs, etc)"""
        urls = re.findall(r'https?://[^\s"<>]+', content)
        return list(set(urls))
    
    def _extract_pdf_metadata(self, content: str) -> Dict:
        """Extract PDF metadata"""
        metadata = {}
        
        # Look for creator
        creator_match = re.search(r'/Creator\s*\(([^)]+)\)', content)
        if creator_match:
            metadata['creator'] = creator_match.group(1)
        
        # Look for producer
        producer_match = re.search(r'/Producer\s*\(([^)]+)\)', content)
        if producer_match:
            metadata['producer'] = producer_match.group(1)
        
        return metadata
    
    def _has_vba_macros(self, content_str: str, file_content: bytes) -> bool:
        """Check if Office document contains VBA macros"""
        # VBA macros are typically stored in MS Excel macros streams
        macro_indicators = [
            b'VBA',
            b'_VBA_PROJECT',
            b'Macros',
            b'VBProject',
            b'CompObj'
        ]
        
        return any(indicator in file_content for indicator in macro_indicators)
