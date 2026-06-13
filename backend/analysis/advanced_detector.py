"""
Advanced malware detection engine with multiple detection methods
"""
import hashlib
import json
import struct
from typing import Dict, List, Tuple
from utils.errors import AnalysisError

class EntropyAnalyzer:
    """Calculate file entropy for compression/encryption detection"""
    
    @staticmethod
    def calculate_entropy(data: bytes) -> float:
        """Calculate Shannon entropy of data"""
        if not data:
            return 0.0
        
        byte_counts = {}
        for byte in data:
            byte_counts[byte] = byte_counts.get(byte, 0) + 1
        
        entropy = 0.0
        data_len = len(data)
        for count in byte_counts.values():
            probability = count / data_len
            entropy -= probability * (probability and __import__('math').log2(probability) or 0)
        
        return entropy
    
    @staticmethod
    def analyze_sections(file_path: str) -> Dict:
        """Analyze entropy of each PE section"""
        try:
            with open(file_path, 'rb') as f:
                data = f.read()
            
            # Check if it's a PE file
            if not data.startswith(b'MZ'):
                return {'error': 'Not a PE file', 'overall_entropy': EntropyAnalyzer.calculate_entropy(data)}
            
            # Find PE header offset
            pe_offset = struct.unpack('<I', data[0x3c:0x40])[0]
            
            results = {
                'overall_entropy': EntropyAnalyzer.calculate_entropy(data),
                'sections': [],
                'suspicious': False
            }
            
            # Simple section entropy analysis
            section_count = struct.unpack('<H', data[pe_offset+6:pe_offset+8])[0]
            
            # High entropy sections might indicate packing/encryption
            if results['overall_entropy'] > 7.0:
                results['suspicious'] = True
                results['reason'] = 'High entropy detected - possible packing or encryption'
            
            return results
        except Exception as e:
            raise AnalysisError(f"Entropy analysis failed: {str(e)}")


class BehavioralAnalyzer:
    """Analyze suspicious behaviors and patterns"""
    
    SUSPICIOUS_IMPORTS = {
        'kernel32.dll': ['CreateRemoteThread', 'WriteProcessMemory', 'VirtualAllocEx', 
                         'SetWindowsHookEx', 'CreateProcessA', 'ShellExecute', 'WinExec'],
        'ntdll.dll': ['NtWriteVirtualMemory', 'NtCreateThread', 'NtSetInformationFile'],
        'advapi32.dll': ['RegOpenKeyEx', 'RegSetValueEx', 'RegDeleteKey', 'CreateServiceA'],
        'wininet.dll': ['InternetOpen', 'InternetConnect', 'HttpOpenRequest'],
        'ws2_32.dll': ['socket', 'connect', 'send', 'WSASocket'],
    }
    
    SUSPICIOUS_SECTIONS = ['.rsrc', '.reloc', '.text', '.data']
    
    @staticmethod
    def analyze_imports(imports_dict: Dict) -> Dict:
        """Analyze imported functions for suspicious patterns"""
        risk_score = 0
        findings = []
        import_count = 0
        suspicious_apis = 0
        
        for dll, functions in imports_dict.items():
            dll_lower = dll.lower()
            import_count += len(functions) if isinstance(functions, list) else 1
            
            if dll_lower in BehavioralAnalyzer.SUSPICIOUS_IMPORTS:
                suspicious_funcs = BehavioralAnalyzer.SUSPICIOUS_IMPORTS[dll_lower]
                for func in (functions if isinstance(functions, list) else [functions]):
                    if any(sus in func for sus in suspicious_funcs):
                        suspicious_apis += 1
                        findings.append(f"Suspicious API: {dll} -> {func}")
                        risk_score += 5
        
        return {
            'total_imports': import_count,
            'suspicious_apis': suspicious_apis,
            'risk_score': min(risk_score, 40),
            'findings': findings
        }
    
    @staticmethod
    def analyze_pe_characteristics(pe_metadata: Dict) -> Dict:
        """Analyze PE file characteristics"""
        findings = []
        risk_score = 0
        
        # Check for packed executables
        if pe_metadata.get('is_dll') and 'kernel32' not in str(pe_metadata):
            findings.append('DLL without standard exports detected')
            risk_score += 10
        
        # Check for high section count (sign of packing)
        section_count = pe_metadata.get('number_of_sections', 0)
        if section_count > 10:
            findings.append(f"Unusual section count: {section_count}")
            risk_score += 15
        
        # Check timestamp (very old or future dates)
        timestamp = pe_metadata.get('timestamp', 0)
        if timestamp < 946684800:  # Before 2000
            findings.append('Suspicious PE timestamp (before 2000)')
            risk_score += 5
        
        return {
            'section_count': section_count,
            'suspicious_characteristics': findings,
            'risk_score': min(risk_score, 30)
        }
    
    @staticmethod
    def analyze_strings(strings_data: str) -> Dict:
        """Analyze extracted strings for malicious indicators"""
        suspicious_keywords = [
            'cmd.exe', 'powershell', 'reg.exe', 'tasklist', 'ipconfig',
            'SystemRoot', 'ProgramFiles', 'AppData',
            'http://', 'ftp://', 'smtp://',
            'HKEY_LOCAL_MACHINE', 'HKEY_CURRENT_USER',
            'CreateRemoteThread', 'VirtualAllocEx', 'WriteProcessMemory'
        ]
        
        findings = []
        risk_score = 0
        
        if isinstance(strings_data, str):
            strings_list = strings_data.split('\n')
        else:
            strings_list = strings_data if isinstance(strings_data, list) else []
        
        suspicious_count = 0
        for string in strings_list:
            for keyword in suspicious_keywords:
                if keyword.lower() in string.lower():
                    suspicious_count += 1
                    if suspicious_count <= 5:  # Only show first 5
                        findings.append(f"Found keyword: {keyword}")
                    risk_score += 2
                    break
        
        return {
            'suspicious_strings': suspicious_count,
            'findings': findings[:10],  # Limit to 10 findings
            'risk_score': min(risk_score, 25)
        }


class HashReputation:
    """Check file hash against known malware databases (simulated)"""
    
    # Simulated known malware hashes (in real implementation, use VirusTotal API)
    KNOWN_MALWARE_HASHES = {
        'benign': set(),  # Can be populated with benign file hashes
        'malware': set(),  # Can be populated with known malware hashes
    }
    
    @staticmethod
    def check_reputation(file_hash: str) -> Dict:
        """Check file hash reputation"""
        result = {
            'status': 'unknown',
            'confidence': 0,
            'sources': [],
            'risk_score': 0
        }
        
        # In production, this would call VirusTotal API
        # For now, return unknown status
        return result
    
    @staticmethod
    def add_to_local_db(file_hash: str, verdict: str):
        """Add hash to local database"""
        if verdict in HashReputation.KNOWN_MALWARE_HASHES:
            HashReputation.KNOWN_MALWARE_HASHES[verdict].add(file_hash)


class AdvancedDetector:
    """Main advanced detection engine"""
    
    def __init__(self):
        self.entropy_analyzer = EntropyAnalyzer()
        self.behavioral_analyzer = BehavioralAnalyzer()
        self.hash_reputation = HashReputation()
    
    def detect(self, file_path: str, pe_metadata: Dict, analysis_data: Dict, 
               file_hash: str) -> Dict:
        """Run all advanced detection methods"""
        detections = {
            'entropy': {},
            'behavioral': {},
            'hash_reputation': {},
            'total_risk_added': 0,
            'indicators': []
        }
        
        try:
            # Entropy analysis
            detections['entropy'] = self.entropy_analyzer.analyze_sections(file_path)
            detections['total_risk_added'] += detections['entropy'].get('suspicious', 0) * 10
        except Exception as e:
            detections['entropy'] = {'error': str(e)}
        
        try:
            # Behavioral analysis
            imports_data = pe_metadata.get('imports', {})
            detections['behavioral']['imports'] = self.behavioral_analyzer.analyze_imports(imports_data)
            detections['total_risk_added'] += detections['behavioral']['imports'].get('risk_score', 0)
            
            detections['behavioral']['pe_characteristics'] = self.behavioral_analyzer.analyze_pe_characteristics(pe_metadata)
            detections['total_risk_added'] += detections['behavioral']['pe_characteristics'].get('risk_score', 0)
            
            strings_data = analysis_data.get('strings', '')
            detections['behavioral']['strings'] = self.behavioral_analyzer.analyze_strings(strings_data)
            detections['total_risk_added'] += detections['behavioral']['strings'].get('risk_score', 0)
        except Exception as e:
            detections['behavioral'] = {'error': str(e)}
        
        try:
            # Hash reputation
            detections['hash_reputation'] = self.hash_reputation.check_reputation(file_hash)
        except Exception as e:
            detections['hash_reputation'] = {'error': str(e)}
        
        # Compile indicators
        if detections['behavioral'].get('imports', {}).get('suspicious_apis', 0) > 3:
            detections['indicators'].append('Multiple suspicious API imports')
        
        if detections['entropy'].get('suspicious'):
            detections['indicators'].append('High entropy - possible packing/encryption')
        
        if detections['behavioral'].get('strings', {}).get('suspicious_strings', 0) > 10:
            detections['indicators'].append('Multiple suspicious strings detected')
        
        return detections
