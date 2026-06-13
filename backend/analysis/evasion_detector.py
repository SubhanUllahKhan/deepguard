"""
Advanced Evasion Detection Module
Detects packing, encryption, obfuscation, and other evasion techniques
"""

import math
import struct
from typing import Dict, List, Tuple
from collections import Counter


class EvasionDetector:
    """Detects malware evasion techniques"""
    
    # Known packer signatures
    PACKER_SIGNATURES = {
        'UPX': {
            'signatures': [b'UPX!', b'UPX0', b'UPX1'],
            'description': 'UPX executable packer',
            'risk': 'HIGH',
        },
        'ASPack': {
            'signatures': [b'ASPack', b'.ASPack'],
            'description': 'ASPack executable packer',
            'risk': 'HIGH',
        },
        'PECompact': {
            'signatures': [b'PECompact', b'.PECompact'],
            'description': 'PE-Compact executable packer',
            'risk': 'HIGH',
        },
        'Themida': {
            'signatures': [b'Themida', b'.Themida', b'Themida!'],
            'description': 'Themida code protection',
            'risk': 'HIGH',
        },
        'VMProtect': {
            'signatures': [b'VMProtect', b'.VMProtect'],
            'description': 'VM-based code protection',
            'risk': 'HIGH',
        },
        'StarForce': {
            'signatures': [b'StarForce', b'StarCmd'],
            'description': 'StarForce copy protection',
            'risk': 'MEDIUM',
        },
        'SafeDisc': {
            'signatures': [b'SafeDisc'],
            'description': 'SafeDisc copy protection',
            'risk': 'MEDIUM',
        },
        'SecuROM': {
            'signatures': [b'SecuROM'],
            'description': 'SecuROM copy protection',
            'risk': 'MEDIUM',
        },
        'Petite': {
            'signatures': [b'Petite', b'.Petite'],
            'description': 'Petite executable packer',
            'risk': 'HIGH',
        },
        'MPRESS': {
            'signatures': [b'MPRESS', b'.MPRESS'],
            'description': 'MPRESS executable packer',
            'risk': 'HIGH',
        },
        'yoda': {
            'signatures': [b'.yC', b'._yz', b'yoda'],
            'description': 'yoda compiler',
            'risk': 'HIGH',
        },
        'PELock': {
            'signatures': [b'.PElock', b'PELock'],
            'description': 'PELock packer',
            'risk': 'HIGH',
        },
        'RLPack': {
            'signatures': [b'RLPack', b'.RLPack'],
            'description': 'RLPack executable packer',
            'risk': 'HIGH',
        },
        'EXEStealth': {
            'signatures': [b'EXEStealth'],
            'description': 'EXEStealth packer',
            'risk': 'HIGH',
        },
    }
    
    # Encryption/obfuscation indicators
    ENCRYPTION_INDICATORS = {
        'high_entropy': {
            'threshold': 7.0,
            'description': 'Section has high entropy (encrypted/compressed)',
            'risk': 'HIGH',
        },
        'constant_pattern': {
            'description': 'Repetitive pattern (possible XOR encryption)',
            'risk': 'MEDIUM',
        },
        'random_strings': {
            'description': 'Large amounts of random/unreadable strings',
            'risk': 'MEDIUM',
        },
    }
    
    # Anti-analysis techniques
    ANTI_ANALYSIS_TECHNIQUES = {
        'api_hashing': {
            'indicators': ['GetProcAddress', 'GetModuleHandle', 'call [ebp-4]'],
            'description': 'Likely using API hashing',
            'risk': 'HIGH',
        },
        'virtualalloc_execute': {
            'indicators': ['VirtualAlloc', 'CreateRemoteThread', 'WriteProcessMemory'],
            'description': 'Runtime code injection detected',
            'risk': 'CRITICAL',
        },
        'self_modify': {
            'indicators': ['WriteProcessMemory', 'VirtualProtect', 'memcpy'],
            'description': 'Likely self-modifying code',
            'risk': 'HIGH',
        },
        'anti_debug': {
            'indicators': ['IsDebuggerPresent', 'CheckRemoteDebuggerPresent', 'NtQueryInformationProcess'],
            'description': 'Anti-debugging techniques detected',
            'risk': 'HIGH',
        },
        'anti_vm': {
            'indicators': ['cpuid', 'sidt', 'sgdt', 'sldt', 'str', 'smsw'],
            'description': 'VM detection/evasion code',
            'risk': 'HIGH',
        },
    }
    
    # Legitimate packers (usually) - for filtering
    LEGITIMATE_PACKERS = {'UPX', 'ASPack', 'PECompact'}
    
    def __init__(self):
        self.detected_evasion = []
        self.evasion_score = 0.0
        self.techniques = {}
    
    def detect_evasion(self, file_path: str, pe_metadata: Dict = None,
                       strings_output: str = None) -> Dict:
        """Comprehensive evasion detection"""
        with open(file_path, 'rb') as f:
            file_data = f.read()
        
        analysis = {
            'packer_detected': self._detect_packers(file_data, pe_metadata),
            'encryption_detected': self._detect_encryption(file_data, pe_metadata),
            'obfuscation_detected': self._detect_obfuscation(file_data, strings_output),
            'anti_analysis': self._detect_anti_analysis(pe_metadata, strings_output),
            'structural_evasion': self._detect_structural_evasion(pe_metadata),
            'runtime_evasion': self._detect_runtime_evasion(strings_output),
            'evasion_score': self._calculate_evasion_score(file_data, pe_metadata),
            'techniques_summary': self._summarize_evasion(),
        }
        
        return analysis
    
    def _detect_packers(self, file_data: bytes, pe_metadata: Dict = None) -> Dict:
        """Detect known packers"""
        detected = []
        risk_level = 'LOW'
        
        # Check for packer signatures
        for packer_name, packer_info in self.PACKER_SIGNATURES.items():
            for signature in packer_info['signatures']:
                if signature in file_data:
                    detected.append({
                        'name': packer_name,
                        'signature': signature.decode('utf-8', errors='ignore'),
                        'description': packer_info['description'],
                        'risk': packer_info['risk'],
                    })
                    risk_level = 'HIGH'
        
        # Check section names for packer indicators
        if pe_metadata and 'sections' in pe_metadata:
            for section in pe_metadata['sections']:
                section_name = section.get('name', '').upper()
                if '.UPX' in section_name or '.ASPack' in section_name or \
                   '.Themida' in section_name or '.VMProtect' in section_name:
                    detected.append({
                        'name': section_name.replace('.', ''),
                        'indicator': f'Section name: {section_name}',
                        'description': f'Packer section detected: {section_name}',
                        'risk': 'HIGH',
                    })
                    risk_level = 'HIGH'
        
        return {
            'detected': bool(detected),
            'count': len(detected),
            'packers': detected,
            'risk_level': risk_level,
            'indicates_malware': self._assess_packer_legitimacy(detected),
        }
    
    def _detect_encryption(self, file_data: bytes, pe_metadata: Dict = None) -> Dict:
        """Detect encryption/compression techniques"""
        findings = []
        risk_level = 'LOW'
        
        # Check section entropy
        if pe_metadata and 'sections' in pe_metadata:
            for section in pe_metadata['sections']:
                entropy = section.get('entropy', 0)
                if entropy > 7.0:
                    findings.append({
                        'section': section['name'],
                        'entropy': round(entropy, 2),
                        'description': 'High entropy suggests encryption/compression',
                        'risk': 'HIGH',
                    })
                    risk_level = 'HIGH'
        
        # Check for high entropy in entire file
        file_entropy = self._calculate_entropy(file_data)
        if file_entropy > 7.2:
            findings.append({
                'type': 'file_entropy',
                'entropy': round(file_entropy, 2),
                'description': 'Overall file entropy indicates encryption',
                'risk': 'HIGH',
            })
            risk_level = 'HIGH'
        
        # Check for common encryption patterns
        xor_patterns = self._detect_xor_patterns(file_data)
        if xor_patterns['found']:
            findings.append({
                'type': 'xor_encryption',
                'pattern_count': xor_patterns['count'],
                'description': 'Possible XOR encryption detected',
                'risk': 'MEDIUM',
            })
            risk_level = 'HIGH'
        
        return {
            'detected': bool(findings),
            'findings': findings,
            'file_entropy': round(file_entropy, 2),
            'risk_level': risk_level,
        }
    
    def _detect_obfuscation(self, file_data: bytes, strings_output: str = None) -> Dict:
        """Detect code obfuscation techniques"""
        findings = []
        risk_level = 'LOW'
        
        # Check for common obfuscation patterns
        if b'\x00' * 4 in file_data:
            null_padding = file_data.count(b'\x00' * 4)
            if null_padding > 100:
                findings.append({
                    'type': 'excessive_nulls',
                    'count': null_padding,
                    'description': 'Excessive null bytes suggest obfuscation',
                    'risk': 'MEDIUM',
                })
        
        # Check for string obfuscation
        if strings_output:
            unreadable_strings = self._count_unreadable_strings(strings_output)
            if unreadable_strings['percentage'] > 30:
                findings.append({
                    'type': 'unreadable_strings',
                    'percentage': round(unreadable_strings['percentage'], 1),
                    'description': f"{unreadable_strings['percentage']:.1f}% unreadable strings",
                    'risk': 'MEDIUM',
                })
                risk_level = 'MEDIUM'
        
        # Check for unusual instruction patterns
        nop_sleds = file_data.count(b'\x90' * 8)  # NOP sled
        if nop_sleds > 10:
            findings.append({
                'type': 'nop_sleds',
                'count': nop_sleds,
                'description': 'NOP sleds detected (code padding)',
                'risk': 'MEDIUM',
            })
        
        return {
            'detected': bool(findings),
            'findings': findings,
            'risk_level': risk_level,
        }
    
    def _detect_anti_analysis(self, pe_metadata: Dict = None, 
                             strings_output: str = None) -> Dict:
        """Detect anti-analysis techniques"""
        techniques = []
        risk_level = 'LOW'
        
        # Check for anti-debugging APIs
        debug_apis = ['IsDebuggerPresent', 'CheckRemoteDebuggerPresent', 
                     'NtQueryInformationProcess', 'OutputDebugString']
        
        if strings_output:
            for api in debug_apis:
                if api in strings_output:
                    techniques.append({
                        'technique': 'anti_debug',
                        'indicator': api,
                        'description': 'Anti-debugging API detected',
                        'risk': 'HIGH',
                    })
                    risk_level = 'HIGH'
        
        # Check for VM detection
        vm_detection_apis = ['cpuid', 'sidt', 'sgdt', 'sldt', 'str', 'smsw',
                            'VirtualQueryEx', 'GetSystemMetrics']
        
        if strings_output:
            for api in vm_detection_apis:
                if api in strings_output:
                    techniques.append({
                        'technique': 'vm_evasion',
                        'indicator': api,
                        'description': 'VM/Sandbox evasion detected',
                        'risk': 'HIGH',
                    })
                    risk_level = 'HIGH'
        
        # Check for API hashing
        if pe_metadata and 'suspicious_apis' in pe_metadata:
            has_getprocaddress = any('GetProcAddress' in str(api) 
                                    for api in pe_metadata['suspicious_apis'])
            has_getmodulehandle = any('GetModuleHandle' in str(api) 
                                     for api in pe_metadata['suspicious_apis'])
            
            if has_getprocaddress and has_getmodulehandle:
                techniques.append({
                    'technique': 'api_hashing',
                    'indicator': 'GetProcAddress + GetModuleHandle',
                    'description': 'Likely using runtime API resolution',
                    'risk': 'HIGH',
                })
                risk_level = 'HIGH'
        
        return {
            'detected': bool(techniques),
            'techniques': techniques,
            'risk_level': risk_level,
        }
    
    def _detect_structural_evasion(self, pe_metadata: Dict = None) -> Dict:
        """Detect structural evasion techniques"""
        findings = []
        risk_level = 'LOW'
        
        if not pe_metadata:
            return {'detected': False, 'findings': [], 'risk_level': risk_level}
        
        # Check for unusual section layout
        if 'sections' in pe_metadata:
            sections = pe_metadata['sections']
            
            # Check for executable writable sections
            for section in sections:
                chars = section.get('characteristics', [])
                if 'Executable' in chars and 'Writable' in chars:
                    findings.append({
                        'type': 'executable_writable',
                        'section': section['name'],
                        'description': 'Section is both executable and writable',
                        'risk': 'CRITICAL',
                    })
                    risk_level = 'CRITICAL'
            
            # Check for unusual section order
            section_names = [s['name'].lower() for s in sections]
            if '.rsrc' in section_names:
                rsrc_index = section_names.index('.rsrc')
                if rsrc_index < len(section_names) - 1:
                    findings.append({
                        'type': 'unusual_section_order',
                        'description': 'Resource section not at end (possible manipulation)',
                        'risk': 'MEDIUM',
                    })
                    risk_level = 'MEDIUM'
            
            # Check for missing standard sections
            expected_sections = {'.text', '.data', '.rsrc'}
            present_sections = set(s['name'].lower() for s in sections)
            missing = expected_sections - present_sections
            if missing:
                findings.append({
                    'type': 'missing_sections',
                    'missing': list(missing),
                    'description': f'Missing expected sections: {", ".join(missing)}',
                    'risk': 'MEDIUM',
                })
        
        # Check for unusual entry point
        if 'file_metadata' in pe_metadata:
            entry_point = pe_metadata['file_metadata'].get('optional_header', {}).get('address_of_entry_point', '0x0')
            if entry_point and entry_point != '0x0':
                if int(entry_point, 16) < 0x1000:
                    findings.append({
                        'type': 'suspicious_entry_point',
                        'entry_point': entry_point,
                        'description': 'Entry point in header region',
                        'risk': 'HIGH',
                    })
                    risk_level = 'HIGH'
        
        return {
            'detected': bool(findings),
            'findings': findings,
            'risk_level': risk_level,
        }
    
    def _detect_runtime_evasion(self, strings_output: str = None) -> Dict:
        """Detect runtime evasion capabilities"""
        findings = []
        risk_level = 'LOW'
        
        if not strings_output:
            return {'detected': False, 'findings': [], 'risk_level': risk_level}
        
        # Check for code injection capabilities
        injection_apis = ['VirtualAllocEx', 'CreateRemoteThread', 'WriteProcessMemory']
        has_injection = sum(1 for api in injection_apis if api in strings_output)
        
        if has_injection >= 2:
            findings.append({
                'type': 'code_injection',
                'apis': [api for api in injection_apis if api in strings_output],
                'description': 'Process injection capability detected',
                'risk': 'CRITICAL',
            })
            risk_level = 'CRITICAL'
        
        # Check for process hollowing
        if 'CreateProcess' in strings_output and 'WriteProcessMemory' in strings_output:
            findings.append({
                'type': 'process_hollowing',
                'description': 'Process hollowing capability detected',
                'risk': 'CRITICAL',
            })
            risk_level = 'CRITICAL'
        
        # Check for privilege escalation
        if 'AdjustTokenPrivileges' in strings_output or 'ImpersonateLoggedOnUser' in strings_output:
            findings.append({
                'type': 'privilege_escalation',
                'description': 'Privilege escalation capability detected',
                'risk': 'CRITICAL',
            })
            risk_level = 'CRITICAL'
        
        return {
            'detected': bool(findings),
            'findings': findings,
            'risk_level': risk_level,
        }
    
    def _calculate_evasion_score(self, file_data: bytes, pe_metadata: Dict = None) -> Dict:
        """Calculate overall evasion score"""
        score = 0.0
        factors = []
        
        # Packer detection (30 points)
        packer_result = self._detect_packers(file_data, pe_metadata)
        if packer_result['detected']:
            score += 30
            factors.append('Packer detected')
        
        # Encryption (25 points)
        encryption_result = self._detect_encryption(file_data, pe_metadata)
        if encryption_result['detected']:
            score += 25
            factors.append('Encryption detected')
        
        # Obfuscation (20 points)
        obfuscation_result = self._detect_obfuscation(file_data)
        if obfuscation_result['detected']:
            score += 20
            factors.append('Obfuscation detected')
        
        # Anti-analysis (15 points)
        anti_analysis_result = self._detect_anti_analysis(pe_metadata)
        if anti_analysis_result['detected']:
            score += 15
            factors.append('Anti-analysis techniques')
        
        # Structural evasion (10 points)
        structural_result = self._detect_structural_evasion(pe_metadata)
        if structural_result['detected']:
            score += 10
            factors.append('Structural evasion')
        
        evasion_level = 'MINIMAL' if score < 15 else 'LOW' if score < 30 else 'MEDIUM' if score < 50 else 'HIGH' if score < 75 else 'CRITICAL'
        
        return {
            'score': min(100, score),
            'level': evasion_level,
            'factors': factors,
        }
    
    def _summarize_evasion(self) -> Dict:
        """Summarize all evasion techniques"""
        return {
            'description': 'Advanced evasion detection active',
            'techniques_monitored': list(self.ANTI_ANALYSIS_TECHNIQUES.keys()),
        }
    
    # Helper methods
    def _calculate_entropy(self, data: bytes) -> float:
        """Calculate Shannon entropy"""
        if not data:
            return 0.0
        
        entropy = 0.0
        for i in range(256):
            freq = data.count(bytes([i])) / len(data)
            if freq > 0:
                entropy -= freq * math.log2(freq)
        
        return entropy
    
    def _detect_xor_patterns(self, data: bytes, min_matches: int = 50) -> Dict:
        """Detect XOR encryption patterns"""
        xor_found = False
        pattern_count = 0
        
        # Check for repeating XOR patterns
        for key in range(1, 256):
            matches = 0
            for i in range(0, min(1000, len(data)), 4):
                if i + 4 < len(data):
                    chunk = data[i:i+4]
                    xored = bytes(b ^ key for b in chunk)
                    if xored in data:
                        matches += 1
            
            if matches > min_matches:
                xor_found = True
                pattern_count = matches
                break
        
        return {
            'found': xor_found,
            'count': pattern_count,
        }
    
    def _count_unreadable_strings(self, strings_output: str) -> Dict:
        """Count unreadable/gibberish strings"""
        lines = strings_output.split('\n')
        total = len([l for l in lines if l.strip()])
        
        unreadable = 0
        for line in lines:
            if line.strip() and len(line.strip()) > 3:
                # Check if mostly non-ASCII
                non_ascii = sum(1 for c in line if ord(c) > 127)
                if non_ascii / len(line) > 0.5:
                    unreadable += 1
        
        percentage = (unreadable / total * 100) if total > 0 else 0
        
        return {
            'count': unreadable,
            'total': total,
            'percentage': percentage,
        }
    
    def _assess_packer_legitimacy(self, detected_packers: List[Dict]) -> bool:
        """Assess if packed binary is likely malicious"""
        if not detected_packers:
            return False
        
        # Check for only legitimate packers
        legitimate_only = all(
            any(legit in packer['name'] for legit in self.LEGITIMATE_PACKERS)
            for packer in detected_packers
        )
        
        # If only legitimate packers AND file has certificate, probably OK
        # If any suspicious packer, likely malicious
        return not legitimate_only
