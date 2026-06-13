"""
Advanced Resource Analysis Module
Extracts and analyzes embedded resources, metadata, certificates, and file structure anomalies
"""

import pefile
import json
from typing import Dict, List, Tuple
from datetime import datetime
from collections import defaultdict


class ResourceAnalyzer:
    """Analyzes PE resources, metadata, certificates, and file structures"""
    
    # Known suspicious resource types
    SUSPICIOUS_RESOURCE_TYPES = {
        'RT_BITMAP': 'Binary data hidden as bitmap',
        'RT_ICON': 'Possible trojan icon',
        'RT_MENU': 'Hidden menu resource',
        'RT_DIALOG': 'Hidden dialog resource',
    }
    
    # Certificate red flags
    CERTIFICATE_RED_FLAGS = {
        'expired': 'Certificate has expired',
        'self_signed': 'Self-signed certificate (no CA validation)',
        'invalid_chain': 'Invalid certificate chain',
        'revoked': 'Certificate has been revoked',
    }
    
    # Suspicious file characteristics
    SUSPICIOUS_PE_CHARACTERISTICS = {
        'IMAGE_FILE_RELOCS_STRIPPED': 'Relocation information removed',
        'IMAGE_FILE_EXECUTABLE_IMAGE': 'Standard executable',
        'IMAGE_FILE_LINE_NUMS_STRIPPED': 'Debug info stripped',
        'IMAGE_FILE_LOCAL_SYMS_STRIPPED': 'Local symbols stripped',
        'IMAGE_FILE_AGGR_WS': 'Work set optimization enabled',
        'IMAGE_FILE_LARGE_ADDRESS_AWARE': 'Large address aware',
        'IMAGE_FILE_BYTES_REVERSED_LO': 'Little-endian',
        'IMAGE_FILE_MACHINE_32BIT': '32-bit machine',
        'IMAGE_FILE_DEBUG_STRIPPED': 'Debug information stripped',
        'IMAGE_FILE_REMOVABLE_RUN_FROM_SWAP': 'Removable run from swap',
        'IMAGE_FILE_NET_RUN_FROM_SWAP': 'Network run from swap',
        'IMAGE_FILE_SYSTEM': 'System file',
        'IMAGE_FILE_DLL': 'Dynamic Link Library',
        'IMAGE_FILE_UP_SYSTEM_ONLY': 'Uniprocessor only',
        'IMAGE_FILE_BYTES_REVERSED_HI': 'Big-endian',
    }
    
    # Known suspicious section names
    SUSPICIOUS_SECTIONS = {
        '.text': None,  # Normal
        '.data': None,  # Normal
        '.rsrc': None,  # Normal
        '.reloc': None,  # Normal
        '.UPX0': 'UPX packed executable',
        '.UPX1': 'UPX packed executable',
        '.PElock': 'PELock packer detected',
        '.ASPack': 'ASPack packer detected',
        '.Themida': 'Themida packer detected',
        '.VMProtect': 'VMProtect packer detected',
        '.yC': 'yoda compiler suspected',
        '._yz': 'yoda compiler suspected',
        '.MPRESS': 'MPRESS packer',
        'CODE': 'Non-standard code section',
        'DATA': 'Non-standard data section',
    }
    
    # Anomaly detectors
    SECTION_ANOMALIES = {
        'high_entropy': 'Section has high entropy (possibly encrypted)',
        'executable_write': 'Section is both executable and writable',
        'large_virtual_size': 'Section has abnormally large virtual size',
        'zero_raw_size': 'Section has zero raw size',
        'misaligned': 'Section is misaligned',
    }
    
    def __init__(self):
        self.pe = None
        self.resources = {}
        self.anomalies = []
        self.certificate_info = {}
    
    def analyze_resources(self, file_path: str) -> Dict:
        """Comprehensive resource analysis"""
        try:
            self.pe = pefile.PE(file_path)
        except Exception as e:
            return {'error': f'Failed to parse PE: {str(e)}'}
        
        analysis = {
            'file_metadata': self._extract_metadata(),
            'pe_characteristics': self._analyze_pe_characteristics(),
            'sections': self._analyze_sections(),
            'resources': self._extract_resources(),
            'imports': self._analyze_imports(),
            'exports': self._analyze_exports(),
            'version_info': self._extract_version_info(),
            'certificates': self._analyze_certificates(),
            'anomalies': self._detect_anomalies(),
            'structure_risk': self._calculate_structure_risk(),
        }
        
        return analysis
    
    def _extract_metadata(self) -> Dict:
        """Extract file metadata"""
        if not self.pe:
            return {}
        
        metadata = {
            'dos_header': {
                'e_lfanew': self.pe.DOS_HEADER.e_lfanew if hasattr(self.pe, 'DOS_HEADER') else None,
            },
            'nt_headers': {
                'signature': hex(self.pe.NT_HEADERS.Signature) if hasattr(self.pe, 'NT_HEADERS') else None,
            },
            'file_header': {
                'machine': self._get_machine_type(),
                'number_of_sections': self.pe.FILE_HEADER.NumberOfSections if hasattr(self.pe.FILE_HEADER, 'NumberOfSections') else 0,
                'time_date_stamp': datetime.fromtimestamp(
                    self.pe.FILE_HEADER.TimeDateStamp
                ).isoformat() if hasattr(self.pe.FILE_HEADER, 'TimeDateStamp') else None,
                'pointer_to_symbol_table': self.pe.FILE_HEADER.PointerToSymbolTable if hasattr(self.pe.FILE_HEADER, 'PointerToSymbolTable') else None,
                'number_of_symbols': self.pe.FILE_HEADER.NumberOfSymbols if hasattr(self.pe.FILE_HEADER, 'NumberOfSymbols') else 0,
                'size_of_optional_header': self.pe.FILE_HEADER.SizeOfOptionalHeader if hasattr(self.pe.FILE_HEADER, 'SizeOfOptionalHeader') else 0,
            },
            'optional_header': {
                'magic': hex(self.pe.OPTIONAL_HEADER.Magic) if hasattr(self.pe, 'OPTIONAL_HEADER') else None,
                'address_of_entry_point': hex(self.pe.OPTIONAL_HEADER.AddressOfEntryPoint) if hasattr(self.pe.OPTIONAL_HEADER, 'AddressOfEntryPoint') else None,
                'subsystem': self._get_subsystem_name(),
                'dll_characteristics': self._parse_dll_characteristics(),
                'image_base': hex(self.pe.OPTIONAL_HEADER.ImageBase) if hasattr(self.pe.OPTIONAL_HEADER, 'ImageBase') else None,
            },
        }
        
        return metadata
    
    def _analyze_pe_characteristics(self) -> Dict:
        """Analyze PE file characteristics"""
        if not self.pe or not hasattr(self.pe, 'FILE_HEADER'):
            return {}
        
        characteristics = {}
        flags = self.pe.FILE_HEADER.Characteristics
        
        for flag_name, description in self.SUSPICIOUS_PE_CHARACTERISTICS.items():
            if hasattr(pefile, flag_name):
                flag_value = getattr(pefile, flag_name)
                if flags & flag_value:
                    characteristics[flag_name] = {
                        'flag': hex(flag_value),
                        'description': description,
                    }
        
        return characteristics
    
    def _analyze_sections(self) -> List[Dict]:
        """Analyze PE sections for anomalies"""
        if not self.pe:
            return []
        
        sections = []
        
        for section in self.pe.sections:
            section_name = section.Name.decode('utf-8', errors='ignore').rstrip('\x00')
            
            section_info = {
                'name': section_name,
                'virtual_size': section.Misc_VirtualSize,
                'virtual_address': hex(section.VirtualAddress),
                'raw_size': section.SizeOfRawData,
                'raw_pointer': hex(section.PointerToRawData),
                'characteristics': self._parse_section_characteristics(section.Characteristics),
                'entropy': self._calculate_section_entropy(section),
                'anomalies': [],
                'risk_level': 'LOW',
            }
            
            # Check for suspicious section names
            if section_name in self.SUSPICIOUS_SECTIONS and self.SUSPICIOUS_SECTIONS[section_name]:
                section_info['anomalies'].append(self.SUSPICIOUS_SECTIONS[section_name])
                section_info['risk_level'] = 'CRITICAL'
            
            # Detect anomalies
            anomalies = self._detect_section_anomalies(section, section_info)
            section_info['anomalies'].extend(anomalies)
            
            if anomalies:
                section_info['risk_level'] = 'HIGH'
            
            sections.append(section_info)
        
        return sections
    
    def _extract_resources(self) -> Dict:
        """Extract embedded resources"""
        if not self.pe or not hasattr(self.pe, 'DIRECTORY_ENTRY_RESOURCE'):
            return {'count': 0, 'resources': []}
        
        resources_list = []
        resource_count = 0
        
        try:
            for entry in self.pe.DIRECTORY_ENTRY_RESOURCE.entries:
                resource_type = self._get_resource_type(entry.struct.Id)
                
                if hasattr(entry, 'directory'):
                    for resource in entry.directory.entries:
                        resource_data = {
                            'type': resource_type,
                            'id': resource.struct.Id,
                            'language': self._get_language_name(resource.struct.Id),
                            'size': resource.data.struct.Size,
                            'offset': resource.data.struct.OffsetToData,
                        }
                        
                        if resource_type in self.SUSPICIOUS_RESOURCE_TYPES:
                            resource_data['suspicious'] = True
                            resource_data['reason'] = self.SUSPICIOUS_RESOURCE_TYPES[resource_type]
                        
                        resources_list.append(resource_data)
                        resource_count += 1
        except:
            pass
        
        return {
            'count': resource_count,
            'resources': resources_list,
        }
    
    def _analyze_imports(self) -> Dict:
        """Analyze imported DLLs and functions"""
        if not self.pe or not hasattr(self.pe, 'DIRECTORY_ENTRY_IMPORT'):
            return {'count': 0, 'dlls': []}
        
        dlls = []
        
        for dll in self.pe.DIRECTORY_ENTRY_IMPORT:
            dll_name = dll.dll.decode('utf-8', errors='ignore')
            functions = []
            
            for imp in dll.imports:
                func_name = imp.name.decode('utf-8', errors='ignore') if imp.name else 'Ordinal'
                functions.append(func_name)
            
            dlls.append({
                'name': dll_name,
                'function_count': len(functions),
                'functions': functions,
                'suspicious': self._is_suspicious_dll(dll_name),
            })
        
        return {
            'count': len(dlls),
            'dlls': dlls,
        }
    
    def _analyze_exports(self) -> Dict:
        """Analyze exported functions"""
        if not self.pe or not hasattr(self.pe, 'DIRECTORY_ENTRY_EXPORT'):
            return {'count': 0, 'exports': []}
        
        exports = []
        
        try:
            for exp in self.pe.DIRECTORY_ENTRY_EXPORT.symbols:
                exports.append({
                    'name': exp.name.decode('utf-8', errors='ignore') if exp.name else 'Unknown',
                    'address': hex(exp.address) if hasattr(exp, 'address') else None,
                    'ordinal': exp.ordinal if hasattr(exp, 'ordinal') else None,
                })
        except:
            pass
        
        return {
            'count': len(exports),
            'exports': exports,
        }
    
    def _extract_version_info(self) -> Dict:
        """Extract version information"""
        if not self.pe or not hasattr(self.pe, 'VS_VERSIONINFO'):
            return {}
        
        try:
            version_info = {}
            
            for entry in self.pe.VS_VERSIONINFO:
                if hasattr(entry, 'name'):
                    key = entry.name.decode('utf-8', errors='ignore')
                    value = entry.value.decode('utf-8', errors='ignore') if isinstance(entry.value, bytes) else str(entry.value)
                    version_info[key] = value
            
            return version_info
        except:
            return {}
    
    def _analyze_certificates(self) -> Dict:
        """Analyze code signing certificates"""
        # This would require additional libraries like cryptography
        # For now, return placeholder
        return {
            'signed': False,
            'certificate': None,
            'red_flags': [],
        }
    
    def _detect_anomalies(self) -> List[Dict]:
        """Detect file structure anomalies"""
        anomalies = []
        
        if not self.pe:
            return anomalies
        
        # Check for missing sections
        expected_sections = {'.text', '.data', '.rsrc'}
        actual_sections = {s.Name.decode('utf-8', errors='ignore').rstrip('\x00') for s in self.pe.sections}
        missing_sections = expected_sections - actual_sections
        
        if missing_sections:
            anomalies.append({
                'type': 'missing_sections',
                'description': f'Missing expected sections: {", ".join(missing_sections)}',
                'risk': 'MEDIUM',
            })
        
        # Check for entry point anomalies
        if self.pe.OPTIONAL_HEADER.AddressOfEntryPoint < 0x1000:
            anomalies.append({
                'type': 'suspicious_entry_point',
                'description': 'Entry point in header region (possible packing)',
                'risk': 'HIGH',
            })
        
        # Check for suspicious relocations
        if hasattr(self.pe, 'DIRECTORY_ENTRY_BASERELOC'):
            if len(self.pe.DIRECTORY_ENTRY_BASERELOC) == 0:
                anomalies.append({
                    'type': 'no_relocations',
                    'description': 'No base relocations found',
                    'risk': 'MEDIUM',
                })
        
        return anomalies
    
    def _calculate_structure_risk(self) -> Dict:
        """Calculate overall structure risk"""
        risk_score = 0
        factors = []
        
        # Count anomalies
        anomalies = self._detect_anomalies()
        risk_score += len(anomalies) * 10
        
        if anomalies:
            factors.append(f'{len(anomalies)} structural anomalies')
        
        # Check section characteristics
        for section in self.pe.sections if self.pe else []:
            if section.Characteristics & 0x20000000 and section.Characteristics & 0x80000000:  # Executable and writable
                risk_score += 20
                factors.append(f'Section {section.Name.decode("utf-8", errors="ignore")} is both executable and writable')
        
        # Entropy check
        for section in self.pe.sections if self.pe else []:
            entropy = self._calculate_section_entropy(section)
            if entropy > 7.0:
                risk_score += 15
                factors.append(f'High entropy in {section.Name.decode("utf-8", errors="ignore")}')
        
        risk_level = 'MINIMAL' if risk_score < 20 else 'LOW' if risk_score < 40 else 'MEDIUM' if risk_score < 60 else 'HIGH' if risk_score < 80 else 'CRITICAL'
        
        return {
            'score': min(100, risk_score),
            'level': risk_level,
            'factors': factors,
        }
    
    # Helper methods
    def _get_machine_type(self) -> str:
        """Get human-readable machine type"""
        machine_types = {
            0x014c: 'Intel 386',
            0x0162: 'MIPS R3000',
            0x0166: 'MIPS R4000',
            0x01a2: 'Hitachi SH3',
            0x01a4: 'Hitachi SH4',
            0x01a6: 'Hitachi SH5',
            0x01c0: 'ARM',
            0x01c4: 'ARM Thumb',
            0x01d3: 'Matsushita AM33',
            0x01f0: 'PowerPC',
            0x01f1: 'PowerPC FP',
            0x0200: 'Intel IA64',
            0x0266: 'MIPS16',
            0x0366: 'MIPS with FPU',
            0x0466: 'MIPS16 with FPU',
            0x0520: 'TRICORE',
            0x0cef: 'CEF',
            0x0ebc: 'EFI Byte Code',
            0x8664: 'AMD x86-64',
            0xaa64: 'ARM64',
        }
        
        machine_id = self.pe.FILE_HEADER.Machine if self.pe else 0
        return machine_types.get(machine_id, f'Unknown ({hex(machine_id)})')
    
    def _get_subsystem_name(self) -> str:
        """Get human-readable subsystem name"""
        subsystems = {
            0: 'Unknown',
            1: 'Native',
            2: 'Windows GUI',
            3: 'Windows CUI',
            5: 'OS/2 CUI',
            7: 'POSIX CUI',
            8: 'Windows CE GUI',
            9: 'EFI Application',
            10: 'EFI Boot Service Driver',
            11: 'EFI Runtime Driver',
            12: 'EFI ROM',
            13: 'Xbox',
            14: 'Windows Boot Application',
            16: 'Xbox Code Catalog',
        }
        
        subsystem = self.pe.OPTIONAL_HEADER.Subsystem if self.pe else 0
        return subsystems.get(subsystem, f'Unknown ({subsystem})')
    
    def _parse_dll_characteristics(self) -> Dict:
        """Parse DLL characteristics"""
        if not self.pe or not hasattr(self.pe.OPTIONAL_HEADER, 'DllCharacteristics'):
            return {}
        
        flags = self.pe.OPTIONAL_HEADER.DllCharacteristics
        characteristics = {}
        
        dll_flags = {
            0x0001: 'Reserved',
            0x0002: 'Reserved',
            0x0004: 'Reserved',
            0x0008: 'Reserved',
            0x0040: 'Reserved',
            0x0080: 'Reserved',
            0x0100: 'Reserved',
            0x0200: 'ASLR enabled',
            0x0400: 'DEP enabled',
            0x0800: 'NX compatible',
            0x1000: 'No isolation',
            0x2000: 'No SEH',
            0x4000: 'No bind',
            0x8000: 'AppContainer',
        }
        
        for flag_val, flag_name in dll_flags.items():
            if flags & flag_val:
                characteristics[flag_name] = True
        
        return characteristics
    
    def _parse_section_characteristics(self, chars: int) -> List[str]:
        """Parse section characteristics"""
        characteristics = []
        
        if chars & 0x00000020:
            characteristics.append('Executable')
        if chars & 0x40000000:
            characteristics.append('Readable')
        if chars & 0x80000000:
            characteristics.append('Writable')
        if chars & 0x02000000:
            characteristics.append('Discardable')
        if chars & 0x10000000:
            characteristics.append('Shared')
        
        return characteristics
    
    def _calculate_section_entropy(self, section) -> float:
        """Calculate Shannon entropy of section"""
        if not self.pe:
            return 0.0
        
        try:
            data = self.pe.get_data(section.VirtualAddress, section.Misc_VirtualSize)
            if not data:
                return 0.0
            
            entropy = 0.0
            for i in range(256):
                freq = data.count(bytes([i])) / len(data)
                if freq > 0:
                    entropy -= freq * (freq ** 0.5)
            
            return entropy
        except:
            return 0.0
    
    def _detect_section_anomalies(self, section, section_info: Dict) -> List[str]:
        """Detect anomalies in section"""
        anomalies = []
        
        # Check for high entropy
        if section_info['entropy'] > 7.0:
            anomalies.append('High entropy detected')
        
        # Check for executable + writable
        is_executable = 'Executable' in section_info['characteristics']
        is_writable = 'Writable' in section_info['characteristics']
        if is_executable and is_writable:
            anomalies.append('Section is both executable and writable')
        
        # Check for large virtual size
        if section.Misc_VirtualSize > 0x10000000:
            anomalies.append('Abnormally large virtual size')
        
        # Check for zero raw size
        if section.SizeOfRawData == 0 and section.Misc_VirtualSize > 0:
            anomalies.append('Zero raw size with non-zero virtual size')
        
        return anomalies
    
    def _get_resource_type(self, res_type: int) -> str:
        """Get resource type name"""
        types = {
            1: 'RT_CURSOR', 2: 'RT_BITMAP', 3: 'RT_ICON', 4: 'RT_MENU',
            5: 'RT_DIALOG', 6: 'RT_STRING', 7: 'RT_FONTDIR', 8: 'RT_FONT',
            9: 'RT_ACCELERATOR', 10: 'RT_RCDATA', 11: 'RT_MESSAGETABLE',
            12: 'RT_GROUP_CURSOR', 14: 'RT_GROUP_ICON', 16: 'RT_VERSION',
            17: 'RT_DLGINCLUDE', 19: 'RT_PLUGPLAY', 20: 'RT_VXD',
            21: 'RT_ANICURSOR', 22: 'RT_ANIICON', 23: 'RT_HTML', 24: 'RT_MANIFEST',
        }
        return types.get(res_type, f'RT_UNKNOWN ({res_type})')
    
    def _get_language_name(self, lang_id: int) -> str:
        """Get language name from ID"""
        languages = {
            0x0401: 'Arabic', 0x0409: 'English (US)', 0x0809: 'English (UK)',
            0x040c: 'French', 0x0407: 'German', 0x0410: 'Italian', 0x0411: 'Japanese',
            0x0412: 'Korean', 0x0404: 'Traditional Chinese', 0x0804: 'Simplified Chinese',
            0x040a: 'Spanish', 0x0419: 'Russian',
        }
        return languages.get(lang_id, f'Unknown ({lang_id})')
    
    def _is_suspicious_dll(self, dll_name: str) -> bool:
        """Check if DLL import is suspicious"""
        suspicious_dlls = [
            'kernel32.dll', 'advapi32.dll', 'user32.dll', 'gdi32.dll',
            'ntdll.dll', 'ws2_32.dll', 'wininet.dll', 'urlmon.dll',
        ]
        return dll_name.lower() not in suspicious_dlls and not dll_name.lower().startswith('api-')
