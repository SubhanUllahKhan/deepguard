import pefile
from utils.errors import PEFileAnalysisError

class PEFileParser:
    """Wrapper for pefile analysis"""
    
    @staticmethod
    def parse(file_path):
        """Parse PE file"""
        try:
            pe = pefile.PE(file_path, fast_load=False)
            
            result = {
                'machine': hex(pe.FILE_HEADER.Machine),
                'machine_type': PEFileParser._get_machine_type(pe.FILE_HEADER.Machine),
                'number_of_sections': pe.FILE_HEADER.NumberOfSections,
                'timestamp': pe.FILE_HEADER.TimeDateStamp,
                'characteristics': hex(pe.FILE_HEADER.Characteristics),
                'is_dll': bool(pe.FILE_HEADER.Characteristics & 0x2000),
                'is_executable': bool(pe.FILE_HEADER.Characteristics & 0x0002),
            }
            
            if hasattr(pe, 'OPTIONAL_HEADER'):
                result['subsystem'] = hex(pe.OPTIONAL_HEADER.Subsystem)
                result['magic'] = hex(pe.OPTIONAL_HEADER.Magic)
                result['checksum'] = hex(pe.OPTIONAL_HEADER.CheckSum)
            
            # Extract imported DLLs
            imports = {}
            if hasattr(pe, 'DIRECTORY_ENTRY_IMPORT'):
                for entry in pe.DIRECTORY_ENTRY_IMPORT:
                    dll_name = entry.dll.decode('utf-8', errors='ignore')
                    imports[dll_name] = [imp.name.decode('utf-8', errors='ignore') 
                                        for imp in entry.imports][:20]
            result['imports'] = imports
            
            return result
        except pefile.PEFormatError as e:
            raise PEFileAnalysisError(f"Invalid PE format: {str(e)}")
        except Exception as e:
            raise PEFileAnalysisError(f"PE parsing failed: {str(e)}")
    
    @staticmethod
    def _get_machine_type(machine_code):
        """Get machine type name"""
        machine_types = {
            0x14c: 'i386',
            0x8664: 'AMD64',
            0xaa64: 'ARM64',
            0x1c0: 'ARM'
        }
        return machine_types.get(machine_code, 'Unknown')


# Backwards-compatible alias: some modules expect `PEParser`
PEParser = PEFileParser
