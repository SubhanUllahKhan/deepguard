import lief
from utils.errors import LEIFAnalysisError

class LEIFParser:
    """Wrapper for LIEF binary analysis"""
    
    @staticmethod
    def parse(file_path):
        """Parse binary using LIEF"""
        try:
            binary = lief.parse(file_path)
            
            if binary is None:
                raise LEIFAnalysisError("LIEF could not parse the file")
            
            imports = []
            if hasattr(binary, 'imports'):
                for lib in binary.imports:
                    imports.append({
                        'name': lib.name,
                        'functions': [func.name for func in lib.entries][:20]  # First 20 functions
                    })
            
            exports = []
            if hasattr(binary, 'exported_functions'):
                exports = [{'name': func.name, 'address': hex(func.address)} 
                          for func in binary.exported_functions][:50]
            
            sections = {}
            entropy_data = {}
            if hasattr(binary, 'sections'):
                for section in binary.sections:
                    sections[section.name] = {
                        'size': section.size,
                        'virtual_size': section.virtual_size,
                        'virtual_address': hex(section.virtual_address)
                    }
                    entropy_data[section.name] = section.entropy
            
            return {
                'imports_count': len(imports),
                'imports': imports,
                'exports_count': len(exports),
                'exports': exports,
                'sections': sections,
                'entropy': entropy_data,
                'entrypoint': hex(binary.entrypoint) if hasattr(binary, 'entrypoint') else 'N/A',
                'virtual_size': binary.virtual_size if hasattr(binary, 'virtual_size') else 0
            }
        except lief.exception as e:
            raise LEIFAnalysisError(f"LIEF parsing failed: {str(e)}")
        except Exception as e:
            raise LEIFAnalysisError(f"Unexpected error during LIEF parsing: {str(e)}")
