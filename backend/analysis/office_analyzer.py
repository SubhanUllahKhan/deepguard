import logging
import os
from utils.validators import calculate_file_hash, get_file_size

logger = logging.getLogger(__name__)


class OfficeAnalyzer:
    """Microsoft Office document analyzer.
    
    Extracts VBA macros, DDE links, OLE objects, and auto-execution keywords.
    """

    def __init__(self):
        self.logger = logging.getLogger(__name__)

    def analyze(self, file_path):
        result = {
            'file_hash': calculate_file_hash(file_path),
            'file_size': get_file_size(file_path),
            'file_type': 'office',
            'has_macros': False,
            'vba_macros': [],
            'dde_links': [],
            'ole_objects': [],
            'auto_exec_keywords': [],
            'metadata': {},
            'risk_indicators': [],
        }

        ext = os.path.splitext(file_path)[1].lower()

        try:
            # Check for macros using oletools (olevba)
            # Check for macros using oletools (olevba)
            try:
                import oletools.olevba as olevba
                vbaparser = olevba.VBA_Parser(file_path)
                
                if vbaparser.detect_vba_macros():
                    result['has_macros'] = True
                    result['risk_indicators'].append('VBA macros detected')
                    
                    # Extract macro code
                    for (filename, stream_path, vba_filename), macro_code in vbaparser.extract_macros():
                        result['vba_macros'].append({
                            'stream': stream_path,
                            'code_preview': macro_code[:500] if macro_code else ''
                        })
                        
                        # Analyze macro content
                        lower_code = macro_code.lower()
                        if 'autoopen' in lower_code or 'document_open' in lower_code:
                            result['auto_exec_keywords'].append('AutoOpen')
                        if 'shell' in lower_code:
                            result['auto_exec_keywords'].append('Shell')
                            result['risk_indicators'].append('Shell execution in macro')
                        if 'http' in lower_code:
                            result['risk_indicators'].append('Network activity in macro')
                
                # Check for DDE links
                if vbaparser.detect_dde():
                    result['dde_links'].append('DDE link detected')
                    result['risk_indicators'].append('DDE formula detected')
                
                vbaparser.close()
            except ImportError:
                self.logger.warning('oletools not available for detailed Office analysis')
            
            # Check for auto-exec keywords using simple string search
            dangerous_keywords = [
                'AutoOpen', 'AutoClose', 'AutoExec', 'DownloadString',
                'Invoke-WebRequest', 'powershell', 'cmd.exe', 'WScript',
                'CreateObject', 'GetObject', 'Shell.Application'
            ]
            
            try:
                with open(file_path, 'rb') as f:
                    content = f.read(65536)  # Read first 64KB
                    for keyword in dangerous_keywords:
                        if keyword.encode('utf-8', errors='ignore') in content:
                            result['auto_exec_keywords'].append(keyword)
                            result['risk_indicators'].append(f'{keyword} detected')
            except Exception as e:
                self.logger.debug(f'Could not scan for keywords: {e}')
            
            # Extract metadata (if python-docx available)
            if ext in ['.docx', '.pptx', '.xlsx']:
                try:
                    if ext == '.docx':
                        from docx import Document
                        doc = Document(file_path)
                        result['metadata'] = {
                            'title': doc.core_properties.title or 'N/A',
                            'author': doc.core_properties.author or 'N/A',
                            'created': str(doc.core_properties.created) if doc.core_properties.created else 'N/A',
                        }
                    elif ext == '.xlsx':
                        from openpyxl import load_workbook
                        wb = load_workbook(file_path)
                        result['metadata'] = {
                            'sheets': len(wb.sheetnames),
                            'sheet_names': wb.sheetnames[:10]
                        }
                except ImportError:
                    pass
                except Exception as e:
                    self.logger.debug(f'Could not extract Office metadata: {e}')
        
        except Exception as e:
            self.logger.warning(f'Office analysis failed: {e}')

        return result
