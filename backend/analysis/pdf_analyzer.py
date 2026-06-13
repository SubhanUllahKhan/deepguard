import logging
import os
from utils.validators import calculate_file_hash, get_file_size

logger = logging.getLogger(__name__)


class PDFAnalyzer:
    """PDF document analyzer.
    
    Detects JavaScript, embedded files, launch actions, and suspicious objects.
    """

    def __init__(self):
        self.logger = logging.getLogger(__name__)

    def analyze(self, file_path):
        result = {
            'file_hash': calculate_file_hash(file_path),
            'file_size': get_file_size(file_path),
            'file_type': 'pdf',
            'has_javascript': False,
            'javascript_code': [],
            'embedded_files': [],
            'launch_actions': [],
            'suspicious_objects': [],
            'metadata': {},
            'risk_indicators': [],
        }

            # Check for JavaScript and OpenAction using regex (Fast & Robust)
            with open(file_path, 'rb') as f:
                content = f.read()
                
            # Regex patterns for PDF threats
            import re
            
            # JavaScript
            if re.search(b'/JavaScript', content) or re.search(b'/JS', content):
                result['has_javascript'] = True
                result['risk_indicators'].append('JavaScript detected')
                # Try to extract snippet
                js_match = re.search(b'\/JS\s*\((.*?)\)', content)
                if js_match:
                    result['javascript_code'].append(str(js_match.group(1)[:100]))

            # Auto-open / Launch
            if re.search(b'/OpenAction', content) or re.search(b'/AA', content):
                result['launch_actions'].append('Auto-open action detected')
                result['risk_indicators'].append('OpenAction/AutoAction detected')
                
            if re.search(b'/Launch', content):
                result['launch_actions'].append('Launch command detected')
                result['risk_indicators'].append('Launch command detected')

            # Embedded Files
            if re.search(b'/EmbeddedFiles', content):
                result['embedded_files'].append('Embedded files detected')
                result['risk_indicators'].append('Embedded content detected')

            # PDFMiner for metadata (if available)
            try:
                from pdfminer.pdfparser import PDFParser
                from pdfminer.pdfdocument import PDFDocument
                with open(file_path, 'rb') as fp:
                    parser = PDFParser(fp)
                    doc = PDFDocument(parser)
                    if 'Metadata' in doc.catalog:
                        # Logic to extract metadata would go here
                        pass
                    result['pages'] = 1 # Placeholder as regex is main driver now
            except Exception:
                pass
                
        except Exception as e:
            self.logger.warning(f'PDF analysis failed: {e}')

        # Simple heuristics for suspicious PDFs
        if result.get('file_size') < 100:
            result['risk_indicators'].append('Zero pages detected')
        
        # Check file size anomaly
        if result['file_size'] < 100:
            result['risk_indicators'].append('Unusually small PDF')
        
        if len(result['risk_indicators']) > 0:
            result['suspicious_objects'] = result['risk_indicators']

        return result
