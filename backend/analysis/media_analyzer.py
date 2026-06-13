import logging
import os
from utils.validators import calculate_file_hash, get_file_size

logger = logging.getLogger(__name__)


class MediaAnalyzer:
    """Image and media file analyzer.
    
    Inspects metadata, embedded payloads, and steganography hints.
    """

    def __init__(self):
        self.logger = logging.getLogger(__name__)

    def analyze(self, file_path):
        result = {
            'file_hash': calculate_file_hash(file_path),
            'file_size': get_file_size(file_path),
            'file_type': 'media',
            'image_format': '',
            'dimensions': '',
            'metadata': {},
            'embedded_content': [],
            'steganography_hints': [],
            'risk_indicators': [],
        }

        ext = os.path.splitext(file_path)[1].lower()

        try:
            # Use Pillow for image analysis
            try:
                from PIL import Image
                from PIL.ExifTags import TAGS
                
                img = Image.open(file_path)
                result['image_format'] = img.format
                result['dimensions'] = f"{img.width}x{img.height}"
                
                # Extract EXIF metadata
                try:
                    exif_data = img._getexif()
                    if exif_data:
                        for tag_id, value in exif_data.items():
                            tag_name = TAGS.get(tag_id, tag_id)
                            result['metadata'][tag_name] = str(value)[:100]  # Limit value length
                except Exception:
                    pass
                
                # Check for suspicious metadata
                if result['metadata']:
                    result['risk_indicators'].append('Contains EXIF metadata')
            
            except ImportError:
                self.logger.warning('Pillow not available for image analysis')
            
            # Check file for embedded content using binwalk-like heuristics
            try:
                with open(file_path, 'rb') as f:
                    data = f.read()
                
                # Look for common file signatures embedded in the image
                signatures = {
                    b'PK\x03\x04': 'ZIP/DOCX embedded',
                    b'\x1f\x8b\x08': 'GZIP embedded',
                    b'%PDF': 'PDF embedded',
                    b'\x89PNG': 'PNG embedded',
                    b'\xff\xd8\xff': 'JPEG embedded',
                }
                
                for sig, desc in signatures.items():
                    count = data.count(sig)
                    if count > 1:  # First signature is the main file
                        result['embedded_content'].append(f'{desc} (x{count})')
                
                # Steganography hints
                if result['file_size'] > 1000000:  # > 1MB
                    result['steganography_hints'].append('Large file size for image')
                
                # Check entropy (basic heuristic)
                entropy = self._calculate_entropy(data[:10000])
                if entropy > 7.5:
                    result['steganography_hints'].append('High entropy region detected')
                
            except Exception as e:
                self.logger.debug(f'Could not scan for embedded content: {e}')
            
            # Overall risk assessment
            if len(result['embedded_content']) > 0:
                result['risk_indicators'].append('Possible embedded files')
            if len(result['steganography_hints']) > 0:
                result['risk_indicators'].append('Steganography hints detected')

        except Exception as e:
            self.logger.warning(f'Media analysis failed: {e}')

        return result

    def _calculate_entropy(self, data):
        """Calculate Shannon entropy of data."""
        from collections import Counter
        import math
        
        if len(data) == 0:
            return 0
        
        counts = Counter(data)
        entropy = 0
        for count in counts.values():
            p = count / len(data)
            entropy -= p * math.log2(p)
        return entropy
