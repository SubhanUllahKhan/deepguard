import logging
import os
import re
from utils.validators import calculate_file_hash, get_file_size

logger = logging.getLogger(__name__)


class EmailAnalyzer:
    """Email file analyzer (.eml, .msg).
    
    Extracts attachments, URLs, and header spoofing indicators.
    """

    def __init__(self):
        self.logger = logging.getLogger(__name__)

    def analyze(self, file_path):
        result = {
            'file_hash': calculate_file_hash(file_path),
            'file_size': get_file_size(file_path),
            'file_type': 'email',
            'sender': '',
            'recipient': '',
            'subject': '',
            'attachments': [],
            'urls_in_body': [],
            'spoofing_indicators': [],
            'risk_indicators': [],
        }

        ext = os.path.splitext(file_path)[1].lower()

        try:
            # EML analysis (built-in email module)
            if ext == '.eml':
                try:
                    import email
                    with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                        msg = email.message_from_file(f)
                    
                    result['sender'] = msg.get('From', '')
                    result['recipient'] = msg.get('To', '')
                    result['subject'] = msg.get('Subject', '')
                    
                    # Check for header spoofing
                    if not result['sender']:
                        result['spoofing_indicators'].append('Missing sender')
                    if result['sender'] and '<' in result['sender'] and not result['sender'].endswith('>'):
                        result['spoofing_indicators'].append('Suspicious sender format')
                    
                    # Extract attachments
                    for part in msg.walk():
                        if part.get_content_disposition() == 'attachment':
                            filename = part.get_filename()
                            result['attachments'].append({
                                'name': filename,
                                'mime_type': part.get_content_type(),
                            })
                            # Flag suspicious attachments
                            if filename and any(filename.lower().endswith(ext) 
                                              for ext in ['.exe', '.dll', '.scr', '.zip', '.js', '.vbs']):
                                result['risk_indicators'].append(f'Suspicious attachment: {filename}')
                    
                    # Extract URLs from body
                    body = msg.get_payload()
                    if isinstance(body, str):
                        urls = re.findall(r'https?://[^\s"\'<>]+', body)
                        result['urls_in_body'] = urls[:5]
                
                except Exception as e:
                    self.logger.warning(f'EML analysis failed: {e}')
            
            # MSG analysis (if extract_msg available)
            elif ext == '.msg':
                try:
                    import extract_msg
                    msg = extract_msg.Message(file_path)
                    
                    result['sender'] = msg.sender or ''
                    result['recipient'] = msg.to or ''
                    result['subject'] = msg.subject or ''
                    
                    # Extract attachments
                    for attachment in msg.attachments:
                        result['attachments'].append({
                            'name': attachment.filename,
                            'mime_type': 'unknown',
                        })
                
                except ImportError:
                    self.logger.warning('extract_msg not available for MSG analysis')
                    # Fallback: read as binary and search for indicators
                    with open(file_path, 'rb') as f:
                        content = f.read(65536)
                        # Look for common attachment patterns
                        if b'attachment' in content.lower():
                            result['attachments'].append({'name': 'Unknown', 'mime_type': 'unknown'})
                except Exception as e:
                    self.logger.warning(f'MSG analysis failed: {e}')

        except Exception as e:
            self.logger.warning(f'Email analysis failed: {e}')

        # Overall risk assessment
        if len(result['attachments']) > 0:
            result['risk_indicators'].append(f'Contains {len(result["attachments"])} attachment(s)')
        if len(result['spoofing_indicators']) > 0:
            result['risk_indicators'].append('Header spoofing indicators detected')
        if len(result['urls_in_body']) > 0:
            result['risk_indicators'].append(f'Contains {len(result["urls_in_body"])} URLs')

        return result
