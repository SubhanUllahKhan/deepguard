import logging
import os
import zipfile
from utils.validators import calculate_file_hash, get_file_size

logger = logging.getLogger(__name__)


class ArchiveAnalyzer:
    """Archive/container analyzer.
    
    Inspects nested files, password protection, file name tricks, etc.
    """

    def __init__(self):
        self.logger = logging.getLogger(__name__)

    def analyze(self, file_path):
        result = {
            'file_hash': calculate_file_hash(file_path),
            'file_size': get_file_size(file_path),
            'file_type': 'archive',
            'files_in_archive': [],
            'total_files': 0,
            'is_password_protected': False,
            'nesting_depth': 0,
            'suspicious_names': [],
            'executable_content': [],
            'risk_indicators': [],
        }

        ext = os.path.splitext(file_path)[1].lower()

        # ZIP analysis (built-in)
        if ext in ['.zip']:
            try:
                with zipfile.ZipFile(file_path, 'r') as zf:
                    # Check if password protected
                    try:
                        zf.testzip()
                    except RuntimeError as e:
                        if 'Bad password' in str(e):
                            result['is_password_protected'] = True
                            result['risk_indicators'].append('Password-protected archive')
                    
                    total_uncompressed = 0
                    total_compressed = 0
                    
                    # List files
                    for info in zf.infolist():
                        total_uncompressed += info.file_size
                        total_compressed += info.compress_size
                        
                        result['files_in_archive'].append({
                            'name': info.filename,
                            'size': info.file_size,
                            'compressed_size': info.compress_size,
                        })
                        
                        # Check for suspicious names
                        suspicious = False
                        if info.filename.lower().endswith(('.exe', '.dll', '.sys', '.scr', '.ps1', '.vbs', '.bat')):
                            result['executable_content'].append(info.filename)
                            suspicious = True
                        
                        # Check for hidden/double extension tricks
                        if info.filename.count('.') > 1:
                            suspicious = True
                        
                        if suspicious:
                            result['suspicious_names'].append(info.filename)
                    
                    # Zip Bomb Check (Ratio check)
                    if total_compressed > 0:
                        ratio = total_uncompressed / total_compressed
                        if ratio > 100:
                            result['risk_indicators'].append(f'High compression ratio ({int(ratio)}:1) - Possible Zip Bomb')
                    
                    result['total_files'] = len(result['files_in_archive'])
                    result['compression_ratio'] = round(total_uncompressed / total_compressed, 2) if total_compressed > 0 else 0
            except Exception as e:
                self.logger.warning(f'ZIP analysis failed: {e}')
        
        # RAR analysis (if rarfile available)
        elif ext in ['.rar']:
            try:
                import rarfile
                with rarfile.RarFile(file_path) as rf:
                    for info in rf.infolist():
                        result['files_in_archive'].append({
                            'name': info.filename,
                            'size': info.file_size,
                        })
                        if info.filename.lower().endswith(('.exe', '.dll', '.sys')):
                            result['executable_content'].append(info.filename)
                    result['total_files'] = len(result['files_in_archive'])
            except ImportError:
                self.logger.warning('rarfile not available for RAR analysis')
            except Exception as e:
                self.logger.warning(f'RAR analysis failed: {e}')
        
        # 7z analysis (if py7zr available)
        elif ext in ['.7z']:
            try:
                import py7zr
                with py7zr.SevenZipFile(file_path, 'r') as z:
                    for name, info in z.list():
                        result['files_in_archive'].append({
                            'name': name,
                            'size': info.uncompressed,
                        })
                        if name.lower().endswith(('.exe', '.dll', '.sys')):
                            result['executable_content'].append(name)
                    result['total_files'] = len(result['files_in_archive'])
            except ImportError:
                self.logger.warning('py7zr not available for 7z analysis')
            except Exception as e:
                self.logger.warning(f'7z analysis failed: {e}')
        
        # TAR/TGZ analysis (built-in tarfile)
        elif ext in ['.tar', '.gz', '.tgz']:
            try:
                import tarfile
                mode = 'r:gz' if ext in ['.gz', '.tgz'] else 'r'
                with tarfile.open(file_path, mode) as tf:
                    for member in tf.getmembers():
                        result['files_in_archive'].append({
                            'name': member.name,
                            'size': member.size,
                        })
                        if member.name.lower().endswith(('.exe', '.dll', '.sys', '.sh')):
                            result['executable_content'].append(member.name)
                    result['total_files'] = len(result['files_in_archive'])
            except Exception as e:
                self.logger.warning(f'TAR analysis failed: {e}')
        
        # Risk assessment
        if result['is_password_protected']:
            result['risk_indicators'].append('Password-protected - may hide malware')
        
        if len(result['executable_content']) > 0:
            result['risk_indicators'].append(f"Contains {len(result['executable_content'])} executables")
        
        if len(result['suspicious_names']) > 0:
            result['risk_indicators'].append(f"Contains {len(result['suspicious_names'])} suspicious filenames")

        return result
