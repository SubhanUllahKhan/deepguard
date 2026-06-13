import logging
import os
from utils.validators import calculate_file_hash, get_file_size

logger = logging.getLogger(__name__)


class AndroidAnalyzer:
    """Android APK analyzer.
    
    Lists permissions, API calls, and embedded URLs.
    """

    def __init__(self):
        self.logger = logging.getLogger(__name__)

    def analyze(self, file_path):
        result = {
            'file_hash': calculate_file_hash(file_path),
            'file_size': get_file_size(file_path),
            'file_type': 'android',
            'package_name': '',
            'permissions': [],
            'api_calls': [],
            'embedded_urls': [],
            'suspicious_permissions': [],
            'risk_indicators': [],
        }

        try:
            # Try androguard for detailed analysis
            try:
                from androguard.misc import AnalyzeAPK
                
                apk, dex, dx = AnalyzeAPK(file_path)
                
                # Get package name
                result['package_name'] = apk.get_package()
                
                # Get permissions
                result['permissions'] = list(apk.get_permissions())
                
                # Dangerous permissions
                dangerous_perms = [
                    'android.permission.CAMERA',
                    'android.permission.RECORD_AUDIO',
                    'android.permission.ACCESS_FINE_LOCATION',
                    'android.permission.READ_CONTACTS',
                    'android.permission.SEND_SMS',
                    'android.permission.INTERNET',
                ]
                
                for perm in result['permissions']:
                    if any(d in perm for d in dangerous_perms):
                        result['suspicious_permissions'].append(perm)
                
                # Extract API calls (basic)
                try:
                    for method in dx.get_methods():
                        api_name = method.get_name()
                        if 'Runtime.exec' in api_name or 'ProcessBuilder' in api_name:
                            result['api_calls'].append(api_name)
                except:
                    pass
                
                if len(result['suspicious_permissions']) > 0:
                    result['risk_indicators'].append(f"Uses {len(result['suspicious_permissions'])} dangerous permissions")
                
                result['risk_indicators'].append(f"Total permissions: {len(result['permissions'])}")
            
            except ImportError:
                self.logger.warning('androguard not available for APK analysis')
                # Fallback: extract as ZIP and search for manifest
                try:
                    import zipfile
                    with zipfile.ZipFile(file_path, 'r') as zf:
                        if 'AndroidManifest.xml' in zf.namelist():
                            manifest_data = zf.read('AndroidManifest.xml')
                            # Look for permission strings
                            perms = []
                            for part in manifest_data.split(b'permission'):
                                if b'android:name="' in part:
                                    try:
                                        start = part.find(b'android:name="') + 14
                                        end = part.find(b'"', start)
                                        perm = part[start:end].decode('utf-8', errors='ignore')
                                        perms.append(perm)
                                    except:
                                        pass
                            result['permissions'] = perms
                except Exception as e:
                    self.logger.debug(f'ZIP fallback failed: {e}')

        except Exception as e:
            self.logger.warning(f'Android analysis failed: {e}')

        return result
