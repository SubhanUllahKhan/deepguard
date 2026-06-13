import subprocess
import json
import os
import platform
from utils.errors import DIEAnalysisError
import logging

logger = logging.getLogger(__name__)

class DIERunner:
    """Wrapper for DIE (Detect It Easy) analysis with fallback mechanisms"""
    
    def __init__(self):
        self.tool_name = 'diec' if platform.system() == 'Linux' else 'diec.exe'
        # Try to find DIE in common locations
        self.tool_path = self._find_die_executable()
        self.available = self.tool_path is not None
    
    def _find_die_executable(self):
        """Try to find DIE executable in common locations"""
        # Check project directory
        project_dir = os.path.dirname(os.path.dirname(__file__))
        common_paths = [
            os.path.join(project_dir, self.tool_name),
            os.path.join(project_dir, 'tools', self.tool_name),
            os.path.join(project_dir, 'bin', self.tool_name),
            self.tool_name  # Check if in PATH
        ]
        
        for path in common_paths:
            if os.path.exists(path) or self._is_in_path(path):
                return path
        
        return None
    
    def _is_in_path(self, tool_name):
        """Check if executable is in system PATH"""
        try:
            result = subprocess.run(
                ['which' if platform.system() != 'Windows' else 'where', tool_name],
                capture_output=True,
                timeout=5
            )
            return result.returncode == 0
        except:
            return False
    
    def run(self, file_path):
        """Run DIE and return results with fallback detection"""
        try:
            if not os.path.exists(file_path):
                raise DIEAnalysisError(f"File not found: {file_path}")
            
            # If DIE is available, use it
            if self.available and self.tool_path:
                try:
                    result = self._run_die(file_path)
                    if result:
                        return result
                except Exception as e:
                    logger.warning(f"DIE execution failed, falling back to alternative detection: {e}")
            
            # Fallback: Basic detection from file signatures
            return self._detect_packer_from_signatures(file_path)
        
        except Exception as e:
            logger.error(f"DIE analysis error: {e}")
            return self._mock_response(str(e))
    
    def _run_die(self, file_path):
        """Execute DIE with JSON output"""
        try:
            # Try with JSON output first
            cmd = [self.tool_path, '-j', file_path]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
            
            if result.returncode == 0 and result.stdout:
                try:
                    die_output = json.loads(result.stdout)
                    return self._parse_die_output(die_output)
                except json.JSONDecodeError:
                    logger.warning(f"Failed to parse DIE JSON output: {result.stdout[:200]}")
            
            # Try without JSON flag as fallback
            cmd = [self.tool_path, file_path]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
            
            if result.returncode == 0 and result.stdout:
                return self._parse_die_text_output(result.stdout)
            
            if result.stderr:
                logger.warning(f"DIE error output: {result.stderr}")
            
            return None
        
        except subprocess.TimeoutExpired:
            raise DIEAnalysisError("DIE analysis timeout (60s)")
        except Exception as e:
            raise DIEAnalysisError(f"Failed to execute DIE: {str(e)}")
    
    def _parse_die_output(self, die_output):
        """Parse DIE JSON output"""
        try:
            # Standard DIE output structure
            if isinstance(die_output, dict):
                parsed = {
                    'status': 'detected',
                    'raw_output': die_output,
                    'detections': []
                }
                
                # Extract filetype
                if 'filetype' in die_output:
                    parsed['filetype'] = die_output['filetype']
                
                # Extract packer information
                if 'packer' in die_output:
                    parsed['packer'] = die_output['packer']
                    parsed['detections'].append({
                        'type': 'packer',
                        'name': die_output['packer'],
                        'confidence': 'high'
                    })
                
                # Extract compiler information
                if 'compiler' in die_output:
                    parsed['compiler'] = die_output['compiler']
                
                # Extract library information
                if 'library' in die_output:
                    parsed['library'] = die_output['library']
                
                # Extract tool information
                if 'tool' in die_output:
                    parsed['tool'] = die_output['tool']
                
                # Extract signatures
                if 'signatures' in die_output and isinstance(die_output['signatures'], list):
                    for sig in die_output['signatures']:
                        parsed['detections'].append({
                            'type': 'signature',
                            'name': sig.get('name', 'Unknown'),
                            'confidence': sig.get('confidence', 'medium')
                        })
                
                return parsed
            
            return die_output if die_output else None
        
        except Exception as e:
            logger.warning(f"Error parsing DIE output: {e}")
            return None
    
    def _parse_die_text_output(self, text_output):
        """Parse DIE text-based output"""
        try:
            parsed = {
                'status': 'detected',
                'raw_output': text_output,
                'detections': []
            }
            
            lines = text_output.split('\n')
            for line in lines:
                line = line.strip()
                if not line:
                    continue
                
                # Look for packer patterns
                if 'packer:' in line.lower():
                    parts = line.split(':', 1)
                    if len(parts) > 1:
                        parsed['packer'] = parts[1].strip()
                        parsed['detections'].append({
                            'type': 'packer',
                            'name': parts[1].strip(),
                            'confidence': 'high'
                        })
                
                # Look for compiler patterns
                elif 'compiler:' in line.lower():
                    parts = line.split(':', 1)
                    if len(parts) > 1:
                        parsed['compiler'] = parts[1].strip()
                
                # Look for other signatures
                elif any(sig in line.lower() for sig in ['detected', 'found', 'signature']):
                    parsed['detections'].append({
                        'type': 'signature',
                        'name': line,
                        'confidence': 'medium'
                    })
            
            return parsed if parsed.get('detections') else None
        
        except Exception as e:
            logger.warning(f"Error parsing DIE text output: {e}")
            return None
    
    def _detect_packer_from_signatures(self, file_path):
        """Fallback: Detect packer from file signatures and structure"""
        try:
            with open(file_path, 'rb') as f:
                file_data = f.read(4096)  # Read first 4KB
            
            result = {
                'status': 'analyzed',
                'method': 'signature_fallback',
                'detections': []
            }
            
            # UPX signature
            if b'UPX!' in file_data:
                result['packer'] = 'UPX'
                result['detections'].append({
                    'type': 'packer',
                    'name': 'UPX',
                    'confidence': 'high',
                    'method': 'signature'
                })
            
            # Themida signature
            if b'Themida' in file_data or b'THEMIDA' in file_data:
                result['packer'] = 'Themida'
                result['detections'].append({
                    'type': 'packer',
                    'name': 'Themida',
                    'confidence': 'high',
                    'method': 'signature'
                })
            
            # ASPack signature
            if b'ASPack' in file_data:
                result['packer'] = 'ASPack'
                result['detections'].append({
                    'type': 'packer',
                    'name': 'ASPack',
                    'confidence': 'high',
                    'method': 'signature'
                })
            
            # FSG signature
            if b'FSG' in file_data and b'\x00' in file_data:
                result['packer'] = 'FSG'
                result['detections'].append({
                    'type': 'packer',
                    'name': 'FSG',
                    'confidence': 'medium',
                    'method': 'signature'
                })
            
            # PECompact signature
            if b'PECompact' in file_data or b'PEPack' in file_data:
                result['packer'] = 'PECompact/PEPack'
                result['detections'].append({
                    'type': 'packer',
                    'name': 'PECompact/PEPack',
                    'confidence': 'high',
                    'method': 'signature'
                })
            
            return result if result.get('detections') else result
        
        except Exception as e:
            logger.warning(f"Fallback signature detection failed: {e}")
            return None
    
    @staticmethod
    def _mock_response(reason):
        """Return mock response when tool unavailable"""
        return {
            'status': 'unavailable',
            'reason': reason,
            'packer': 'Unknown',
            'compiler': 'Unknown',
            'detections': []
        }

