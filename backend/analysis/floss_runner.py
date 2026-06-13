import subprocess
import os
from utils.errors import FLOSSAnalysisError

class FLOSSRunner:
    """Wrapper for FLOSS (FireEye Labs Obfuscated String Solver)"""
    
    @staticmethod
    def run(file_path):
        """Run FLOSS to extract strings"""
        try:
            # Check if floss is installed
            result = subprocess.run(['floss', '--version'], capture_output=True, timeout=5)
            if result.returncode != 0:
                return FLOSSRunner._extract_static_strings(file_path)
            
            # Run FLOSS
            result = subprocess.run(['floss', file_path], 
                                  capture_output=True, 
                                  text=True, 
                                  timeout=60)
            
            if result.returncode == 0:
                strings = result.stdout.split('\n')
                return {
                    'dynamic_strings': strings[:100],
                    'total_strings': len(strings),
                    'source': 'floss'
                }
            else:
                return FLOSSRunner._extract_static_strings(file_path)
        except subprocess.TimeoutExpired:
            raise FLOSSAnalysisError("FLOSS analysis timeout")
        except FileNotFoundError:
            return FLOSSRunner._extract_static_strings(file_path)
        except Exception as e:
            raise FLOSSAnalysisError(f"FLOSS analysis failed: {str(e)}")
    
    @staticmethod
    def _extract_static_strings(file_path):
        """Extract static strings from file using strings command"""
        try:
            result = subprocess.run(['strings', file_path], 
                                  capture_output=True, 
                                  text=True, 
                                  timeout=30)
            
            if result.returncode == 0:
                strings = [s for s in result.stdout.split('\n') if len(s) > 3]
                return {
                    'static_strings': strings[:100],
                    'total_strings': len(strings),
                    'source': 'strings_tool'
                }
            else:
                return {'static_strings': [], 'total_strings': 0, 'source': 'unavailable'}
        except Exception as e:
            raise FLOSSAnalysisError(f"String extraction failed: {str(e)}")
