"""
Enhanced error handling, logging, and validation module
Provides robust utilities for the malware analysis system
"""

import logging
import json
import os
from functools import wraps
from typing import Any, Callable, Dict, Optional, List
from pathlib import Path


class EnhancedLogger:
    """Enhanced logging with categorization and monitoring"""
    
    def __init__(self, name: str):
        self.logger = logging.getLogger(name)
        self.analysis_events = []
    
    def log_analysis_start(self, filename: str, file_hash: str):
        """Log the start of analysis"""
        event = {
            'event': 'ANALYSIS_START',
            'filename': filename,
            'file_hash': file_hash,
            'timestamp': str(__import__('datetime').datetime.now())
        }
        self.analysis_events.append(event)
        self.logger.info(f"Analysis started: {filename} ({file_hash[:8]}...)")
    
    def log_analysis_complete(self, filename: str, risk_score: float, status: str):
        """Log completion of analysis"""
        event = {
            'event': 'ANALYSIS_COMPLETE',
            'filename': filename,
            'risk_score': risk_score,
            'status': status,
            'timestamp': str(__import__('datetime').datetime.now())
        }
        self.analysis_events.append(event)
        self.logger.info(f"Analysis complete: {filename} - Risk: {risk_score} - Status: {status}")
    
    def log_capa_analysis(self, capabilities_count: int, risk_level: str):
        """Log CAPA analysis results"""
        event = {
            'event': 'CAPA_ANALYSIS',
            'capabilities': capabilities_count,
            'risk_level': risk_level,
            'timestamp': str(__import__('datetime').datetime.now())
        }
        self.analysis_events.append(event)
        self.logger.info(f"CAPA Analysis: {capabilities_count} capabilities detected - Risk: {risk_level}")
    
    def log_error(self, error_type: str, error_message: str, component: str):
        """Log errors with context"""
        event = {
            'event': 'ERROR',
            'type': error_type,
            'component': component,
            'message': error_message,
            'timestamp': str(__import__('datetime').datetime.now())
        }
        self.analysis_events.append(event)
        self.logger.error(f"[{component}] {error_type}: {error_message}")
    
    def get_summary(self) -> Dict:
        """Get summary of analysis events"""
        return {
            'total_analyses': len([e for e in self.analysis_events if e.get('event') == 'ANALYSIS_COMPLETE']),
            'errors': len([e for e in self.analysis_events if e.get('event') == 'ERROR']),
            'recent_events': self.analysis_events[-10:]  # Last 10 events
        }


class InputValidator:
    """Enhanced input validation for security and robustness"""
    
    SUSPICIOUS_PATTERNS = {
        'path_traversal': ['../', '..\\', '~/', 'etc/'],
        'script_injection': ['<script', '<?php', 'javascript:', 'onclick'],
        'sql_injection': ["'OR'", "UNION", "DROP", "DELETE", "INSERT"],
        'command_injection': [';', '|', '&', '`', '$(', '`', '\n', '\r']
    }
    
    MAX_FILE_SIZE = 50 * 1024 * 1024  # 50MB
    ALLOWED_EXTENSIONS = {'.exe', '.dll', '.sys', '.com', '.scr', '.bin'}
    
    @classmethod
    def validate_filename(cls, filename: str) -> tuple[bool, str]:
        """
        Validate filename for security threats
        
        Returns:
            Tuple of (is_valid, error_message)
        """
        if not filename:
            return False, "Filename is empty"
        
        if len(filename) > 255:
            return False, "Filename too long (max 255 characters)"
        
        # Check for path traversal
        if any(pattern in filename.lower() for pattern in cls.SUSPICIOUS_PATTERNS['path_traversal']):
            return False, "Path traversal detected in filename"
        
        # Check file extension
        _, ext = os.path.splitext(filename)
        if ext.lower() not in cls.ALLOWED_EXTENSIONS:
            return False, f"File extension '{ext}' not allowed"
        
        return True, ""
    
    @classmethod
    def validate_file_size(cls, file_size: int) -> tuple[bool, str]:
        """Validate file size"""
        if file_size <= 0:
            return False, "File size must be greater than 0"
        
        if file_size > cls.MAX_FILE_SIZE:
            return False, f"File size exceeds maximum ({cls.MAX_FILE_SIZE} bytes)"
        
        return True, ""
    
    @classmethod
    def validate_hash(cls, file_hash: str) -> tuple[bool, str]:
        """Validate file hash format"""
        if not file_hash:
            return False, "Hash is empty"
        
        if len(file_hash) not in [32, 40, 64]:  # MD5, SHA1, SHA256
            return False, f"Invalid hash length: {len(file_hash)}"
        
        if not all(c in '0123456789abcdefABCDEF' for c in file_hash):
            return False, "Hash contains invalid characters"
        
        return True, ""
    
    @classmethod
    def sanitize_json_data(cls, data: Dict) -> Dict:
        """Sanitize JSON data for safety"""
        if not isinstance(data, dict):
            return {}
        
        sanitized = {}
        for key, value in data.items():
            # Validate key
            if any(pattern in str(key) for pattern in cls.SUSPICIOUS_PATTERNS['script_injection']):
                continue
            
            # Recursively sanitize values
            if isinstance(value, dict):
                sanitized[key] = cls.sanitize_json_data(value)
            elif isinstance(value, list):
                sanitized[key] = [cls.sanitize_json_data(v) if isinstance(v, dict) else v for v in value]
            elif isinstance(value, str):
                # Escape dangerous characters
                value = value.replace('<', '&lt;').replace('>', '&gt;')
                sanitized[key] = value
            else:
                sanitized[key] = value
        
        return sanitized


class AnalysisCache:
    """Simple caching mechanism for analysis results"""
    
    def __init__(self, cache_dir: str = None):
        self.cache_dir = cache_dir or os.path.join(os.path.dirname(__file__), 'cache')
        os.makedirs(self.cache_dir, exist_ok=True)
        self.memory_cache = {}
    
    def get_cache_key(self, file_hash: str) -> str:
        """Generate cache key from file hash"""
        return os.path.join(self.cache_dir, f"{file_hash}.json")
    
    def get(self, file_hash: str) -> Optional[Dict]:
        """Get cached analysis result"""
        try:
            # Check memory cache first
            if file_hash in self.memory_cache:
                return self.memory_cache[file_hash]
            
            # Check disk cache
            cache_file = self.get_cache_key(file_hash)
            if os.path.exists(cache_file):
                with open(cache_file, 'r') as f:
                    data = json.load(f)
                    self.memory_cache[file_hash] = data
                    return data
        
        except Exception as e:
            logging.warning(f"Cache retrieval failed: {e}")
        
        return None
    
    def set(self, file_hash: str, data: Dict) -> bool:
        """Cache analysis result"""
        try:
            # Store in memory cache
            self.memory_cache[file_hash] = data
            
            # Store on disk
            cache_file = self.get_cache_key(file_hash)
            with open(cache_file, 'w') as f:
                json.dump(data, f, indent=2, default=str)
            
            return True
        
        except Exception as e:
            logging.warning(f"Cache storage failed: {e}")
            return False
    
    def clear_old_cache(self, days: int = 7):
        """Remove cache files older than specified days"""
        import time
        cutoff_time = time.time() - (days * 24 * 60 * 60)
        
        try:
            for filename in os.listdir(self.cache_dir):
                file_path = os.path.join(self.cache_dir, filename)
                if os.path.isfile(file_path):
                    if os.path.getmtime(file_path) < cutoff_time:
                        os.remove(file_path)
        
        except Exception as e:
            logging.warning(f"Cache cleanup failed: {e}")


class AnalysisMetrics:
    """Metrics collection for system monitoring"""
    
    def __init__(self):
        self.metrics = {
            'total_analyses': 0,
            'successful': 0,
            'failed': 0,
            'avg_analysis_time': 0,
            'avg_risk_score': 0,
            'high_risk_count': 0,
            'capa_enabled': False,
            'last_updated': str(__import__('datetime').datetime.now())
        }
    
    def record_analysis(self, success: bool, risk_score: float, analysis_time: float, capa_used: bool = False):
        """Record analysis metrics"""
        self.metrics['total_analyses'] += 1
        
        if success:
            self.metrics['successful'] += 1
        else:
            self.metrics['failed'] += 1
        
        # Update average risk score
        current_avg = self.metrics['avg_risk_score']
        self.metrics['avg_risk_score'] = (
            (current_avg * (self.metrics['successful'] - 1) + risk_score) / 
            self.metrics['successful']
        ) if self.metrics['successful'] > 0 else 0
        
        # Count high risk
        if risk_score >= 7.0:
            self.metrics['high_risk_count'] += 1
        
        # Update average analysis time
        self.metrics['avg_analysis_time'] = (
            (self.metrics['avg_analysis_time'] * (self.metrics['total_analyses'] - 1) + analysis_time) / 
            self.metrics['total_analyses']
        )
        
        self.metrics['capa_enabled'] = capa_used
        self.metrics['last_updated'] = str(__import__('datetime').datetime.now())
    
    def get_metrics(self) -> Dict:
        """Get current metrics"""
        return self.metrics.copy()


def safe_analysis(func: Callable) -> Callable:
    """Decorator for safe analysis execution with error handling"""
    @wraps(func)
    def wrapper(*args, **kwargs) -> Dict[str, Any]:
        try:
            result = func(*args, **kwargs)
            return {
                'success': True,
                'data': result,
                'error': None
            }
        except ValueError as e:
            logging.error(f"Validation error in {func.__name__}: {e}")
            return {
                'success': False,
                'data': None,
                'error': f"Validation error: {str(e)}"
            }
        except Exception as e:
            logging.error(f"Unexpected error in {func.__name__}: {e}")
            return {
                'success': False,
                'data': None,
                'error': f"Analysis failed: {str(e)}"
            }
    
    return wrapper


def validate_analysis_request(func: Callable) -> Callable:
    """Decorator for validating analysis requests"""
    @wraps(func)
    def wrapper(*args, **kwargs):
        try:
            # Extract filename and file_size from kwargs or request
            filename = kwargs.get('filename', '')
            file_size = kwargs.get('file_size', 0)
            
            # Validate filename
            is_valid, error = InputValidator.validate_filename(filename)
            if not is_valid:
                return {'error': error}, 400
            
            # Validate file size
            is_valid, error = InputValidator.validate_file_size(file_size)
            if not is_valid:
                return {'error': error}, 400
            
            return func(*args, **kwargs)
        
        except Exception as e:
            return {'error': f"Request validation failed: {str(e)}"}, 400
    
    return wrapper
