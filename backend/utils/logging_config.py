"""
Comprehensive logging and audit system
"""
import logging
import os
from logging.handlers import RotatingFileHandler
from datetime import datetime

def setup_logging(app):
    """Setup comprehensive logging for the application"""
    
    # Create logs directory
    logs_dir = os.path.join(os.path.dirname(app.instance_path), 'logs')
    os.makedirs(logs_dir, exist_ok=True)
    
    # Remove default handlers
    app.logger.handlers = []
    
    # Create formatters
    file_formatter = logging.Formatter(
        '[%(asctime)s] %(levelname)s in %(module)s: %(message)s',
        datefmt='%Y-%m-%d %H:%M:%S'
    )
    
    console_formatter = logging.Formatter(
        '%(asctime)s - %(name)s - %(levelname)s - %(message)s'
    )
    
    # File handler for all logs
    file_handler = RotatingFileHandler(
        os.path.join(logs_dir, 'app.log'),
        maxBytes=10485760,  # 10MB
        backupCount=10
    )
    file_handler.setFormatter(file_formatter)
    file_handler.setLevel(logging.DEBUG)
    
    # File handler for analysis logs
    analysis_handler = RotatingFileHandler(
        os.path.join(logs_dir, 'analysis.log'),
        maxBytes=10485760,  # 10MB
        backupCount=10
    )
    analysis_handler.setFormatter(file_formatter)
    analysis_handler.setLevel(logging.INFO)
    
    # File handler for errors
    error_handler = RotatingFileHandler(
        os.path.join(logs_dir, 'errors.log'),
        maxBytes=10485760,  # 10MB
        backupCount=10
    )
    error_handler.setFormatter(file_formatter)
    error_handler.setLevel(logging.ERROR)
    
    # Console handler
    console_handler = logging.StreamHandler()
    console_handler.setFormatter(console_formatter)
    console_handler.setLevel(logging.INFO)
    
    # Add handlers to app logger
    app.logger.addHandler(file_handler)
    app.logger.addHandler(console_handler)
    app.logger.addHandler(error_handler)
    app.logger.setLevel(logging.DEBUG)
    
    return app.logger


class AnalysisLogger:
    """Logger for analysis-specific events"""
    
    def __init__(self):
        self.logger = logging.getLogger('analysis')
        handler = logging.FileHandler(os.path.join('logs', 'analysis.log'), mode='a')
        formatter = logging.Formatter('%(asctime)s - %(levelname)s - %(message)s')
        handler.setFormatter(formatter)
        self.logger.addHandler(handler)
    
    def log_file_upload(self, filename: str, file_size: int, file_hash: str):
        """Log file upload event"""
        self.logger.info(f"File uploaded: {filename} (Size: {file_size} bytes, Hash: {file_hash})")
    
    def log_analysis_start(self, file_hash: str):
        """Log analysis start"""
        self.logger.info(f"Analysis started for file: {file_hash}")
    
    def log_analysis_complete(self, file_hash: str, risk_score: float, duration: float):
        """Log analysis completion"""
        self.logger.info(
            f"Analysis completed for file: {file_hash} "
            f"(Risk Score: {risk_score}, Duration: {duration:.2f}s)"
        )
    
    def log_analysis_error(self, file_hash: str, error: str):
        """Log analysis error"""
        self.logger.error(f"Analysis failed for file: {file_hash}. Error: {error}")
    
    def log_malware_detected(self, file_hash: str, filename: str, risk_score: float):
        """Log malware detection"""
        self.logger.warning(
            f"⚠️ MALWARE DETECTED: {filename} "
            f"(Hash: {file_hash}, Risk Score: {risk_score})"
        )
    
    def log_security_event(self, event_type: str, details: str):
        """Log security-related events"""
        self.logger.warning(f"SECURITY EVENT [{event_type}]: {details}")
