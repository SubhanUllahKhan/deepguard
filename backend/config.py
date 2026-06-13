import os
from datetime import timedelta

class Config:
    """Base configuration"""
    BASE_DIR = os.path.dirname(os.path.abspath(__file__))
    DB_PATH = os.path.join(BASE_DIR, 'database', 'malware_analysis.db')
    SQLALCHEMY_DATABASE_URI = os.getenv('DATABASE_URL', f'sqlite:///{DB_PATH}')
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    MAX_CONTENT_LENGTH = 100 * 1024 * 1024  # 100MB max file size
    UPLOAD_FOLDER = os.path.join(os.path.dirname(__file__), 'static/uploads')
    QUARANTINE_FOLDER = os.path.join(os.path.dirname(__file__), 'quarantine')
    YARA_RULES_PATH = os.path.join(BASE_DIR, 'yara_rules')
    CAPA_RULES_PATH = os.path.join(BASE_DIR, 'capa_rules')
    
    # Cuckoo Sandbox Configuration
    CUCKOO_API_URL = 'http://192.168.79.136:8090'
    CUCKOO_API_TOKEN = os.environ.get('CUCKOO_API_TOKEN') or ''  # Check if your server needs auth
    MOCK_CUCKOO = os.environ.get('MOCK_CUCKOO', 'False').lower() == 'true'
    
    # Extended file support: executables, documents, archives, scripts, media, android, firmware, memory
    ALLOWED_EXTENSIONS = {
        # Windows Executables & Binaries
        'exe', 'dll', 'sys', 'com', 'scr', 'bin', 'msi', 'driver', 'elf', 'so', 'dylib',
        # Office Documents
        'doc', 'docx', 'xls', 'xlsx', 'ppt', 'pptx', 'odt', 'ods', 'odp',
        # PDFs
        'pdf',
        # Archives
        'zip', 'rar', '7z', 'tar', 'gz', 'bz2', 'xz', 'iso',
        # Scripts
        'bat', 'cmd', 'ps1', 'vbs', 'js', 'jse', 'vbe', 'py', 'pyw', 'sh',
        # Email
        'eml', 'msg',
        # Media/Images
        'png', 'jpg', 'jpeg', 'bmp', 'gif', 'wav', 'mp3',
        # Android
        'apk',
        # Firmware/Binary Blobs
        'bin', 'img', 'rom', 'firmware',
        # Memory Dumps
        'dmp', 'raw', 'dump'
    }
    

class DevelopmentConfig(Config):
    """Development configuration"""
    DEBUG = True
    TESTING = False

class ProductionConfig(Config):
    """Production configuration"""
    DEBUG = False
    TESTING = False

class TestingConfig(Config):
    """Testing configuration"""
    TESTING = True
    SQLALCHEMY_DATABASE_URI = 'sqlite:///:memory:'

config = {
    'development': DevelopmentConfig,
    'production': ProductionConfig,
    'testing': TestingConfig,
    'default': DevelopmentConfig
}
