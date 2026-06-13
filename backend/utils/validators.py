import os
import hashlib
from werkzeug.utils import secure_filename
from config import Config

def allowed_file(filename):
    """Check if file extension is allowed"""
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in Config.ALLOWED_EXTENSIONS

def secure_upload_filename(filename):
    """Securely process filename for upload"""
    return secure_filename(filename)

def get_file_type(filename):
    """Get the type category of a file"""
    ext = filename.rsplit('.', 1)[1].lower() if '.' in filename else ''
    
    # Windows Executables
    if ext in {'exe', 'dll', 'sys', 'com', 'scr', 'bin'}:
        return 'executable'
    
    # PDFs
    elif ext == 'pdf':
        return 'pdf'
    
    # Office Documents
    elif ext in {'doc', 'docx', 'xls', 'xlsx', 'ppt', 'pptx', 'odt', 'ods', 'odp'}:
        return 'office'
    
    # Archives
    elif ext in {'zip', 'rar', '7z', 'tar', 'gz', 'bz2', 'xz'}:
        return 'archive'
    
    # Scripts
    elif ext in {'bat', 'cmd', 'ps1', 'vbs', 'js', 'jse', 'vbe', 'py', 'pyw', 'sh'}:
        return 'script'
    
    # Images
    elif ext in {'jpg', 'jpeg', 'png', 'gif', 'bmp', 'tiff', 'webp'}:
        return 'image'
    
    # Email
    elif ext in {'eml', 'msg'}:
        return 'email'
    
    return 'unknown'

def calculate_file_hash(filepath):
    """Calculate SHA256 hash of file"""
    hash_obj = hashlib.sha256()
    with open(filepath, 'rb') as f:
        for chunk in iter(lambda: f.read(4096), b''):
            hash_obj.update(chunk)
    return hash_obj.hexdigest()

def get_file_size(filepath):
    """Get file size in bytes"""
    return os.path.getsize(filepath)

def cleanup_file(filepath):
    """Safely delete uploaded file"""
    try:
        if os.path.exists(filepath):
            os.remove(filepath)
        return True
    except Exception as e:
        print(f"Error deleting file {filepath}: {e}")
        return False
