from flask_sqlalchemy import SQLAlchemy
from flask_login import UserMixin
from datetime import datetime
import json
from werkzeug.security import generate_password_hash, check_password_hash

db = SQLAlchemy()

class User(UserMixin, db.Model):
    """Database model for user authentication"""
    __tablename__ = 'users'

    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False, index=True)
    email = db.Column(db.String(120), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(255), nullable=False)
    first_name = db.Column(db.String(80))
    last_name = db.Column(db.String(80))
    is_active = db.Column(db.Boolean, default=True)
    is_admin = db.Column(db.Boolean, default=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow, index=True)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    last_login = db.Column(db.DateTime)
    
    # Relationship with analysis results
    analyses = db.relationship('AnalysisResult', backref='user', lazy=True, foreign_keys='AnalysisResult.user_id')

    def set_password(self, password: str) -> None:
        """Hash and set password securely"""
        self.password_hash = generate_password_hash(password, method='pbkdf2:sha256')

    def check_password(self, password: str) -> bool:
        """Verify password against hash"""
        return check_password_hash(self.password_hash, password)

    def to_dict(self):
        """Convert model to dictionary"""
        return {
            'id': self.id,
            'username': self.username,
            'email': self.email,
            'first_name': self.first_name,
            'last_name': self.last_name,
            'is_active': self.is_active,
            'is_admin': self.is_admin,
            'created_at': self.created_at.isoformat(),
            'last_login': self.last_login.isoformat() if self.last_login else None
        }


class UserSession(db.Model):
    """Database model for tracking user sessions"""
    __tablename__ = 'user_sessions'

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False, index=True)
    session_token = db.Column(db.String(255), unique=True, nullable=False, index=True)
    ip_address = db.Column(db.String(45))  # IPv6 compatible
    user_agent = db.Column(db.Text)
    created_at = db.Column(db.DateTime, default=datetime.utcnow, index=True)
    expires_at = db.Column(db.DateTime, nullable=False, index=True)
    is_active = db.Column(db.Boolean, default=True)

    user = db.relationship('User', backref='sessions')

    user = db.relationship('User', backref='sessions')

class QuarantinedFile(db.Model):
    """Database model for tracking quarantined files"""
    __tablename__ = 'quarantined_files'

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=True) # Who quarantined it or uploaded it
    original_filename = db.Column(db.String(255), nullable=False)
    file_hash = db.Column(db.String(64), nullable=False, index=True)
    storage_filename = db.Column(db.String(255), nullable=False) # UUID based filename in quarantine dir
    reason = db.Column(db.String(255)) # e.g. "Malware Result: 95/100"
    file_size = db.Column(db.Integer)
    quarantined_at = db.Column(db.DateTime, default=datetime.utcnow)
    
    # Relationship
    user = db.relationship('User', backref='quarantined_files')

    def to_dict(self):
        return {
            'id': self.id,
            'filename': self.original_filename,
            'hash': self.file_hash,
            'reason': self.reason,
            'size': self.file_size,
            'quarantined_at': self.quarantined_at.isoformat(),
            'quarantined_by': self.user.username if self.user else 'System'
        }

class AnalysisResult(db.Model):
    """Database model for storing malware analysis results"""
    __tablename__ = 'analysis_results'

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=True, index=True)
    filename = db.Column(db.String(255), nullable=False, index=True)
    file_hash = db.Column(db.String(64), nullable=False, index=True)
    file_size = db.Column(db.Integer, nullable=False)
    
    # Analysis Results (JSON stored)
    packer_info = db.Column(db.Text, default='{}')
    pe_metadata = db.Column(db.Text, default='{}')
    lief_data = db.Column(db.Text, default='{}')
    strings = db.Column(db.Text, default='')
    yara_hits = db.Column(db.Text, default='[]')
    full_analysis = db.Column(db.Text, default='{}')
    
    # Advanced Detection Results
    advanced_detections = db.Column(db.Text, default='{}')
    behavioral_analysis = db.Column(db.Text, default='{}')
    entropy_data = db.Column(db.Text, default='{}')
    
    # IOC Analysis (NEW)
    ioc_analysis = db.Column(db.Text, default='{}')
    
    # ATT&CK Framework Mapping (NEW)
    attack_techniques = db.Column(db.Text, default='{}')
    
    # Resource Analysis (NEW)
    resource_analysis = db.Column(db.Text, default='{}')
    
    # Evasion Detection (NEW)
    evasion_analysis = db.Column(db.Text, default='{}')
    
    # CAPA Analysis (NEW - Behavior-based detection)
    capa_analysis = db.Column(db.Text, default='{}')
    
    # Report Data
    threat_report = db.Column(db.Text, default='{}')
    
    # Metadata
    risk_score = db.Column(db.Float, default=0.0, index=True)
    risk_level = db.Column(db.String(20), default='MINIMAL')  # CRITICAL, HIGH, MEDIUM, LOW, MINIMAL
    analysis_status = db.Column(db.String(20), default='pending', index=True)  # pending, success, failed
    error_message = db.Column(db.Text)
    created_at = db.Column(db.DateTime, default=datetime.utcnow, index=True)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    analysis_duration_seconds = db.Column(db.Float)

    def to_dict(self):
        """Convert model to dictionary"""
        return {
            'id': self.id,
            'filename': self.filename,
            'file_hash': self.file_hash,
            'file_size': self.file_size,
            'risk_score': self.risk_score,
            'risk_level': self.risk_level,
            'analysis_status': self.analysis_status,
            'analysis_duration_seconds': self.analysis_duration_seconds,
            'created_at': self.created_at.isoformat(),
            'updated_at': self.updated_at.isoformat()
        }

    def to_dict_full(self):
        """Convert model to full dictionary with analysis data"""
        try:
            return {
                **self.to_dict(),
                'packer_info': json.loads(self.packer_info),
                'pe_metadata': json.loads(self.pe_metadata),
                'lief_data': json.loads(self.lief_data),
                'strings': self.strings.split('\n')[:100] if self.strings else [],
                'yara_hits': json.loads(self.yara_hits),
                'advanced_detections': json.loads(self.advanced_detections),
                'ioc_analysis': json.loads(self.ioc_analysis),
                'attack_techniques': json.loads(self.attack_techniques),
                'resource_analysis': json.loads(self.resource_analysis),
                'evasion_analysis': json.loads(self.evasion_analysis),
                'capa_analysis': json.loads(self.capa_analysis),
                'threat_report': json.loads(self.threat_report),
                'error_message': self.error_message
            }
        except json.JSONDecodeError:
            return self.to_dict()

class AnalysisLog(db.Model):
    """Database model for logging analysis activities"""
    __tablename__ = 'analysis_logs'

    id = db.Column(db.Integer, primary_key=True)
    analysis_id = db.Column(db.Integer, db.ForeignKey('analysis_results.id'), nullable=False)
    action = db.Column(db.String(50), nullable=False)
    details = db.Column(db.Text)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    analysis = db.relationship('AnalysisResult', backref='logs')
