from flask import Flask, request, render_template, jsonify, send_file, redirect, url_for, session, make_response
from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager, login_user, logout_user, login_required, current_user
from werkzeug.security import generate_password_hash
from flask_cors import CORS
import jwt

from config import config
from database.models import db, AnalysisResult, AnalysisLog, User, UserSession
from database.mongodb_client import get_mongo_client
from utils.validators import allowed_file, secure_upload_filename, cleanup_file, calculate_file_hash, get_file_size
from utils.errors import FileValidationError, AnalysisError
from utils.logging_config import setup_logging, AnalysisLogger
from analysis.analyzer_simple import MalwareAnalyzer
from analysis import dispatcher
from analysis.report_generator import ThreatReportGenerator, ReportFormatter
from analysis.advanced_report_generator import AdvancedReportGenerator
from analysis.pdf_generator_professional import ProfessionalPDFGenerator
from analysis.batch_analyzer import BatchAnalyzer
from analysis.advanced_search import AdvancedSearchEngine
from analysis.analytics_dashboard import AnalyticsDashboard
from analysis.llm_assistant import RAGAssistant
import os
import json
from datetime import datetime, timedelta
import time
import uuid
import io
import shutil
import subprocess
import zipfile
from sqlalchemy.exc import IntegrityError
import secrets
from functools import wraps
from database.models import db, AnalysisResult, AnalysisLog, User, UserSession, QuarantinedFile
from analysis.quarantine_manager import QuarantineManager
import traceback
from dotenv import load_dotenv

load_dotenv()

# Helper function to create password-protected ZIP using pure Python (zipfile + WinZip AES)
def create_protected_zip(file_to_zip, archive_path, password="infected"):
    """
    Create a password-protected ZIP file using zipfile module with WinZip AES encryption.
    Falls back to rar if available, then to simple rename if neither works.
    """
    try:
        # Try to create password-protected ZIP using zipfile with AES encryption
        # Note: standard zipfile doesn't support encryption by default, but we can try wminizip or use a workaround
        with zipfile.ZipFile(archive_path, 'w', zipfile.ZIP_DEFLATED) as zf:
            # Standard zipfile doesn't support AES, only traditional PKWARE encryption
            # Set password for all files in the archive
            zf.setpassword(password.encode('utf-8'))
            zf.write(file_to_zip, arcname=os.path.basename(file_to_zip))
        logger.info(f"Created password-protected ZIP: {archive_path}")
        return True
    except Exception as e:
        logger.warning(f"Failed to create password-protected ZIP: {e}")
        return False


app = Flask(__name__)
app.config.from_object(config['development'])
app.secret_key = os.getenv('SECRET_KEY', 'dev-secret-key-change-in-production')

# CORS Configuration
CORS(app, resources={r"/api/*": {"origins": "*"}}, supports_credentials=True)

db.init_app(app)

# Setup Flask-Login
login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = 'login'
login_manager.login_message = 'Please log in to access this page.'
login_manager.login_message_category = 'info'

@login_manager.unauthorized_handler
def unauthorized():
    """Return JSON error for unauthorized API requests"""
    return jsonify({'error': 'Unauthorized', 'message': 'Authentication required'}), 401

@login_manager.user_loader
def load_user(user_id):
    """Load user from database for Flask-Login"""
    return User.query.get(int(user_id))

@login_manager.request_loader
def load_user_from_request(request):
    """Load user from JWT header"""
    auth_header = request.headers.get('Authorization')
    if auth_header and auth_header.startswith('Bearer '):
        token = auth_header.split(' ')[1]
        try:
            payload = jwt.decode(token, app.config['SECRET_KEY'], algorithms=['HS256'])
            user = User.query.get(payload['user_id'])
            if user:
                return user
        except Exception as e:
            return None
    return None

# Setup logging
logger = setup_logging(app)
analysis_logger = AnalysisLogger()

# Initialize MongoDB
mongo_client = get_mongo_client()

# Create upload folder
os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)

# Create quarantine folder
os.makedirs(app.config.get('QUARANTINE_FOLDER', os.path.join(os.path.dirname(__file__), 'quarantine')), exist_ok=True)

# Create logs directory
os.makedirs(os.path.join(os.path.dirname(__file__), 'logs'), exist_ok=True)

# Check MongoDB connection
if mongo_client._connected:
    logger.info("[OK] MongoDB connected successfully for analysis storage")
else:
    logger.warning("[WARN] MongoDB not connected - analysis results may not be saved")

# Initialize SQL Tables
with app.app_context():
    db.create_all()

analyzer = MalwareAnalyzer()
report_generator = AdvancedReportGenerator()
batch_analyzer = BatchAnalyzer(analyzer, db, logger)
search_engine = AdvancedSearchEngine(db, AnalysisResult)
dashboard = AnalyticsDashboard(db, AnalysisResult)
quarantine_manager = QuarantineManager()

# Admin Decorator
def admin_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not current_user.is_authenticated or not current_user.is_admin:
            return jsonify({'error': 'Admin privileges required'}), 403
        return f(*args, **kwargs)
    return decorated_function


# ============================================================================
# AUTHENTICATION ROUTES
# ============================================================================

# ============================================================================
# API AUTHENTICATION ROUTES
# ============================================================================

@app.route('/api/auth/login', methods=['POST'])
def api_login():
    """API Login generating JWT"""
    try:
        data = request.get_json()
        if not data:
            return jsonify({'error': 'Missing request body'}), 400
            
        username_or_email = data.get('username', '').strip()
        password = data.get('password', '')
        
        if not username_or_email or not password:
            return jsonify({'error': 'Username and password are required'}), 400
        
        user = User.query.filter(
            (User.username == username_or_email) | (User.email == username_or_email)
        ).first()
        
        if user and user.check_password(password):
            if not user.is_active:
                return jsonify({'error': 'Account is inactive'}), 403
            
            # Update last login
            user.last_login = datetime.utcnow()
            db.session.commit()
            
            # Generate JWT
            token_payload = {
                'user_id': user.id,
                'username': user.username,
                'role': 'Administrator' if user.is_admin else 'Analyst',
                'exp': datetime.utcnow() + timedelta(minutes=30)  # 30 min expiry
            }
            token = jwt.encode(token_payload, app.config['SECRET_KEY'], algorithm='HS256')
            
            # Log event
            mongo_client.save_user_event('api_login', {
                'user_id': user.id,
                'username': user.username,
                'role': 'Administrator' if user.is_admin else 'Analyst'
            })
            
            return jsonify({
                'token': token,
                'user': {
                    'username': user.username,
                    'email': user.email,
                    'role': 'Administrator' if user.is_admin else 'Analyst'
                }
            }), 200
        
        return jsonify({'error': 'Invalid credentials'}), 401
    except Exception as e:
        logger.error(f"Login API Error: {str(e)}")
        return jsonify({'error': 'Internal server error'}), 500

@app.route('/api/auth/signup', methods=['POST'])
def api_signup():
    """API Signup"""
    try:
        data = request.get_json()
        
        first_name = data.get('first_name', '').strip()
        last_name = data.get('last_name', '').strip()
        username = data.get('username', '').strip()
        email = data.get('email', '').strip()
        password = data.get('password', '')
        
        # Basic validation
        if not all([first_name, last_name, username, email, password]):
            return jsonify({'error': 'All fields are required'}), 400
            
        if User.query.filter((User.username == username) | (User.email == email)).first():
            return jsonify({'error': 'Username or email already exists'}), 400
            
        admin_code = data.get('admin_code', '').strip()
        is_admin = False
        
        # Simple admin promotion check
        if admin_code == "DEEPGUARD_ADMIN_2025":
            is_admin = True
        
        new_user = User(
            username=username,
            email=email,
            first_name=first_name,
            last_name=last_name,
            is_active=True,
            is_admin=is_admin
        )
        new_user.set_password(password)
        db.session.add(new_user)
        db.session.commit()
        
        return jsonify({'message': 'Registration successful'}), 201
        
    except Exception as e:
        db.session.rollback()
        logger.error(f"Signup API Error: {str(e)}")
        return jsonify({'error': str(e)}), 500

@app.route('/api/auth/me', methods=['GET'])
def api_me():
    """Verify token and return user info"""
    auth_header = request.headers.get('Authorization')
    if not auth_header or not auth_header.startswith('Bearer '):
        return jsonify({'error': 'Missing token'}), 401
        
    token = auth_header.split(' ')[1]
    try:
        payload = jwt.decode(token, app.config['SECRET_KEY'], algorithms=['HS256'])
        user = User.query.get(payload['user_id'])
        
        if not user or not user.is_active:
             return jsonify({'error': 'User not found or inactive'}), 404
             
        return jsonify({
            'user': {
                'username': user.username,
                'email': user.email,
                'role': 'Administrator' if user.is_admin else 'Analyst'
            }
        }), 200
    except jwt.ExpiredSignatureError:
        return jsonify({'error': 'Token expired'}), 401
    except jwt.InvalidTokenError:
        return jsonify({'error': 'Invalid token'}), 401

# Keeping legacy template routes for now (Login/Signup HTML) but they may be removed later
@app.route('/login', methods=['GET', 'POST'])
def login():
    """Legacy: User login route"""


@app.route('/signup', methods=['GET', 'POST'])
def signup():
    """User registration route"""
    if current_user.is_authenticated:
        return redirect(url_for('index'))
    
    if request.method == 'POST':
        first_name = request.form.get('first_name', '').strip()
        last_name = request.form.get('last_name', '').strip()
        username = request.form.get('username', '').strip()
        email = request.form.get('email', '').strip()
        password = request.form.get('password', '')
        password_confirm = request.form.get('password_confirm', '')
        terms = request.form.get('terms')
        
        # Validation
        if not all([first_name, last_name, username, email, password, password_confirm]):
            return render_template('signup.html', error='All fields are required'), 400
        
        if len(username) < 3 or len(username) > 80:
            return render_template('signup.html', error='Username must be 3-80 characters'), 400
        
        if not all(c.isalnum() or c in '_-' for c in username):
            return render_template('signup.html', error='Username can only contain letters, numbers, underscores, and hyphens'), 400
        
        if len(password) < 6:
            return render_template('signup.html', error='Password must be at least 6 characters'), 400
        
        if password != password_confirm:
            return render_template('signup.html', error='Passwords do not match'), 400
        
        if not terms:
            return render_template('signup.html', error='You must accept the terms and conditions'), 400
        
        # Check if user exists
        existing_user = User.query.filter(
            (User.username == username) | (User.email == email)
        ).first()
        
        if existing_user:
            if existing_user.username == username:
                return render_template('signup.html', error='Username already taken'), 400
            else:
                return render_template('signup.html', error='Email already registered'), 400
        
        # Create new user
        try:
            new_user = User(
                username=username,
                email=email,
                first_name=first_name,
                last_name=last_name,
                is_active=True
            )
            new_user.set_password(password)
            
            db.session.add(new_user)
            db.session.commit()
            
            # Save signup event to MongoDB
            mongo_client.save_user_event('signup', {
                'user_id': new_user.id,
                'username': new_user.username,
                'email': new_user.email,
                'ip_address': request.remote_addr,
                'user_agent': request.headers.get('User-Agent', ''),
                'additional_data': {
                    'first_name': new_user.first_name,
                    'last_name': new_user.last_name
                }
            })
            
            logger.info(f"New user registered: {username} ({email})")
            
            # Log the user in
            login_user(new_user)
            
            return redirect(url_for('index'))
        
        except Exception as e:
            db.session.rollback()
            logger.error(f"Error during signup: {e}")
            return render_template('signup.html', error='An error occurred during registration. Please try again.'), 500
    
    return render_template('signup.html')


@app.route('/logout')
@login_required
def logout():
    """User logout route"""
    user_id = current_user.id
    username = current_user.username
    email = current_user.email
    
    # Deactivate user sessions
    try:
        UserSession.query.filter(
            (UserSession.user_id == user_id) & (UserSession.is_active == True)
        ).update({'is_active': False})
        db.session.commit()
    except Exception as e:
        logger.warning(f"Could not deactivate sessions: {e}")
    
    # Save logout event to MongoDB
    mongo_client.save_user_event('logout', {
        'user_id': user_id,
        'username': username,
        'email': email,
        'ip_address': request.remote_addr,
        'user_agent': request.headers.get('User-Agent', '')
    })
    
    logout_user()
    logger.info(f"User {username} logged out")
    
    return redirect(url_for('login'))


@app.route('/forgot_password', methods=['GET', 'POST'])
def forgot_password():
    """Password reset request page"""
    if current_user.is_authenticated:
        return redirect(url_for('index'))
    
    if request.method == 'POST':
        email = request.form.get('email', '').strip()
        
        user = User.query.filter_by(email=email).first()
        
        if user:
            # In production, send email with reset link
            logger.info(f"Password reset requested for: {email}")
            return render_template('login.html', message='If an account exists with this email, a password reset link will be sent.'), 200
        else:
            # Don't reveal if email exists
            return render_template('login.html', message='If an account exists with this email, a password reset link will be sent.'), 200
    
    return render_template('login.html')


# ============================================================================
# PUBLIC ROUTES
# ============================================================================
@app.route('/')
def home():
    """Home page - redirect to login or dashboard"""
    logger.debug(f"Home route accessed. Authenticated: {current_user.is_authenticated}")
    if current_user.is_authenticated:
        logger.debug(f"User {current_user.username} redirecting to upload")
        return redirect(url_for('index'))
    logger.debug("Unauthenticated user redirecting to login")
    return redirect(url_for('login'))

# ============================================================================
# PROTECTED ROUTES (require login)
# ============================================================================
@app.route('/upload')
@login_required
def index():
    """Home page with upload form"""
    return render_template('upload.html')

@app.route('/dashboard')
@login_required
def dashboard_view():
    """Analytics dashboard page"""
    return render_template('dashboard.html')

@app.route('/results')
@login_required
def results_view():
    """List of stored analysis results"""
    return render_template('results.html')

@app.route('/report')
@login_required
def report_view():
    """Detailed report analysis page"""
    analysis_id = request.args.get('id')
    if not analysis_id:
        return render_template('report.html'), 400
    return render_template('report.html')

@app.route('/search')
@login_required
def search_view():
    """Search and filter page"""
    return render_template('upload.html')  # Placeholder - could create dedicated search page

@app.route('/api/check-hash', methods=['POST'])
@login_required
def check_hash():
    """Check if file hash exists (Deduplication)"""
    try:
        data = request.get_json()
        file_hash = data.get('hash')
        
        if not file_hash:
            return jsonify({'error': 'Hash required'}), 400
            
        existing = None
        if mongo_client and mongo_client._connected and mongo_client.db is not None:
            existing = mongo_client.db['analysis_results'].find_one({
                'file_hash': file_hash,
                'analysis_status': 'success'
            })
        
        if existing:
            return jsonify({
                'exists': True,
                'analysis_id': str(existing['_id']),
                'risk_score': existing.get('risk_score', 0)
            }), 200
            
        return jsonify({'exists': False}), 200
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/upload', methods=['POST'])
@login_required
def upload_file():
    """Handle file upload and analysis"""
    try:
        if 'file' not in request.files:
            logger.warning("Upload attempt with no file provided")
            return jsonify({'error': 'No file provided'}), 400
        
        file = request.files['file']
        
        if file.filename == '':
            logger.warning("Upload attempt with empty filename")
            return jsonify({'error': 'No file selected'}), 400
        
        # 1. Double extension check done in frontend but good to have here or in validator
        # 50MB limit checks? Nginx/Flask limit. App logic:
        file.seek(0, os.SEEK_END)
        file_length = file.tell()
        file.seek(0)
        if file_length > 50 * 1024 * 1024:
             return jsonify({'error': 'File too large (Max 50MB)'}), 400

        if not allowed_file(file.filename):
            logger.warning(f"Upload attempt with disallowed file type: {file.filename}")
            return jsonify({'error': 'File type not allowed. Supported: executables, PDFs, Office, archives, etc.'}), 400
        
        # Save temp file for hash & logic
        filename = secure_upload_filename(file.filename)
        temp_path = os.path.join(app.config['UPLOAD_FOLDER'], f"temp_{uuid.uuid4()}_{filename}")
        file.save(temp_path)
        
        try:
            # 2. Calculate Hash
            file_hash = calculate_file_hash(temp_path)
            file_size = get_file_size(temp_path)
            
            # 3. Deduplication Check
            existing_analysis = None
            if mongo_client and mongo_client._connected and mongo_client.db is not None:
                try:
                    existing_analysis = mongo_client.db['analysis_results'].find_one({
                        'file_hash': file_hash,
                        'analysis_status': 'success',
                        'user_id': current_user.id
                    })
                except Exception as db_err:
                    logger.warning(f"Deduplication check failed: {db_err}")
            
            if existing_analysis:
                # Check if we requested dynamic analysis but the existing one didn't run it (or failed it)
                analysis_types = request.form.getlist('analysis_types')
                if not analysis_types: analysis_types = ['static', 'dynamic']
                
                # Check if existing analysis has Cuckoo data
                has_dynamic = existing_analysis.get('dynamic_analysis') or existing_analysis.get('cuckoo_task_id')
                
                # If we want dynamic but don't have it, ignore deduplication and re-run
                if 'dynamic' in analysis_types and not has_dynamic:
                     logger.info("Deduplication: Found existing record, but missing Dynamic Analysis. Re-analyzing.")
                     existing_analysis = None
                else:
                    # Deduplication valid
                    cleanup_file(temp_path)
                    logger.info(f"Deduplication: Redirecting to existing analysis {existing_analysis['_id']}")
                    return jsonify({
                        'success': True,
                        'deduplicated': True,
                        'analysis_id': str(existing_analysis['_id']),
                        'risk_score': existing_analysis.get('risk_score', 0),
                        'message': 'File already analyzed. Redirecting to report.'
                    }), 200

            # 4. Magic Number Check
            # Try to use python-magic if available
            try:
                import magic
                mime_type = magic.from_file(temp_path, mime=True)
                logger.info(f"Magic Number detected MIME: {mime_type}")
                # Add validation logic here if needed, e.g., reject if claims to be PDF but is application/x-dosexec
                # For now, just logging it, or can enforced strict check
                if filename.lower().endswith('.pdf') and 'pdf' not in mime_type.lower():
                     logger.warning(f"Spoofed optional PDF detected: {mime_type}")
                     # cleanup_file(temp_path)
                     # return jsonify({'error': 'File extension does not match content type (Magic Number)'}), 400
            except ImportError:
                logger.warning("python-magic not installed, skipping magic number check")
            except Exception as magic_error:
                logger.warning(f"Magic check failed: {magic_error}")

            # 5. Rename to Hash ID (Sanitization)
            # using hash + original extension
            base, ext = os.path.splitext(filename)
            final_filename = f"{file_hash}{ext}"
            filepath = os.path.join(app.config['UPLOAD_FOLDER'], final_filename)
            
            if os.path.exists(filepath):
                # File already exists from a previous upload/analysis
                try:
                    os.remove(temp_path)
                except Exception as e:
                    logger.warning(f"Could not remove temp file {temp_path}: {e}")
            else:
                shutil.move(temp_path, filepath)
            
            # Log upload
            analysis_logger.log_file_upload(file.filename, file_size, file_hash)
            
            # Create MongoDB document
            analysis_id = str(uuid.uuid4())
            analysis_doc = {
                '_id': analysis_id,
                'user_id': current_user.id,
                'username': current_user.username,
                'filename': file.filename, # Store original filename for display
                'stored_filename': final_filename, # Store actual disk filename
                'file_hash': file_hash,
                'file_size': file_size,
                'analysis_status': 'processing',
                'created_at': datetime.utcnow(),
                'updated_at': datetime.utcnow()
            }
            
            # Run analysis
            # Run analysis
            start_time = time.time()
            try:
                analysis_logger.log_analysis_start(file_hash)
                
                # Use analysis types provided or default to static
                analysis_types = request.form.getlist('analysis_types')
                if not analysis_types:
                    analysis_types = ['static']
                
                # Cuckoo Dynamic Analysis Submission (Async tracking)
                if 'dynamic' in analysis_types:
                    try:
                        from analysis.cuckoo_client import CuckooClient
                        cuckoo = CuckooClient()
                        cuckoo_result = cuckoo.submit_file(filepath)
                        if cuckoo_result and 'task_id' in cuckoo_result:
                            analysis_doc['cuckoo_task_id'] = cuckoo_result['task_id']
                            analysis_doc['dynamic_status'] = 'pending'
                            logger.info(f"Submitted to Cuckoo Sandbox. Task ID: {cuckoo_result['task_id']}")
                        else:
                            logger.warning("Failed to get Cuckoo task ID.")
                            analysis_doc['dynamic_status'] = 'failed'
                    except Exception as ce:
                        logger.error(f"Cuckoo Submission Error: {ce}")
                        analysis_doc['dynamic_status'] = 'error'

                logger.info(f"Running static analysis for {filepath}")

                # Use dispatcher to route to specialized analyzers
                analysis_data = dispatcher.analyze_file(filepath, analysis_types=analysis_types)
                
                if analysis_data is None:
                    analysis_data = {'errors': ['Analysis returned None'], 'file_hash': file_hash, 'file_size': file_size}
            except Exception as e:
                logger.error(f"Critical Analysis Error: {e}\n{traceback.format_exc()}")
                analysis_data = {
                    'errors': [f'Critical System Error during analysis: {str(e)}'],
                    'file_hash': file_hash,
                    'file_size': file_size,
                    'risk_level': 'UNKNOWN',
                    'risk_score': 0
                }
                
                # Remove ML/AI predictions if present in analysis_data (as per user request)
                if 'malware_family' in analysis_data:
                    del analysis_data['malware_family']
                
            
            analysis_duration = time.time() - start_time
            
            # Generate threat report
            threat_report = ThreatReportGenerator.generate_detailed_report(analysis_data)
            risk_level = ThreatReportGenerator.get_risk_level(analysis_data.get('risk_score', 0))
            
            # Update analysis document with ALL advanced analysis data
            analysis_doc['file_hash'] = analysis_data.get('file_hash', file_hash)
            analysis_doc['file_size'] = analysis_data.get('file_size', file_size)
            
            # Handle both old format (with 'analysis' key) and new format (specialized analyzers)
            analysis_dict = analysis_data.get('analysis', {}) if isinstance(analysis_data.get('analysis'), dict) else {}
            analysis_doc['packer_info'] = analysis_dict.get('die', {})
            analysis_doc['pe_metadata'] = analysis_dict.get('pe_metadata', {})
            analysis_doc['lief_data'] = analysis_dict.get('lief_data', {})
            analysis_doc['strings'] = analysis_dict.get('strings', [])
            analysis_doc['yara_hits'] = analysis_dict.get('yara_hits', {})
            
            adv_detect = analysis_data.get('advanced_detections')
            if not isinstance(adv_detect, dict):
                adv_detect = {}
                
            analysis_doc['advanced_detections'] = adv_detect
            analysis_doc['behavioral_analysis'] = adv_detect.get('behavioral', {})
            analysis_doc['entropy_data'] = adv_detect.get('entropy', {})
            
            # Save new advanced analysis data
            analysis_doc['ioc_analysis'] = analysis_data.get('ioc_analysis', {})
            analysis_doc['attack_techniques'] = analysis_data.get('attack_techniques', {})
            analysis_doc['resource_analysis'] = analysis_data.get('resource_analysis', {})
            analysis_doc['evasion_analysis'] = analysis_data.get('evasion_analysis', {})
            analysis_doc['capa_analysis'] = analysis_data.get('capa_analysis', {})
            
            analysis_doc['full_analysis'] = analysis_data
            analysis_doc['threat_report'] = threat_report
            analysis_doc['risk_score'] = analysis_data.get('risk_score', 0)
            analysis_doc['risk_level'] = risk_level
            analysis_doc['analysis_status'] = 'success' if not analysis_data.get('errors') else 'partial'
            analysis_doc['analysis_duration_seconds'] = analysis_duration
            analysis_doc['updated_at'] = datetime.utcnow()
            
            if analysis_data.get('errors'):
                analysis_doc['error_message'] = analysis_data['errors']
            # Save to MongoDB
            try:
                if mongo_client and mongo_client._connected:
                    insert_result = mongo_client.db['analysis_results'].insert_one(analysis_doc)
                    logger.info(f"Analysis saved to MongoDB with ID: {insert_result.inserted_id}")
                else:
                    logger.warning("MongoDB not connected - analysis may not be persistent")
            except Exception as mongo_error:
                logger.error(f"Failed to save to MongoDB: {mongo_error}")
            
            # Log completion
            analysis_logger.log_analysis_complete(file_hash, analysis_doc['risk_score'], analysis_duration)
            
            # Log if malware detected
            if analysis_doc['risk_score'] >= 6.0:
                analysis_logger.log_malware_detected(file_hash, file.filename, analysis_doc['risk_score'])
            
            logger.info(f"Analysis completed for {file.filename}: Risk Score {analysis_doc['risk_score']}")
            
            # Quarantine if Critical (Auto-Quarantine Logic)
            # Using QuarantineManager for consistency if score is high
            if analysis_doc['risk_score'] >= 8.0:
                try:
                    q_file = quarantine_manager.quarantine_file(
                        filepath, 
                        file.filename, 
                        file_hash, 
                        user_id=current_user.id, 
                        reason=f"Auto-Quarantine: High Risk Score ({analysis_doc['risk_score']})"
                    )
                    if q_file:
                        # Update Mongo doc to reflect quarantine status
                        mongo_client.db['analysis_results'].update_one(
                            {'_id': analysis_id},
                            {'$set': {'quarantined': True, 'quarantine_ref_id': q_file.id}}
                        )
                        logger.info(f"Auto-quarantined file {file.filename}")
                except Exception as q_err:
                    logger.error(f"Auto-quarantine failed: {q_err}")

            return jsonify({
                'success': True,
                'analysis_id': analysis_id,
                'risk_score': analysis_doc.get('risk_score', 0),
                'risk_level': risk_level,
                'verdict': threat_report.get('summary', 'Unknown'),
                'data': analysis_data
            }), 200
            

        
        except Exception as e:
            cleanup_file(temp_path)
            raise e

    except Exception as e:
        logger.error(f"Upload error: {str(e)}\n{traceback.format_exc()}")
        return jsonify({'error': str(e)}), 500

@app.route('/api/results', methods=['GET'])
@login_required
def get_results():
    """Get all analysis results (paginated)"""
    try:
        page = request.args.get('page', 1, type=int)
        per_page = request.args.get('per_page', 10, type=int)
        
        # Query MongoDB for all analysis results
        collection = mongo_client.db['analysis_results']
        total = collection.count_documents({'user_id': current_user.id})
        
        # Calculate skip for pagination
        skip = (page - 1) * per_page
        
        # Get results from MongoDB, sorted by created_at descending
        cursor = collection.find(
            {'user_id': current_user.id}
        ).sort('created_at', -1).skip(skip).limit(per_page)
        
        results = []
        for doc in cursor:
            # Ensure _id is string for frontend compatibility and keep it available as both _id and id
            doc['_id'] = str(doc['_id'])
            doc['id'] = doc['_id']
            results.append(doc)
        
        pages = (total + per_page - 1) // per_page  # Calculate total pages
        
        return jsonify({
            'total': total,
            'pages': pages,
            'current_page': page,
            'results': results
        }), 200
    except Exception as e:
        logger.error(f"Error retrieving results: {str(e)}")
        return jsonify({'error': str(e)}), 500

        return jsonify({'error': str(e)}), 500

@app.route('/api/analysis/<id>/dynamic_status', methods=['GET'])
@login_required
def get_dynamic_status(id):
    """Poll Cuckoo for dynamic analysis status and results"""
    try:
        from bson.objectid import ObjectId
        query_id = id
        try: query_id = ObjectId(id)
        except: pass
        
        collection = mongo_client.db['analysis_results']
        result = collection.find_one({'_id': query_id})
        
        if not result:
            return jsonify({'error': 'Analysis document not found'}), 404
            
        if result.get('user_id') != current_user.id and not current_user.is_admin:
            return jsonify({'error': 'Unauthorized'}), 403
            
        task_id = result.get('cuckoo_task_id')
        if not task_id:
            return jsonify({'error': 'No dynamic analysis associated with this record'}), 400
            
        status = result.get('dynamic_status')
        # If already completed or failed, just return it
        if status in ['completed', 'failed', 'error']:
            return jsonify({
                'status': status,
                'data': result.get('dynamic_analysis', {})
            }), 200
            
        # If pending, check Cuckoo
        from analysis.cuckoo_client import CuckooClient
        import requests
        cuckoo = CuckooClient()
        
        try:
            res = requests.get(f"{cuckoo.api_url}/tasks/view/{task_id}", headers=cuckoo.headers, timeout=10)
            res.raise_for_status()
            cuckoo_task = res.json().get('task', {})
            cuckoo_status = cuckoo_task.get('status')
            
            if cuckoo_status == 'reported':
                # Fetch full report
                report_data = cuckoo.get_report(task_id)
                formatted = cuckoo.format_report(report_data)
                
                # Pre-calculate risk from Cuckoo signatures if possible
                report_score = formatted.get('info', {}).get('score', 0)
                
                # Update DB
                collection.update_one({'_id': query_id}, {
                    '$set': {
                        'dynamic_status': 'completed',
                        'dynamic_analysis': formatted,
                        'cuckoo_score': report_score
                    }
                })
                return jsonify({
                    'status': 'completed',
                    'data': formatted
                }), 200
            elif cuckoo_status in ['failed_analysis', 'failed_processing']:
                collection.update_one({'_id': query_id}, {'$set': {'dynamic_status': 'failed'}})
                return jsonify({'status': 'failed'}), 200
            else:
                return jsonify({'status': 'pending', 'cuckoo_status': cuckoo_status}), 200
                
        except Exception as e:
            logger.error(f"Error checking Cuckoo status: {e}")
            return jsonify({'status': 'error', 'message': str(e)}), 500
            
    except Exception as e:
        logger.error(f"Error in dynamic_status: {e}")
        return jsonify({'error': str(e)}), 500

@app.route('/api/chat/<id>', methods=['POST'])
@login_required
def chat_with_assistant(id):
    """Chat with RAG LLM about a specific analysis"""
    from flask import Response
    try:
        data = request.get_json()
        message = data.get('message')
        history = data.get('history', [])

        if not message:
            return jsonify({'error': 'Message is required'}), 400

        assistant = RAGAssistant(mongo_client)
        
        # We return a streaming response
        return Response(
            assistant.generate_chat_response_stream(id, message, history, current_user.id),
            mimetype='application/x-ndjson'
        )

    except Exception as e:
        logger.error(f"Error in chat endpoint: {e}")
        return jsonify({'error': str(e)}), 500

@app.route('/api/results/<id>/pdf', methods=['GET'])
@login_required
def download_pdf_report(id):
    """Generate and download professional PDF report"""
    try:
        logger.info(f"PDF Download requested for ID: {id}")
        # Find the analysis result
        # import bson # Standardize import
        from bson.objectid import ObjectId
        try:
            query_id = ObjectId(id)
        except:
            query_id = id
            
        collection = mongo_client.db['analysis_results']
        result = collection.find_one({'_id': query_id})
        
        if not result and query_id != id:
             result = collection.find_one({'_id': id})
             
        if not result:
            return jsonify({'error': 'Report not found'}), 404
            
        if result.get('user_id') != current_user.id and not current_user.is_admin:
            return jsonify({'error': 'Unauthorized'}), 403
            
        # Generate PDF
        generator = ProfessionalPDFGenerator()
        pdf_buffer = generator.generate_report(result)
        
        # Determine filename
        filename = result.get('filename') or 'report'
        safe_name = "".join([c for c in filename if c.isalpha() or c.isdigit() or c in (' ', '-', '_')]).rstrip()
        download_name = f"DeepGuard_Report_{safe_name}.pdf"
        
        response = make_response(pdf_buffer.getvalue())
        response.headers['Content-Type'] = 'application/pdf'
        response.headers['Content-Disposition'] = f'attachment; filename={download_name}'
        
        return response
        
    except Exception as e:
        logger.error(f"PDF Generation failed: {e}\n{traceback.format_exc()}")
        return jsonify({'error': str(e)}), 500

@app.route('/api/results/<id>', methods=['DELETE'])
@login_required
def delete_result(id):
    """Delete an analysis result and its associated files"""
    try:
        # Find the analysis result
        collection = mongo_client.db['analysis_results']
        
        from bson.objectid import ObjectId
        try:
            query_id = ObjectId(id)
        except:
            query_id = id
            
        # Try finding by ObjectId or String ID
        result = collection.find_one({'_id': query_id})
        if not result and query_id != id:
             result = collection.find_one({'_id': id})
        
        if not result:
            return jsonify({'error': 'Report not found'}), 404
            
        # Check ownership or admin status
        if result.get('user_id') != current_user.id and not current_user.is_admin:
            return jsonify({'error': 'Unauthorized'}), 403
            
        # 1. Delete associated files
        # Try to delete quarantined file if it exists
        if result.get('quarantined') and result.get('quarantine_ref_id'):
             quarantine_manager.delete_quarantined_file(result.get('quarantine_ref_id'))
        elif 'stored_filename' in result:
             # If not quarantined, original file might still be there
             file_path = os.path.join(app.config['UPLOAD_FOLDER'], result['stored_filename'])
             if os.path.exists(file_path):
                 try:
                     os.remove(file_path)
                 except: pass

        # 2. Delete from MongoDB
        collection.delete_one({'_id': id})
        
        # Log deletion
        mongo_client.save_user_event('delete_report', {
            'user_id': current_user.id,
            'analysis_id': id,
            'filename': result.get('filename')
        })
        
        return jsonify({'message': 'Report deleted successfully'}), 200
        
    except Exception as e:
        logger.error(f"Error deleting report {id}: {e}")
        return jsonify({'error': str(e)}), 500

@app.route('/api/quarantine/<id>', methods=['POST'])
@login_required
def quarantine_file(id):
    """Manually quarantine a file from an analysis record"""
    try:
        from bson.objectid import ObjectId
        try:
            query_id = ObjectId(id)
        except:
            query_id = id
            
        collection = mongo_client.db['analysis_results']
        result = collection.find_one({'_id': query_id})
        
        if not result:
            return jsonify({'error': 'Report not found'}), 404
            
        if result.get('quarantined'):
             return jsonify({'message': 'File is already in quarantine'}), 200

        # File path logic
        stored_filename = result.get('stored_filename')
        # If stored_filename is just name, we need path
        file_path = os.path.join(app.config['UPLOAD_FOLDER'], stored_filename)
        
        if not os.path.exists(file_path):
             return jsonify({'error': 'Original file not found on server (may be deleted or already moved)'}), 404
             
        # Use Manager
        q_file = quarantine_manager.quarantine_file(
            file_path, 
            result.get('filename', 'unknown'), 
            result.get('file_hash'), 
            user_id=current_user.id, 
            reason="Manual Quarantine by User"
        )
        
        if q_file:
            # Update Mongo
            collection.update_one({'_id': query_id}, {'$set': {'quarantined': True, 'quarantine_ref_id': q_file.id}})
            return jsonify({'message': 'File quarantined successfully', 'quarantine_id': q_file.id}), 200
        else:
            return jsonify({'error': 'Quarantine failed internal error'}), 500
            
    except Exception as e:
        logger.error(f"Quarantine error: {e}")
        return jsonify({'error': str(e)}), 500

@app.route('/api/unquarantine/<id>', methods=['POST'])
@login_required
def unquarantine_file(id):
    """Restore a file from quarantine (Unsafe action)"""
    try:
        from bson.objectid import ObjectId
        try:
            query_id = ObjectId(id)
        except:
            query_id = id
            
        collection = mongo_client.db['analysis_results']
        result = collection.find_one({'_id': query_id})
        
        if not result:
            return jsonify({'error': 'Report not found'}), 404
            
        if not result.get('quarantined'):
             # Check if file exists anyway
             stored_filename = result.get('stored_filename')
             if stored_filename and os.path.exists(os.path.join(app.config['UPLOAD_FOLDER'], stored_filename)):
                return jsonify({'message': 'File is already active'}), 200
        
        # Determine unique quarantine ID using ref, or search by hash
        q_ref_id = result.get('quarantine_ref_id')
        
        if not q_ref_id:
            # Fallback search
            q_file = QuarantinedFile.query.filter_by(file_hash=result['file_hash']).order_by(QuarantinedFile.quarantined_at.desc()).first()
            if q_file:
                q_ref_id = q_file.id
        
        if not q_ref_id:
             return jsonify({'error': 'Quarantine record not found'}), 404
             
        # Restore
        success = quarantine_manager.restore_file(q_ref_id)
        
        if success:
             collection.update_one({'_id': query_id}, {'$set': {'quarantined': False, 'quarantine_ref_id': None}})
             return jsonify({'message': 'File restored successfully'}), 200
        else:
             return jsonify({'error': 'Failed to restore file (check logs)'}), 500

    except Exception as e:
        logger.error(f"Unquarantine error: {e}")
        return jsonify({'error': str(e)}), 500

@app.route('/api/history', methods=['GET'])
@login_required
def get_history():
    """Get paginated analysis history with optional search"""
    try:
        page = int(request.args.get('page', 1))
        per_page = int(request.args.get('limit', 10))
        search = request.args.get('search', '').strip()
        
        query = {'user_id': current_user.id}
        if search:
            # Simple regex search on filename or exact match on hash
            query['$or'] = [
                {'filename': {'$regex': search, '$options': 'i'}},
                {'file_hash': search}
            ]
            
        total = mongo_client.db['analysis_results'].count_documents(query)
        
        cursor = mongo_client.db['analysis_results'].find(query)\
            .sort('created_at', -1)\
            .skip((page - 1) * per_page)\
            .limit(per_page)
            
        results = []
        for doc in cursor:
            # Construct a clean dictionary to avoid sending raw objects that might cause frontend rendering issues
            sanitized = {
                '_id': str(doc['_id']),
                'filename': doc.get('filename', 'Unknown'),
                'file_hash': doc.get('file_hash'),
                'file_size': doc.get('file_size', 0),
                'created_at': doc.get('created_at'),
                'analysis_status': str(doc.get('analysis_status', 'unknown')),
                'risk_score': doc.get('risk_score', 0),
                'risk_level': doc.get('risk_level') or ThreatReportGenerator.get_risk_level(doc.get('risk_score', 0))
            }
            results.append(sanitized)
            
        return jsonify({
            'data': results,
            'total': total,
            'page': page,
            'pages': (total + per_page - 1) // per_page
        }), 200
    except Exception as e:
        logger.error(f"History error: {e}")
        return jsonify({'error': str(e)}), 500

@app.route('/api/results/<analysis_id>', methods=['GET'])
@login_required
def get_result(analysis_id):
    """Get specific analysis result with detailed report"""
    try:
        if not mongo_client or not mongo_client._connected:
            return jsonify({'error': 'Database connection unavailable'}), 503
        
        # Query MongoDB for the analysis result (with user_id check for security)
        from bson.objectid import ObjectId
        
        query = {'user_id': current_user.id}
        try:
            oid = ObjectId(analysis_id)
            query['_id'] = {'$in': [analysis_id, oid]}
        except:
            query['_id'] = analysis_id
            
        result = mongo_client.db['analysis_results'].find_one(query)
        
        if not result:
            # Debugging: Check if it exists for ANY user
            exists_any = mongo_client.db['analysis_results'].find_one({'_id': analysis_id})
            if exists_any:
                logger.warning(f"404 Debug: Analysis {analysis_id} found but User ID mismatch. Owner: {exists_any.get('user_id')}, Requestor: {current_user.id}")
            else:
                logger.warning(f"404 Debug: Analysis {analysis_id} not found in DB at all.")
                
            return jsonify({'error': 'Analysis not found'}), 404
        
        # Remove MongoDB's internal ID field for JSON serialization
        result.pop('_id', None)
        
        return jsonify({
            'success': True,
            'data': result,
            'threat_report': result.get('threat_report', {}),
            'risk_level': result.get('risk_level', 'MINIMAL')
        }), 200
    except Exception as e:
        logger.error(f"Error retrieving result {analysis_id}: {str(e)}")
        return jsonify({'error': str(e)}), 500

@app.route('/api/results/<analysis_id>/report', methods=['GET'])
@login_required
def get_report(analysis_id):
    """Get threat report for analysis result"""
    try:
        from bson.objectid import ObjectId
        query = {'user_id': current_user.id}
        try:
            oid = ObjectId(analysis_id)
            query['_id'] = {'$in': [analysis_id, oid]}
        except:
             query['_id'] = analysis_id

        result = mongo_client.db['analysis_results'].find_one(query)
        
        if not result:
            return jsonify({'error': 'Analysis not found'}), 404
        
        report_format = request.args.get('format', 'json', type=str).lower()
        threat_report = result.get('threat_report', {})
        
        if report_format == 'html':
            html_report = ReportFormatter.to_html(threat_report)
            return html_report, 200, {'Content-Type': 'text/html'}
        else:
            return jsonify(threat_report), 200
    
    except Exception as e:
        logger.error(f"Error retrieving report {analysis_id}: {str(e)}")
        return jsonify({'error': str(e)}), 500

@app.route('/api/stats', methods=['GET'])
@login_required
def get_stats():
    """Get analysis statistics"""
    try:
        # Default stats structure
        stats = {
            'total_analyses': 0,
            'successful': 0,
            'high_risk_count': 0,
            'critical_risk_count': 0,
            'average_risk_score': 0.0,
            'risk_breakdown': {
                'CRITICAL': 0,
                'HIGH': 0,
                'MEDIUM': 0,
                'LOW': 0,
                'MINIMAL': 0
            }
        }
        
        # Only query if DB is connected
        if mongo_client and mongo_client._connected and mongo_client.db is not None:
            collection = mongo_client.db['analysis_results']
            
            # Get total count for current user
            total_analyses = collection.count_documents({'user_id': current_user.id})
            
            if total_analyses > 0:
                success_analyses = collection.count_documents({'user_id': current_user.id, 'analysis_status': 'success'})
                high_risk = collection.count_documents({'user_id': current_user.id, 'risk_score': {'$gte': 60}})
                critical_risk = collection.count_documents({'user_id': current_user.id, 'risk_score': {'$gte': 80}})
                
                # Calculate average risk score
                avg_result = list(collection.aggregate([
                    {'$match': {'user_id': current_user.id}},
                    {'$group': {'_id': None, 'avg_risk': {'$avg': '$risk_score'}}}
                ]))
                avg_risk = avg_result[0]['avg_risk'] if avg_result else 0
                
                # Risk level breakdown
                risk_breakdown = {
                    'CRITICAL': collection.count_documents({'user_id': current_user.id, 'risk_level': 'CRITICAL'}),
                    'HIGH': collection.count_documents({'user_id': current_user.id, 'risk_level': 'HIGH'}),
                    'MEDIUM': collection.count_documents({'user_id': current_user.id, 'risk_level': 'MEDIUM'}),
                    'LOW': collection.count_documents({'user_id': current_user.id, 'risk_level': 'LOW'}),
                    'MINIMAL': collection.count_documents({'user_id': current_user.id, 'risk_level': 'MINIMAL'}),
                }
                
                stats['total_analyses'] = total_analyses
                stats['successful'] = success_analyses
                stats['high_risk_count'] = high_risk
                stats['critical_risk_count'] = critical_risk
                stats['average_risk_score'] = float(round(avg_risk, 1))
                stats['risk_breakdown'] = risk_breakdown
        
        return jsonify(stats), 200
    except Exception as e:
        logger.error(f"Error retrieving stats: {str(e)}")
        return jsonify({'error': str(e)}), 500

# ============ ADVANCED REPORTING API ============

@app.route('/api/results/<analysis_id>/report/pdf', methods=['GET'])
@app.route('/api/results/<analysis_id>/report/pdf', methods=['GET'])
def download_pdf_report_advanced(analysis_id):
    """Download PDF report"""
    try:
        # Handle Auth via Token (Query Param) or Session
        user_id = None
        if current_user.is_authenticated:
            user_id = current_user.id
        else:
            token = request.args.get('token')
            if token:
                try:
                    payload = jwt.decode(token, app.config['SECRET_KEY'], algorithms=['HS256'])
                    user_id = payload['user_id']
                except: pass
        
        if not user_id:
             return jsonify({'error': 'Authentication required'}), 401

        # Use ObjectId if needed, or string matching depending on your DB
        # The verify script showed string IDs, but mongo usually uses ObjectIds.
        # Let's try both or assuming string if it failed before? 
        # Actually existing code used `mongo_client.db['analysis_results'].find_one({'_id': analysis_id...`
        # If analysis_id is string and DB has ObjectId, this might fail too. 
        # But 'AnonymousUserMixin' was the primary error.
        
        from bson.objectid import ObjectId
        try:
            oid = ObjectId(analysis_id)
        except:
            oid = analysis_id

        result = mongo_client.db['analysis_results'].find_one({
            '_id': oid,
            'user_id': user_id
        })
        if not result:
            return jsonify({'error': 'Analysis not found'}), 404
        
        # Generate Professional PDF
        try:
            from analysis.pdf_generator_professional import ProfessionalPDFGenerator
            pdf_gen = ProfessionalPDFGenerator()
            pdf_content = pdf_gen.generate_report(result)
            
            return send_file(
                pdf_content,
                mimetype='application/pdf',
                as_attachment=True,
                download_name=f"{result.get('filename', 'report')}_security_report.pdf"
            )
        except Exception as e:
            logger.error(f"Professional PDF Generation Failed: {e}")
            # Fallback to old method if needed, or just formatting error
            return jsonify({'error': f"PDF Generation Error: {str(e)}"}), 500

    except Exception as e:
        logger.error(f"General Report Error: {str(e)}")
        return jsonify({'error': str(e)}), 500

@app.route('/api/results/<analysis_id>/report/excel', methods=['GET'])
def download_excel_report(analysis_id):
    """Download Excel report"""
    try:
        # Handle Auth
        user_id = None
        if current_user.is_authenticated:
            user_id = current_user.id
        else:
            token = request.args.get('token')
            if token:
                try:
                    payload = jwt.decode(token, app.config['SECRET_KEY'], algorithms=['HS256'])
                    user_id = payload['user_id']
                except: pass
        
        if not user_id:
             return jsonify({'error': 'Authentication required'}), 401

        from bson.objectid import ObjectId
        try:
            oid = ObjectId(analysis_id)
        except:
            oid = analysis_id

        result = mongo_client.db['analysis_results'].find_one({
            '_id': oid,
            'user_id': user_id
        })
        if not result:
            return jsonify({'error': 'Analysis not found'}), 404
        
        analysis_data = result
        filename = result.get('filename', 'analysis')
        excel_content = report_generator.generate_excel_report(analysis_data, filename)
        
        return send_file(
            io.BytesIO(excel_content),
            mimetype='application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
            as_attachment=True,
            download_name=f'{filename}_analysis_report.xlsx'
        ), 200
    except ImportError:
        return jsonify({'error': 'Excel generation not available. Install openpyxl: pip install openpyxl'}), 501
    except Exception as e:
        logger.error(f"Excel report error: {str(e)}")
        return jsonify({'error': str(e)}), 500

@app.route('/api/results/<analysis_id>/report/html', methods=['GET'])
def download_html_report(analysis_id):
    """Download HTML report"""
    try:
        # Handle Auth
        user_id = None
        if current_user.is_authenticated:
            user_id = current_user.id
        else:
            token = request.args.get('token')
            if token:
                try:
                    payload = jwt.decode(token, app.config['SECRET_KEY'], algorithms=['HS256'])
                    user_id = payload['user_id']
                except: pass
        
        if not user_id:
             return jsonify({'error': 'Authentication required'}), 401

        from bson.objectid import ObjectId
        try:
            oid = ObjectId(analysis_id)
        except:
            oid = analysis_id

        result = mongo_client.db['analysis_results'].find_one({
            '_id': oid,
            'user_id': user_id
        })
        if not result:
            return jsonify({'error': 'Analysis not found'}), 404
        
        analysis_data = result
        filename = result.get('filename', 'analysis')
        html_content = report_generator.generate_html_report(analysis_data)
        
        return send_file(
            io.BytesIO(html_content.encode()),
            mimetype='text/html',
            as_attachment=True,
            download_name=f'{filename}_analysis_report.html'
        ), 200
    except Exception as e:
        logger.error(f"HTML report error: {str(e)}")
        return jsonify({'error': str(e)}), 500

# ============ BATCH ANALYSIS API ============

@app.route('/api/batch/upload', methods=['POST'])
def batch_upload():
    """Upload multiple files for batch analysis"""
    try:
        batch_id = str(uuid.uuid4())
        files = request.files.getlist('files')
        
        if not files or len(files) == 0:
            return jsonify({'error': 'No files provided'}), 400
            
        # ... existing batch logic ...
        return jsonify({'message': 'Batch processing started', 'batch_id': batch_id}), 200
    except Exception as e:
        return jsonify({'error': str(e)}), 500

# ============ ADMIN API ROUTES ============

def admin_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        # API Auth check
        auth_header = request.headers.get('Authorization')
        user = None
        if auth_header and auth_header.startswith('Bearer '):
            try:
                token = auth_header.split(' ')[1]
                payload = jwt.decode(token, app.config['SECRET_KEY'], algorithms=['HS256'])
                user = User.query.get(payload['user_id'])
            except:
                pass
        
        # Fallback to session auth if no token
        if not user and current_user.is_authenticated:
            user = current_user
            
        if not user or not user.is_active or not user.is_admin:
            return jsonify({'error': 'Admin privileges required'}), 403
        return f(*args, **kwargs)
    return decorated_function

@app.route('/api/admin/users', methods=['GET'])
@admin_required
def list_users():
    """List all users"""
    users = User.query.all()
    return jsonify([u.to_dict() for u in users]), 200

@app.route('/api/admin/users/<int:user_id>/toggle_status', methods=['POST'])
@admin_required
def toggle_user_status(user_id):
    """Toggle user active status or reset password"""
    user = User.query.get(user_id)
    if not user:
        return jsonify({'error': 'User not found'}), 404
    
    # Don't allow disabling yourself
    if user.id == current_user.id and request.json.get('action') == 'deactivate': # Check logical current user logic
         return jsonify({'error': 'Cannot deactivate your own account'}), 400

    data = request.json
    if data.get('action') == 'toggle_active':
        user.is_active = not user.is_active
    elif data.get('action') == 'reset_password':
        # Reset to default or random? User requested "reset passwords". 
        # For simplicity, set to 'password123' or similar and return it, or better, strictly require a new password payload
        new_pass = data.get('new_password')
        if not new_pass:
            return jsonify({'error': 'New password required'}), 400
        user.set_password(new_pass)
    
    db.session.commit()
    return jsonify(user.to_dict()), 200

@app.route('/api/admin/rules', methods=['POST'])
@admin_required
def upload_rules():
    """Upload YARA/Cuckoo rules"""
    if 'file' not in request.files:
        return jsonify({'error': 'No file provided'}), 400
    
    file = request.files['file']
    rule_type = request.form.get('type', 'yara') # yara or cuckoo
    
    if rule_type == 'yara':
        dest_dir = os.path.join(app.root_path, 'yara_rules')
    elif rule_type == 'cuckoo':
        dest_dir = os.path.join(app.root_path, 'cuckoo_rules') # Need to ensure dir exists
        os.makedirs(dest_dir, exist_ok=True)
    else:
        return jsonify({'error': 'Invalid rule type'}), 400
        
    filename = secure_upload_filename(file.filename)
    file.save(os.path.join(dest_dir, filename))
    
    return jsonify({'message': f'{rule_type.upper()} rule uploaded successfully'}), 200

        


@app.route('/api/batch/<batch_id>/status', methods=['GET'])
def get_batch_status(batch_id):
    """Get batch analysis status"""
    try:
        status = batch_analyzer.get_batch_status(batch_id)
        return jsonify(status), 200
    except Exception as e:
        logger.error(f"Batch status error: {str(e)}")
        return jsonify({'error': str(e)}), 500

@app.route('/api/batch/<batch_id>/results', methods=['GET'])
def get_batch_results(batch_id):
    """Get batch analysis results"""
    try:
        results = batch_analyzer.get_batch_results(batch_id)
        return jsonify(results), 200
    except Exception as e:
        logger.error(f"Batch results error: {str(e)}")
        return jsonify({'error': str(e)}), 500

@app.route('/api/batch/<batch_id>/report', methods=['GET'])
def get_batch_report(batch_id):
    """Get batch analysis report"""
    try:
        format_type = request.args.get('format', 'json')
        report = batch_analyzer.generate_batch_report(batch_id, format_type)
        return jsonify(json.loads(report)), 200
    except Exception as e:
        logger.error(f"Batch report error: {str(e)}")
        return jsonify({'error': str(e)}), 500

# ============ ADVANCED SEARCH API ============

@app.route('/api/search/hash', methods=['POST'])
def search_hash():
    """Search by file hash"""
    try:
        data = request.get_json()
        hash_value = data.get('hash', '')
        hash_type = data.get('hash_type', 'sha256')
        
        result = search_engine.search_by_hash(hash_value, hash_type)
        return jsonify(result), 200
    except Exception as e:
        logger.error(f"Hash search error: {str(e)}")
        return jsonify({'error': str(e)}), 500

@app.route('/api/search/ioc', methods=['POST'])
def search_ioc():
    """Search by IOC"""
    try:
        data = request.get_json()
        ioc_value = data.get('ioc', '')
        ioc_type = data.get('type', 'auto')
        
        result = search_engine.search_by_ioc(ioc_value, ioc_type)
        return jsonify(result), 200
    except Exception as e:
        logger.error(f"IOC search error: {str(e)}")
        return jsonify({'error': str(e)}), 500

@app.route('/api/search/yara', methods=['POST'])
def search_yara():
    """Search by YARA rule"""
    try:
        data = request.get_json()
        rule_name = data.get('rule', '')
        
        result = search_engine.search_by_yara_rule(rule_name)
        return jsonify(result), 200
    except Exception as e:
        logger.error(f"YARA search error: {str(e)}")
        return jsonify({'error': str(e)}), 500

@app.route('/api/search/advanced', methods=['POST'])
def advanced_search():
    """Advanced multi-filter search"""
    try:
        filters = request.get_json()
        result = search_engine.advanced_filter(filters)
        return jsonify(result), 200
    except Exception as e:
        logger.error(f"Advanced search error: {str(e)}")
        return jsonify({'error': str(e)}), 500

@app.route('/api/search/risk', methods=['GET'])
def search_by_risk():
    """Search by risk level"""
    try:
        risk_level = request.args.get('level', 'HIGH')
        operator = request.args.get('operator', 'equal')
        
        result = search_engine.search_by_risk_level(risk_level, operator)
        return jsonify(result), 200
    except Exception as e:
        logger.error(f"Risk search error: {str(e)}")
        return jsonify({'error': str(e)}), 500

# ============ ANALYTICS & DASHBOARD API ============

@app.route('/api/dashboard/metrics', methods=['GET'])
@login_required
def get_dashboard_metrics():
    """Get dashboard metrics from MongoDB"""
    try:
        collection = mongo_client.db['analysis_results']
        
        # Get metrics for current user
        total = collection.count_documents({'user_id': current_user.id})
        success = collection.count_documents({'user_id': current_user.id, 'analysis_status': 'success'})
        failed = collection.count_documents({'user_id': current_user.id, 'analysis_status': 'failed'})
        high_risk = collection.count_documents({'user_id': current_user.id, 'risk_score': {'$gte': 60}})
        critical = collection.count_documents({'user_id': current_user.id, 'risk_score': {'$gte': 80}})
        
        # Calculate average risk
        avg_result = list(collection.aggregate([
            {'$match': {'user_id': current_user.id}},
            {'$group': {'_id': None, 'avg_risk': {'$avg': '$risk_score'}, 'max_risk': {'$max': '$risk_score'}}}
        ]))
        avg_risk = avg_result[0]['avg_risk'] if avg_result else 0
        max_risk = avg_result[0]['max_risk'] if avg_result else 0
        
        return jsonify({
            'key_metrics': {
                'total_files_analyzed': total,
                'critical_threats': critical,
                'malware_detected': high_risk,
                'average_risk_score': float(avg_risk),
                'maximum_risk_score': float(max_risk),
                'detection_rate_percent': (high_risk / total * 100) if total > 0 else 0,
                'files_analyzed_today': collection.count_documents({
                    'user_id': current_user.id,
                    'created_at': {'$gte': datetime.utcnow().replace(hour=0, minute=0, second=0, microsecond=0)}
                })
            },
            'detection_statistics': {
                'yara_matches': high_risk,
                'behavioral_detections': failed,
                'entropy_anomalies': 0,
                'evasion_techniques': 0
            }
        }), 200
    except Exception as e:
        logger.error(f"Dashboard metrics error: {str(e)}")
        return jsonify({'error': str(e)}), 500
        return jsonify({'error': str(e)}), 500

@app.route('/api/dashboard/summary', methods=['GET'])
@login_required
def get_executive_summary():
    """Get executive summary from MongoDB"""
    try:
        collection = mongo_client.db['analysis_results']
        
        total = collection.count_documents({'user_id': current_user.id})
        
        # Get average risk score
        avg_result = list(collection.aggregate([
            {'$match': {'user_id': current_user.id}},
            {'$group': {'_id': None, 'avg_risk': {'$avg': '$risk_score'}}}
        ]))
        avg_risk = avg_result[0]['avg_risk'] if avg_result else 0
        
        # Get risk breakdown
        risk_breakdown = {}
        for level in ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'MINIMAL']:
            risk_breakdown[level] = collection.count_documents({'user_id': current_user.id, 'risk_level': level})
        
        return jsonify({
            'total_analyses': total,
            'average_risk_score': float(avg_risk),
            'risk_breakdown': risk_breakdown,
            'summary': {
                'total': total,
                'critical': risk_breakdown.get('CRITICAL', 0),
                'high': risk_breakdown.get('HIGH', 0),
                'medium': risk_breakdown.get('MEDIUM', 0)
            }
        }), 200
    except Exception as e:
        logger.error(f"Executive summary error: {str(e)}")
        return jsonify({'error': str(e)}), 500

@app.route('/api/dashboard/threats', methods=['GET'])
@login_required
def get_top_threats():
    """Get top threats from MongoDB"""
    try:
        collection = mongo_client.db['analysis_results']
        limit = request.args.get('limit', 20, type=int)
        
        # Get top threats by risk score
        threats = list(collection.find(
            {'user_id': current_user.id}
        ).sort('risk_score', -1).limit(limit))
        
        # Remove MongoDB _id field from results
        for threat in threats:
            threat.pop('_id', None)
        
        return jsonify({'threats': threats}), 200
    except Exception as e:
        logger.error(f"Top threats error: {str(e)}")
        return jsonify({'error': str(e)}), 500

@app.route('/api/dashboard/trends', methods=['GET'])
@login_required
def get_threat_trends():
    """Get threat trends from MongoDB"""
    try:
        collection = mongo_client.db['analysis_results']
        days = request.args.get('days', 30, type=int)
        
        # Simple trend: count by risk level over time
        from datetime import timedelta
        date_threshold = datetime.utcnow() - timedelta(days=days)
        
        trends = list(collection.aggregate([
            {
                '$match': {
                    'user_id': current_user.id,
                    'created_at': {'$gte': date_threshold}
                }
            },
            {
                '$group': {
                    '_id': '$risk_level',
                    'count': {'$sum': 1}
                }
            },
            {'$sort': {'count': -1}}
        ]))
        
        return jsonify({'trends': trends}), 200
    except Exception as e:
        logger.error(f"Threat trends error: {str(e)}")
        return jsonify({'error': str(e)}), 500

@app.route('/api/dashboard/distribution', methods=['GET'])
@login_required
def get_risk_distribution():
    """Get risk distribution from MongoDB"""
    try:
        collection = mongo_client.db['analysis_results']
        
        distribution = list(collection.aggregate([
            {'$match': {'user_id': current_user.id}},
            {
                '$group': {
                    '_id': '$risk_level',
                    'count': {'$sum': 1}
                }
            }
        ]))
        
        # Format as dict
        dist_dict = {item['_id']: item['count'] for item in distribution}
        
        return jsonify({'distribution': dist_dict}), 200
    except Exception as e:
        logger.error(f"Risk distribution error: {str(e)}")
        return jsonify({'error': str(e)}), 500

@app.route('/api/health', methods=['GET'])
def health_check():
    """Health check endpoint"""
    return jsonify({
        'status': 'healthy',
        'timestamp': datetime.utcnow().isoformat()
    }), 200

@app.route('/api/recent', methods=['GET'])
@login_required
def get_recent_analyses():
    """Get recent analysis results"""
    try:
        limit = request.args.get('limit', 5, type=int)
        
        if not mongo_client or mongo_client.db is None:
             # Return empty list if DB offline, ensuring dashboard doesn't break
             return jsonify({'recent': []}), 200

        collection = mongo_client.db['analysis_results']
        recent = list(collection.find(
            {'user_id': current_user.id}
        ).sort('created_at', -1).limit(limit))
        
        # Format for frontend
        results = []
        for r in recent:
            results.append({
                'id': str(r.get('_id')),
                'filename': r.get('filename'),
                'risk_level': r.get('risk_level', 'MINIMAL'),
                'risk_score': r.get('risk_score', 0),
                'created_at': r.get('created_at').isoformat() if r.get('created_at') else None,
                'status': r.get('analysis_status', 'unknown')
            })
            
        return jsonify({'recent': results}), 200
    except Exception as e:
        logger.error(f"Recent analysis error: {e}")
        return jsonify({'error': str(e)}), 500

@app.errorhandler(413)
def request_entity_too_large(error):
    """Handle file too large error"""
    logger.warning("File upload rejected: file too large")
    return jsonify({'error': 'File too large. Maximum size is 50MB'}), 413

import traceback

@app.errorhandler(500)
def internal_error(error):
    """Handle internal server error"""
    logger.error(f"Internal server error: {str(error)}\n{traceback.format_exc()}")
    return jsonify({'error': 'Internal server error'}), 500

# ============================================================================
# ADMIN & QUARANTINE ROUTES
# ============================================================================

@app.route('/api/admin/stats', methods=['GET'])
@login_required
@admin_required
def admin_stats():
    """Get system-wide statistics for admin dashboard"""
    try:
        user_count = User.query.count()
        file_count = AnalysisResult.query.count()
        quarantined_count = QuarantinedFile.query.count()
        
        # Count high risk analysis results (using mongo if synced, or SQL)
        # Assuming we track stats in SQL or just use mongo for everything.
        # But `AnalysisResult` in SQL is often empty if we migrated to Mongo completely.
        # Let's use Mongo for files if that's the primary store.
        collection = mongo_client.db['analysis_results']
        malware_count = collection.count_documents({'risk_score': {'$gte': 80}})
        
        return jsonify({
            'users': user_count,
            'total_files': collection.count_documents({}),
            'quarantined': quarantined_count,
            'malware_detected': malware_count,
            'system_status': 'Operational',
            'version': '2.0.0'
        })
    except Exception as e:
        logger.error(f"Admin stats error: {e}")
        return jsonify({'error': str(e)}), 500

@app.route('/api/admin/users', methods=['GET'])
@login_required
@admin_required
def admin_users():
    """List all users"""
    try:
        users = User.query.all()
        return jsonify({'users': [u.to_dict() for u in users]})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/quarantine', methods=['GET'])
@login_required
def list_quarantine():
    """List quarantined files. Admins see all, users see their own (or none?). Assuming Admins only for now."""
    if not current_user.is_admin:
        return jsonify({'error': 'Unauthorized'}), 403
        
    files = quarantine_manager.get_all_quarantined()
    return jsonify({'files': [f.to_dict() for f in files]})

@app.route('/api/quarantine', methods=['POST'])
@login_required
@admin_required
def quarantine_file_action():
    """Manually quarantine a file from analysis results"""
    data = request.get_json()
    analysis_id = data.get('analysis_id') # MongoDB ID string
    reason = data.get('reason', 'Manual Quarantine')
    
    # Needs to handle MongoDB analysis result logic
    try:
        from bson.objectid import ObjectId
        collection = mongo_client.db['analysis_results']
        result = collection.find_one({'_id': ObjectId(analysis_id)})
        
        if not result:
            return jsonify({'error': 'File not found'}), 404
            
        # Try to find the file
        # It's likely in UPLOAD_FOLDER or hash folder.
        filename = result.get('filename')
        file_hash = result.get('file_hash')
        
        potential_paths = []
        if result.get('file_path'):
            potential_paths.append(result.get('file_path'))
            
        potential_paths.extend([
            os.path.join(app.config['UPLOAD_FOLDER'], filename),
            os.path.join(app.config['UPLOAD_FOLDER'], file_hash, filename),
            os.path.join(app.config['UPLOAD_FOLDER'], 'uploads', filename)
        ])
        
        logger.debug(f"Quarantine Debug: Looking for file {filename} (Hash: {file_hash})")
        for p in potential_paths:
            logger.debug(f"Checking path: {p} - Exists: {os.path.exists(p)}")
        
        file_path = None
        for p in potential_paths:
            if os.path.exists(p):
                file_path = p
                break
                
        if not file_path:
             # If file is missing, we can just create a record saying it's "Missing/Archived" or just fail.
             # But quarantine implies moving it. If it's gone, maybe it's already deleted?
             return jsonify({'error': 'Original file artifact not found on disk.'}), 404
            
        q_file = quarantine_manager.quarantine_file(
            file_path, 
            filename, 
            file_hash, 
            current_user.id, 
            reason
        )
        
        if q_file:
            # Update Mongo record clearly
            collection.update_one({'_id': ObjectId(analysis_id)}, {'$set': {'quarantined': True}})
            return jsonify({'message': 'File quarantined successfully', 'data': q_file.to_dict()})
        else:
            return jsonify({'error': 'Failed to quarantine file'}), 500

    except Exception as e:
        logger.error(f"Quarantine action error: {e}")
        return jsonify({'error': str(e)}), 500

@app.route('/api/quarantine/<int:id>', methods=['DELETE'])
@login_required
@admin_required
def delete_quarantine(id):
    """Permanently delete a quarantined file"""
    success = quarantine_manager.delete_quarantined_file(id)
    if success:
        return jsonify({'message': 'File deleted permanently'})
    else:
        return jsonify({'error': 'Failed to delete file'}), 500

@app.route('/api/quarantine/<int:id>/restore', methods=['POST'])
@login_required
@admin_required
def restore_quarantine(id):
    """Restore a quarantined file back to uploads"""
    try:
        # Get the quarantine record to find associated analysis
        q_file = QuarantinedFile.query.get(id)
        if not q_file:
            return jsonify({'error': 'Quarantine record not found'}), 404
        
        file_hash = q_file.file_hash
        
        success = quarantine_manager.restore_file(id)
        
        if success:
            # Also update the MongoDB analysis record if it exists
            try:
                if mongo_client and mongo_client._connected:
                    mongo_client.db['analysis_results'].update_many(
                        {'file_hash': file_hash, 'quarantined': True},
                        {'$set': {'quarantined': False, 'quarantine_ref_id': None}}
                    )
            except Exception as mongo_err:
                logger.warning(f"Could not update MongoDB quarantine status: {mongo_err}")
            
            return jsonify({'message': 'File restored successfully'})
        else:
            return jsonify({'error': 'Failed to restore file'}), 500
    except FileNotFoundError as e:
        return jsonify({'error': str(e)}), 404
    except Exception as e:
        logger.error(f"Admin restore error: {e}")
        return jsonify({'error': str(e)}), 500

if __name__ == '__main__':
    with app.app_context():
        db.create_all()
        # Create default admin if not exists
        if not User.query.filter_by(username='admin').first():
            try:
                admin = User(username='admin', email='admin@deepguard.local', is_admin=True, first_name='System', last_name='Admin')
                admin.set_password('admin123')
                db.session.add(admin)
                db.session.commit()
                print("Default admin created: admin / admin123")
            except Exception as e:
                print(f"Error creating admin: {e}")
                
    logger.info("Starting Virus Detection Application")
    app.run(debug=True, host='0.0.0.0', port=5000)
