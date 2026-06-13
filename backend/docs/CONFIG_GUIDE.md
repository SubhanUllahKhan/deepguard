# Configuration & Customization Guide

## 🔧 Advanced Configuration

### Database Configuration
Edit `config.py` to customize:

```python
class Config:
    # Database settings
    SQLALCHEMY_DATABASE_URI = 'sqlite:///database/malware_analysis.db'
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    
    # File upload settings
    MAX_CONTENT_LENGTH = 50 * 1024 * 1024  # 50MB
    UPLOAD_FOLDER = 'static/uploads'
    ALLOWED_EXTENSIONS = {'exe', 'dll', 'sys', 'com', 'scr', 'bin'}
    
    # Analysis settings
    YARA_RULES_PATH = 'yara_rules'
```

### Risk Scoring Customization
Edit `analysis/report_generator.py` to adjust risk levels:

```python
RISK_LEVELS = {
    'CRITICAL': (80, 100),  # Adjust thresholds
    'HIGH': (60, 79),
    'MEDIUM': (40, 59),
    'LOW': (20, 39),
    'MINIMAL': (0, 19)
}
```

### Detection Sensitivity
Edit `analysis/advanced_detector.py`:

```python
# Adjust behavioral analysis weights
SUSPICIOUS_IMPORTS = {
    'kernel32.dll': ['CreateRemoteThread', ...],
    # Add more suspicious APIs
}

# Entropy threshold
if avg_entropy > 7.0:  # Adjust threshold
    results['suspicious'] = True
```

## 📝 YARA Rules Setup

### Add Custom YARA Rules

1. **Create rule files** in `yara_rules/` directory:
   ```
   yara_rules/
   ├── malware.yar
   ├── packing.yar
   └── suspicious.yar
   ```

2. **Rule example** (`malware.yar`):
   ```yara
   rule Trojan_Generic {
       meta:
           description = "Generic trojan detection"
           author = "Your Organization"
           date = "2025-11-14"
       strings:
           $hex1 = {4D 5A 90 00}  // MZ header
           $str1 = "CreateRemoteThread"
       condition:
           all of them
   }
   ```

3. **Rules auto-load** on next analysis

### YARA Rule Sources
- ✅ Yara-Rules Project: https://github.com/Yara-Rules/rules
- ✅ AlienVault OTX: https://otx.alienvault.com/
- ✅ Florian Roth's Repo: https://github.com/Neo23x0/YARA-Rules
- ✅ Intezer Community: https://github.com/intezer/yara-rules

## 🎨 UI Customization

### Change Brand Colors
Edit `templates/upload.html` CSS variables:

```css
:root {
    --primary: #667eea;      /* Main color */
    --secondary: #764ba2;    /* Accent color */
    --danger: #ff6b6b;       /* Error color */
    --warning: #ffa502;      /* Warning color */
    --success: #51cf66;      /* Success color */
}
```

### Customize Risk Colors
```css
.risk-critical {
    background: #ffe0e0;
    color: var(--danger);
}

.risk-high {
    background: #fff0e0;
    color: var(--warning);
}
```

### Change App Title
Edit `templates/upload.html`:
```html
<h1>🛡️ Your App Name</h1>
<p class="subtitle">Your Subtitle Here</p>
```

## 🔐 Security Hardening

### 1. Enable HTTPS
Create self-signed certificate:
```powershell
# Generate certificate
openssl req -x509 -newkey rsa:4096 -nodes -out cert.pem -keyout key.pem -days 365

# Update app.py
app.run(ssl_context=('cert.pem', 'key.pem'))
```

### 2. Add Authentication
```python
from flask_httpauth import HTTPBasicAuth

auth = HTTPBasicAuth()

@auth.verify_password
def verify_password(username, password):
    if username == 'admin' and password == 'secure_password':
        return username

@app.route('/api/upload', methods=['POST'])
@auth.login_required
def upload_file():
    # Your code here
    pass
```

### 3. Rate Limiting
```python
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

limiter = Limiter(app, key_func=get_remote_address)

@app.route('/api/upload', methods=['POST'])
@limiter.limit("10 per minute")
def upload_file():
    # Your code here
    pass
```

### 4. CORS Configuration
```python
from flask_cors import CORS

CORS(app, resources={
    r"/api/*": {
        "origins": ["http://localhost:3000"],
        "methods": ["GET", "POST", "DELETE"]
    }
})
```

## 📊 Advanced Analysis Configuration

### Detection Engine Tuning

#### Entropy Analysis
```python
# In advanced_detector.py
HIGH_ENTROPY_THRESHOLD = 7.0  # Adjust sensitivity
ENTROPY_WEIGHT = 0.20  # How much entropy affects score
```

#### API Detection
```python
# Add more suspicious APIs
SUSPICIOUS_IMPORTS = {
    'kernel32.dll': [
        'CreateRemoteThread',      # Process injection
        'WriteProcessMemory',      # Memory tampering
        'SetWindowsHookEx',       # Hook injection
        'VirtualAllocEx',         # Suspicious allocation
    ],
    'ntdll.dll': [
        'NtWriteVirtualMemory',   # Low-level memory access
        'NtCreateThread',         # Direct thread creation
    ]
}
```

#### String Detection
```python
# Add patterns to detect
SUSPICIOUS_KEYWORDS = [
    'cmd.exe', 'powershell',
    'registry', 'system32',
    'http://', 'ftp://',
    # Add custom keywords
]
```

## 🗄️ Database Optimization

### Add Indexes for Performance
```python
# In database/models.py
file_hash = db.Column(db.String(64), unique=True, nullable=False, index=True)
risk_score = db.Column(db.Float, default=0.0, index=True)
risk_level = db.Column(db.String(20), default='MINIMAL', index=True)
analysis_status = db.Column(db.String(20), default='pending', index=True)
created_at = db.Column(db.DateTime, default=datetime.utcnow, index=True)
```

### Database Maintenance
```python
# Clean old analyses older than 90 days
from datetime import datetime, timedelta

cutoff_date = datetime.utcnow() - timedelta(days=90)
AnalysisResult.query.filter(AnalysisResult.created_at < cutoff_date).delete()
db.session.commit()
```

### Export Results
```python
# Export to CSV
import csv

results = AnalysisResult.query.all()
with open('analysis_results.csv', 'w', newline='') as f:
    writer = csv.writer(f)
    writer.writerow(['ID', 'Filename', 'Hash', 'Risk Score', 'Risk Level'])
    for r in results:
        writer.writerow([r.id, r.filename, r.file_hash, r.risk_score, r.risk_level])
```

## 📈 Performance Tuning

### Caching Configuration
```python
from flask_caching import Cache

cache = Cache(app, config={
    'CACHE_TYPE': 'simple',
    'CACHE_DEFAULT_TIMEOUT': 300
})

@app.route('/api/stats')
@cache.cached(timeout=60)
def get_stats():
    # Your code here
    pass
```

### Query Optimization
```python
# Use lazy loading for large datasets
AnalysisResult.query \
    .options(db.joinedload(AnalysisResult.logs)) \
    .filter_by(risk_level='CRITICAL') \
    .limit(100)
```

### Async Analysis (Future)
```python
from celery import Celery

celery = Celery(app.name)

@celery.task
def analyze_file_async(file_path):
    # Long-running analysis
    result = analyzer.analyze_file(file_path)
    return result
```

## 🔄 Integration Options

### VirusTotal Integration
```python
import requests

VIRUSTOTAL_API_KEY = 'your_api_key_here'

def check_virustotal(file_hash):
    url = f'https://www.virustotal.com/api/v3/files/{file_hash}'
    headers = {'x-apikey': VIRUSTOTAL_API_KEY}
    response = requests.get(url, headers=headers)
    return response.json()
```

### Slack Notifications
```python
from slack_sdk import WebClient

slack_client = WebClient(token='xoxb-your-token')

def notify_slack(filename, risk_score, risk_level):
    if risk_score >= 80:
        slack_client.chat_postMessage(
            channel='#security-alerts',
            text=f'🚨 CRITICAL: {filename} - Risk: {risk_score} ({risk_level})'
        )
```

### Syslog Integration
```python
import logging.handlers

syslog_handler = logging.handlers.SysLogHandler(
    address=('localhost', 514)
)
logger.addHandler(syslog_handler)
```

## 📝 Logging Configuration

### Adjust Log Levels
Edit `utils/logging_config.py`:

```python
# Change log level
file_handler.setLevel(logging.DEBUG)    # More verbose
file_handler.setLevel(logging.WARNING)  # Less verbose

# Change log format
file_formatter = logging.Formatter(
    '[%(asctime)s] %(levelname)s in %(module)s: %(message)s'
)
```

### Custom Log Handlers
```python
# Add email alert on errors
mail_handler = logging.handlers.SMTPHandler(
    mailhost='smtp.gmail.com',
    fromaddr='alerts@yourorg.com',
    toaddrs=['security@yourorg.com'],
    subject='Malware Detection System Alert'
)
mail_handler.setLevel(logging.ERROR)
logger.addHandler(mail_handler)
```

## 🚀 Deployment Configuration

### Production Settings
```python
class ProductionConfig(Config):
    DEBUG = False
    TESTING = False
    SESSION_COOKIE_SECURE = True
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = 'Lax'
    
    # Use environment variables
    SQLALCHEMY_DATABASE_URI = os.getenv('DATABASE_URL')
```

### Environment Variables
Create `.env` file:
```
FLASK_ENV=production
DATABASE_URL=postgresql://user:pass@localhost/malware_db
SECRET_KEY=your_secret_key_here
VIRUSTOTAL_API_KEY=your_api_key
```

### Load Environment
```python
from dotenv import load_dotenv
load_dotenv()

app.config['SECRET_KEY'] = os.getenv('SECRET_KEY', 'dev-key')
```

## 🎯 Monitoring & Alerts

### System Monitoring
```python
import psutil

def get_system_health():
    return {
        'cpu_percent': psutil.cpu_percent(),
        'memory_percent': psutil.virtual_memory().percent,
        'disk_percent': psutil.disk_usage('/').percent
    }
```

### Analysis Metrics
```python
# Track analysis performance
analysis_times = []
for result in AnalysisResult.query.all():
    if result.analysis_duration_seconds:
        analysis_times.append(result.analysis_duration_seconds)

average_time = sum(analysis_times) / len(analysis_times)
print(f"Average analysis time: {average_time:.2f}s")
```

---

**Need Help?** Check the implementation files for additional configuration options.
