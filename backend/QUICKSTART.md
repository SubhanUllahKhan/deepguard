# Quick Start Guide - Virus Detection Tool with CAPA

## What's New? 🎉

This enhanced malware analysis platform now includes:
- ✨ **CAPA Integration** - Professional behavior-based malware capability detection
- 🔒 **Enhanced Security** - Input validation, error handling, and data sanitization
- ⚡ **Performance Optimizations** - Parallel analysis, caching, and resource monitoring
- 📊 **Better Reports** - Detailed CAPA analysis in PDF and HTML reports
- 🎯 **Improved UI** - New CAPA tab in report viewer with risk assessment

## System Requirements

```
Python 3.8+
50MB free disk space (for CAPA rules)
RAM: 2GB minimum (4GB+ recommended)
```

## Installation

### 1. Install Python Dependencies
```bash
cd "Virus Detection Project"
pip install -r requirements.txt
```

### 2. Install CAPA Rules (Critical for CAPA functionality)
```bash
pip install capa-rules
# OR manually copy capa-9.3.1/rules to project directory
```

### 3. Verify Installation
```bash
python -c "from analysis.capa_runner import CAPARunner; print('✓ CAPA ready')"
python -c "from analysis.analyzer import MalwareAnalyzer; print('✓ Analyzer ready')"
```

## Running the Application

### Start the Web Server
```bash
cd "Virus Detection Project"
python app.py
```

Then open: **http://localhost:5000**

## Quick Analysis Example

### Via Web Interface
1. Open http://localhost:5000
2. Click "Upload" or drag-and-drop a binary file
3. Wait for analysis to complete
4. View results:
   - Risk score (0-10)
   - CAPA capabilities detected
   - YARA signature matches
   - IOCs and ATT&CK techniques

### Detailed Report
1. Click "View Detailed Report" after analysis
2. Navigate tabs:
   - **🔴 CAPA Capabilities** (NEW!) - Malware behavior patterns
   - **🎯 Indicators** - IOCs and network artifacts
   - **🎭 ATT&CK** - MITRE framework techniques
   - **🛡️ Evasion** - Anti-analysis techniques
   - **📦 Resources** - PE structure analysis
   - **🔍 Detections** - YARA and DIE results

## Understanding Risk Scores

### CAPA Risk Score Components

**Critical (80-100)**:
- Command & Control communication
- Data exfiltration capability
- Credential theft functionality

**High (60-79)**:
- Persistence mechanisms
- Defense evasion techniques
- Code execution methods

**Medium (40-59)**:
- Lateral movement potential
- Information gathering capability

**Low (20-39)**:
- Suspicious imports
- Unusual sections
- High entropy detected

**Minimal (0-19)**:
- Few suspicious indicators
- Likely benign

### Overall Risk Score (0-10)
```
Risk = CAPA (30%) + YARA (25%) + Behavior (15%) + 
       Entropy (10%) + Evasion (10%) + IOC (10%)
```

## Key Features

### 1. CAPA Capability Detection
Detects 8 malware capability categories:
```
✓ Persistence - Remains after reboot
✓ Defense Evasion - Hides from detection
✓ Command & Control - Communicates with attacker
✓ Lateral Movement - Spreads through network
✓ Data Exfiltration - Steals data
✓ Execution - Runs malicious code
✓ Collection - Gathers information
✓ Credential Access - Steals passwords
```

### 2. Advanced Analysis
- **YARA Scanning** - Signature-based detection
- **DIE Analysis** - Packer/compiler identification
- **FLOSS** - Obfuscated string extraction
- **PE Analysis** - Binary structure examination
- **Entropy Detection** - Compression/encryption detection
- **IOC Extraction** - Indicator of compromise discovery

### 3. Report Generation
- **PDF Reports** - Professional documentation
- **HTML Reports** - Interactive web viewing
- **Excel Export** - Data analysis
- **Dashboard** - Analytics and statistics

## Capability Categories Explained

### Persistence (T1547)
**What it does**: Ensures malware survives system reboot
**Examples**:
- Adds to Windows startup folder
- Modifies registry Run keys
- Creates scheduled tasks
- Installs as system service

### Defense Evasion (T1027)
**What it does**: Hides from security software
**Examples**:
- Obfuscates code
- Encrypts sections
- Injects into processes
- Detects virtual machines

### Command & Control (T1071)
**What it does**: Communicates with attacker server
**Examples**:
- Opens HTTP connections
- Creates socket connections
- Uses DNS tunneling
- Establishes reverse shells

### Data Exfiltration (T1041)
**What it does**: Steals data from system
**Examples**:
- Reads sensitive files
- Accesses browser data
- Uploads to remote server
- Copies to USB drive

### Credential Access (T1110)
**What it does**: Steals user passwords
**Examples**:
- Dumps SAM file
- Steals browser cookies
- Keylogging
- LSASS memory access

## Dashboard Usage

**Statistics Tab**:
- Total analyses performed
- Success/failure rates
- Average risk score
- High-risk file count

**Detailed Analysis Tab**:
- Risk score trends
- Capability distribution
- IOC statistics
- Detection rates

## Common Issues & Solutions

### Issue: "CAPA rules not found"
**Solution**:
```bash
pip install capa-rules
# or manually download from:
# https://github.com/mandiant/capa-rules
```

### Issue: "Analysis takes too long"
**Solution**:
- Files are cached for speed
- First analysis slower, subsequent faster
- Use dashboard to monitor progress

### Issue: "Permission denied" on upload
**Solution**:
```bash
# Ensure write permissions in static/uploads
mkdir -p static/uploads
chmod 755 static/uploads
```

### Issue: "Module not found" errors
**Solution**:
```bash
pip install -r requirements.txt --upgrade
```

## Advanced Configuration

Edit `config.py`:
```python
# Maximum file size for analysis
MAX_CONTENT_LENGTH = 50 * 1024 * 1024  # 50MB

# YARA rules location
YARA_RULES_PATH = 'yara_rules'

# Database
SQLALCHEMY_DATABASE_URI = 'sqlite:///database/malware_analysis.db'
```

## API Endpoints

### Upload & Analyze
```
POST /api/upload
Body: multipart/form-data with 'file'
Returns: {analysis_id, risk_score, capa_analysis, ...}
```

### Get Analysis Results
```
GET /api/results/{analysis_id}
Returns: Complete analysis data including CAPA results
```

### Get Statistics
```
GET /api/stats
Returns: Dashboard statistics
```

### Download Reports
```
GET /api/results/{analysis_id}/report/pdf
GET /api/results/{analysis_id}/report/excel
```

## Performance Tips

1. **Enable Caching** (Automatic)
   - Repeated files analyzed instantly
   - Uses hash-based lookups

2. **Batch Analysis**
   - Use batch endpoint for multiple files
   - Parallel processing with up to 4 workers

3. **Monitor Resources**
   - Check memory usage in performance metrics
   - Use resource monitor for system info

4. **Regular Cleanup**
   - Old cache entries auto-deleted after 7 days
   - Database optimization recommended monthly

## Viewing Reports

### Web Report (Recommended)
1. Upload file → Analysis completes
2. Click "View Detailed Report"
3. Explore CAPA Capabilities tab

### PDF Report
1. In detailed report, click "Download PDF"
2. Includes all CAPA analysis
3. Professional formatting with tables and charts

### Excel Report
1. In detailed report, click "Download Excel"
2. Structured data for analysis tools
3. Multiple sheets for different analysis types

## Testing

### Test with Sample Files
```bash
# Generate test binary
python -c "import os; open('test.bin', 'wb').write(b'MZ' + b'\\x00' * 100)"

# Upload via web interface
# or use API:
curl -X POST -F "file=@test.bin" http://localhost:5000/api/upload
```

### Check Analysis Cache
```python
from utils.enhancements import AnalysisCache
cache = AnalysisCache()
result = cache.get('file_hash')
```

## Database Management

### Backup Database
```bash
cp database/malware_analysis.db database/backup_$(date +%Y%m%d).db
```

### Reset Database
```bash
rm database/malware_analysis.db
# Database recreates on next run
```

### View Analysis History
```bash
# Via web interface:
# - Dashboard shows all analyses
# - Search filters by filename, hash, risk score
```

## Security Practices

1. **File Upload Security**
   - Only .exe, .dll, .sys files allowed
   - Max 50MB file size
   - Filename validation
   - Quarantine suspicious files

2. **Analysis Isolation**
   - Files analyzed without execution
   - No network access during analysis
   - Static analysis only

3. **Data Protection**
   - Analysis results stored locally
   - Optional quarantine for high-risk files
   - Hash-based deduplication

## Troubleshooting Checklist

- [ ] Python 3.8+ installed
- [ ] pip install complete without errors
- [ ] CAPA rules accessible
- [ ] Port 5000 not in use
- [ ] Write access to static/uploads
- [ ] At least 2GB RAM available

## Next Steps

1. **Explore Results**
   - Upload test files
   - Review CAPA analysis
   - Compare risk scores

2. **Customize Rules**
   - Add custom YARA rules to yara_rules/
   - Extend CAPA capability detection
   - Configure risk scoring weights

3. **Integration**
   - Use API endpoints in scripts
   - Set up automated scanning
   - Export analysis data

## Support Resources

- **Documentation**: See `docs/` directory
- **CAPA Docs**: https://github.com/mandiant/capa
- **YARA Guide**: https://yara.readthedocs.io/
- **MITRE ATT&CK**: https://attack.mitre.org/

## Getting Help

1. Check error messages in web interface
2. Review logs in `logs/` directory
3. Run diagnostics:
```bash
python -c "from analysis.analyzer import MalwareAnalyzer; 
analyzer = MalwareAnalyzer(); 
print('✓ All modules loaded')"
```

---

**Happy Analyzing!** 🔬

For detailed information, see: `docs/CAPA_IMPLEMENTATION_GUIDE.md`
