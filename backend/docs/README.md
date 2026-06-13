# Advanced Malware Analysis System 🛡️

**Professional-grade, enterprise-ready Flask application for analyzing executable files** with advanced detection, comprehensive reporting, and audit logging.

## 🎯 System Overview

A powerful static malware analysis platform combining **6 detection engines** with **weighted risk scoring** for accurate threat assessment. Features professional reporting, enterprise logging, and modern responsive UI.

## ✨ Key Features

### Detection & Analysis
- ✅ **6 Detection Engines**: DIE, LIEF, PE Parser, YARA, FLOSS, **Advanced Detector** (NEW)
- ✅ **Advanced Detection Methods**: Entropy analysis, behavioral analysis, API detection
- ✅ **Weighted Risk Scoring**: Multi-layer scoring algorithm (40% YARA, 30% Behavioral, 20% Entropy, 10% PE)
- ✅ **5 Risk Levels**: CRITICAL, HIGH, MEDIUM, LOW, MINIMAL with color-coding

### Reporting & Intelligence
- ✅ **Professional Reports**: Detailed threat analysis with recommendations
- ✅ **Executive Summaries**: Clear verdicts and risk assessments
- ✅ **Export Formats**: JSON and HTML report generation
- ✅ **Actionable Recommendations**: Risk-level specific guidance

### Enterprise Features
- ✅ **Comprehensive Logging**: Application, analysis, and error logs with auto-rotation
- ✅ **Audit Trail**: Complete traceability of all operations
- ✅ **Performance Metrics**: Analysis duration tracking
- ✅ **Statistics Dashboard**: Real-time risk breakdown and trends

### Modern UI/UX
- ✅ **Responsive Design**: Works on desktop, tablet, mobile
- ✅ **Risk Color-Coding**: Visual threat assessment (Red/Orange/Yellow/Blue/Green)
- ✅ **Drag-and-Drop Upload**: Intuitive file selection
- ✅ **Real-Time Updates**: Auto-refreshing statistics
- ✅ **Detailed Modal View**: Full analysis report display

### Technical Excellence
- ✅ **REST API**: 7 comprehensive endpoints
- ✅ **Database Indexing**: Optimized query performance
- ✅ **Error Handling**: Graceful failure recovery
- ✅ **Scalable Architecture**: Ready for enterprise deployment

## 🚀 Quick Start

### Installation

```bash
# Install dependencies
pip install -r requirements.txt

# Run application
python app.py

# Access at http://localhost:5000
```

### Usage

1. **Upload File**: Drag executable to upload area
2. **Wait for Analysis**: System analyzes using all 6 detection engines
3. **View Results**: Get detailed threat report with risk score
4. **Review Recommendations**: Follow specific security actions
5. **Download Report**: Export analysis for records

## 📊 Detection Capabilities

### Behavioral Analysis
Detects suspicious behaviors:
```
✓ Memory injection (CreateRemoteThread, WriteProcessMemory)
✓ Hook installation (SetWindowsHookEx)
✓ Service creation (CreateServiceA)
✓ Network communication (socket, InternetOpen)
✓ Registry modification (RegSetValueEx, RegDeleteKey)
```

### Entropy Detection
Identifies packing/encryption:
```
✓ High entropy detection (>7.0)
✓ Section-level analysis
✓ Compression/encryption indicators
```

### String Analysis
Finds malicious patterns:
```
✓ Command execution (cmd.exe, powershell)
✓ System paths (%SystemRoot%, %ProgramFiles%)
✓ Network indicators (http://, ftp://)
✓ Registry access (HKEY_LOCAL_MACHINE)
```

### PE Metadata
Analyzes executable structure:
```
✓ Unusual section counts
✓ Timestamp anomalies
✓ DLL vs EXE detection
✓ Import table analysis
```

## 🔐 Risk Levels

```
🔴 CRITICAL (80-100)  → Malware detected - Quarantine immediately
🟠 HIGH (60-79)       → Suspicious file - Investigate closely
🟡 MEDIUM (40-59)     → Potentially unwanted - Monitor behavior
🔵 LOW (20-39)        → Minor indicators - Continue monitoring
🟢 MINIMAL (0-19)     → Likely benign - Normal operations
```

## 📈 API Endpoints

### Upload & Analyze
```
POST /api/upload
- Upload and analyze executable
- Returns: analysis_id, risk_score, verdict
```

### Retrieve Results
```
GET /api/results              # Paginated list
GET /api/results/<id>         # Single analysis
GET /api/results/<id>/report  # Formatted report
DELETE /api/results/<id>      # Delete analysis
```

### Statistics
```
GET /api/stats                # Risk breakdown, metrics
GET /api/health               # System status
```

## 📝 Documentation

- **IMPROVEMENTS_SUMMARY.txt** - Complete improvements overview
- **QUICKSTART.md** - Step-by-step usage guide
- **CONFIG_GUIDE.md** - Configuration & customization
- **IMPROVEMENTS.md** - Detailed technical improvements

## 🗂️ Project Structure

```
├── app.py                      # Main Flask application
├── config.py                   # Configuration settings
├── requirements.txt            # Python dependencies
│
├── database/
│   ├── models.py              # SQLAlchemy models
│   └── __pycache__/
│
├── analysis/
│   ├── analyzer.py            # Main analysis orchestrator
│   ├── advanced_detector.py    # NEW: Multi-layer detection
│   ├── report_generator.py     # NEW: Professional reporting
│   ├── die_runner.py          # DIE integration
│   ├── pe_parser.py           # PE format analysis
│   ├── lief_parser.py         # LIEF integration
│   ├── yara_runner.py         # YARA signature scanning
│   ├── floss_runner.py        # FLOSS string extraction
│   └── __pycache__/
│
├── utils/
│   ├── validators.py          # File validation
│   ├── errors.py              # Custom exceptions
│   ├── logging_config.py       # NEW: Logging setup
│   └── __pycache__/
│
├── static/
│   └── uploads/               # Uploaded files
│
├── templates/
│   └── upload.html            # ENHANCED: Modern UI
│
├── logs/                       # NEW: Application logs
│   ├── app.log               # Application events
│   ├── analysis.log          # Analysis operations
│   └── errors.log            # Error tracking
│
└── yara_rules/               # YARA signature files
```

## 🛠️ Configuration

### Environment Variables
```
FLASK_ENV=development
DATABASE_URL=sqlite:///database/malware_analysis.db
MAX_FILE_SIZE=50MB
```

### Risk Thresholds
Edit in `analysis/report_generator.py`:
```python
CRITICAL: 80-100
HIGH: 60-79
MEDIUM: 40-59
LOW: 20-39
MINIMAL: 0-19
```

### Custom YARA Rules
Add `.yar` files to `yara_rules/` directory for automatic loading.

## 📊 Statistics

Dashboard displays:

### Statistics
- `GET /api/stats` - Get system statistics

## Project Structure

\`\`\`
malware_static_app/
├── app.py                 # Main Flask application
├── config.py              # Configuration management
├── requirements.txt       # Python dependencies
├── database/
│   ├── models.py          # Database models
│   └── malware_analysis.db
├── analysis/
│   ├── analyzer.py        # Main analyzer orchestrator
│   ├── die_runner.py      # DIE integration
│   ├── lief_parser.py     # LIEF integration
│   ├── pe_parser.py       # pefile integration
│   ├── floss_runner.py    # FLOSS integration
│   └── yara_runner.py     # YARA integration
├── utils/
│   ├── validators.py      # File validation utilities
│   └── errors.py          # Custom exceptions
├── templates/
│   └── upload.html        # Web interface
├── static/
│   └── uploads/           # Uploaded files storage
└── yara_rules/            # YARA rule files
\`\`\`

## Configuration

Edit `config.py` to customize:
- Database URI
- Maximum file size (default: 50MB)
- Allowed file extensions
- Session settings

## External Tools

For full functionality, ensure the following are installed:

### DIE (Detect It Easy)
Download from: https://github.com/horsicq/DIE-engine/releases

### FLOSS
\`\`\`bash
pip install floss
\`\`\`

### YARA Rules
Place .yar files in the `yara_rules/` directory

## Error Handling

The application includes comprehensive error handling:
- File validation errors
- Analysis tool failures
- Database errors
- Request validation

## Risk Scoring Algorithm

Risk score (0-100) is calculated based on:
- YARA rule matches
- Suspicious imports
- DLL detection
- Section entropy

## Security Considerations

- File size limits enforced
- Secure filename handling
- SQLAlchemy ORM prevents SQL injection
- CORS headers properly configured
- Session cookie security enabled

## Performance

- Async file uploads supported
- Paginated API results
- Database indexing on frequently queried columns
- Caching-friendly API design

## Contributing

Contributions are welcome! Please ensure:
- Code follows PEP 8 style guide
- All analysis tools handle errors gracefully
- Database migrations are included

## License

MIT License

## Support

For issues and feature requests, please open an issue on GitHub.
