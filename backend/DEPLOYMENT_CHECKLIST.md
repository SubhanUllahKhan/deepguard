# Deployment Checklist & Verification Guide

## Pre-Deployment Verification

### System Requirements
- [ ] Python 3.8 or higher installed
- [ ] At least 2GB RAM available
- [ ] 500MB disk space free (for CAPA rules and cache)
- [ ] Port 5000 available (or configured elsewhere)
- [ ] Write permissions in project directory

### Dependency Installation
- [ ] Run: `pip install -r requirements.txt`
- [ ] Verify success: `pip list | grep Flask`
- [ ] Install CAPA rules: `pip install capa-rules`
- [ ] Verify CAPA: `python -c "from analysis.capa_runner import CAPARunner; CAPARunner()"`

### Module Verification
```bash
# Verify core modules load
python -c "from analysis.analyzer import MalwareAnalyzer; print('✓ Analyzer')"
python -c "from analysis.capa_runner import CAPARunner; print('✓ CAPA')"
python -c "from utils.enhancements import EnhancedLogger; print('✓ Enhancements')"
python -c "from utils.optimizations import analysis_optimizer; print('✓ Optimizations')"
```

- [ ] All modules import successfully
- [ ] No missing dependency errors
- [ ] CAPA rules found and loaded

### Directory Structure
- [ ] `logs/` directory exists (auto-created)
- [ ] `static/uploads/` directory exists with write permissions
- [ ] `database/` directory exists
- [ ] `capa-9.3.1/rules/` or pip-installed CAPA rules exist

```bash
# Verify structure
ls -la logs/
ls -la static/uploads/
ls -la database/
```

- [ ] All required directories present and writable

---

## Application Launch Verification

### Start the Server
```bash
python app.py
```

- [ ] No startup errors
- [ ] Flask development server started
- [ ] Console shows: `Running on http://127.0.0.1:5000`
- [ ] No port conflicts

### Web Interface Access
- [ ] Open: http://localhost:5000
- [ ] Homepage loads without errors
- [ ] All UI elements visible
- [ ] Navigation menu functional
- [ ] Upload area displays correctly

### Database Initialization
- [ ] `database/malware_analysis.db` created
- [ ] Database tables created successfully
- [ ] No SQL errors in logs

---

## Feature Verification

### CAPA Integration Testing

#### Test 1: CAPA Module Loading
```python
from analysis.capa_runner import CAPARunner

# Should complete without errors
capa = CAPARunner()
print("✓ CAPA loaded successfully")
print(f"Rules path: {capa.rules_path}")
```

- [ ] CAPA initializes without errors
- [ ] Rules path displays
- [ ] No import errors

#### Test 2: Analyzer Integration
```python
from analysis.analyzer import MalwareAnalyzer

analyzer = MalwareAnalyzer()
# Should have capa_runner attribute
print("✓ Analyzer has CAPA runner:", analyzer.capa_runner is not None)
```

- [ ] Analyzer has CAPA runner
- [ ] CAPA runner is initialized
- [ ] No attribute errors

#### Test 3: File Analysis
1. Create test binary: `echo MZ > test.bin`
2. Upload via web interface
3. Verify results include CAPA section:
   - [ ] `capa_analysis` present in results
   - [ ] `capabilities_found` array populated
   - [ ] `risk_assessment` with score
   - [ ] `behaviors` array present
   - [ ] `techniques` array present

### Security Features Testing

#### Input Validation
```python
from utils.enhancements import InputValidator

# Test filename validation
is_valid, error = InputValidator.validate_filename("../../etc/passwd")
print(f"✓ Path traversal blocked: {not is_valid}")

# Test size validation
is_valid, error = InputValidator.validate_file_size(100 * 1024 * 1024)
print(f"✓ Size limit enforced: {not is_valid}")

# Test hash validation
is_valid, error = InputValidator.validate_hash("abc123xyz")
print(f"✓ Invalid hash rejected: {not is_valid}")
```

- [ ] Path traversal prevented
- [ ] File size limits enforced
- [ ] Hash validation working

#### Error Handling
Try uploading invalid files:
- [ ] Non-binary file (test.txt) → proper error message
- [ ] File > 50MB → size error
- [ ] Invalid extension (test.jpg) → extension error
- [ ] Empty file → size error

### Performance Features Testing

#### Caching
1. Upload file "sample.exe"
2. Note analysis time (e.g., 12 seconds)
3. Upload same file again
4. Verify instant results or cached response

- [ ] First analysis takes normal time
- [ ] Repeated file analyzed faster
- [ ] Cache hit confirmed

#### Resource Monitoring
```python
from utils.optimizations import resource_monitor

mem = resource_monitor.get_memory_usage()
print(f"✓ Memory usage: {mem['rss_mb']:.1f}MB")

cpu = resource_monitor.get_cpu_usage()
print(f"✓ CPU usage: {cpu['percent']:.1f}%")

disk = resource_monitor.check_disk_space('.')
print(f"✓ Disk free: {disk['free_gb']:.1f}GB")
```

- [ ] Memory monitoring working
- [ ] CPU tracking functional
- [ ] Disk space checking working

---

## Web Interface Testing

### Upload Page
- [ ] Title displays correctly
- [ ] Upload area visible and styled
- [ ] Drag-and-drop works
- [ ] File input button functional
- [ ] Navigation links present
- [ ] Stats displayed at bottom

### Upload & Analysis Flow
1. Select test binary
2. Click upload
3. Watch progress

- [ ] File uploads successfully
- [ ] Analysis starts automatically
- [ ] Progress indicators update
- [ ] Results display on completion

### Results Display
After analysis completes:
- [ ] Risk score visible
- [ ] CAPA capabilities section appears ✨
- [ ] Behaviors listed
- [ ] Risk level badge displayed
- [ ] View Report link functional

### Report Page
Click "View Detailed Report":
- [ ] Report loads without errors
- [ ] All sections visible
- [ ] CAPA tab appears first ✨
- [ ] Tab switching works smoothly
- [ ] Data displays correctly

#### CAPA Tab Verification
In CAPA tab:
- [ ] Risk assessment displayed
- [ ] Risk score/100 shown
- [ ] Risk level indicated
- [ ] Capabilities table visible
- [ ] Behaviors section present
- [ ] ATT&CK techniques mapped
- [ ] Risk factors listed

#### Report Download
- [ ] PDF download link functional
- [ ] PDF generates without errors
- [ ] PDF includes CAPA sections ✨
- [ ] Excel export working
- [ ] Excel has CAPA data ✨

### Dashboard
- [ ] Dashboard accessible via menu
- [ ] Statistics display
- [ ] Charts load (if available)
- [ ] Analysis history visible
- [ ] Search/filter functional

---

## API Endpoint Testing

### Test Upload Endpoint
```bash
curl -X POST -F "file=@test.exe" http://localhost:5000/api/upload
```

- [ ] Returns 200 status
- [ ] Response includes `analysis_id`
- [ ] CAPA results included in response
- [ ] Risk score calculated

### Test Results Endpoint
```bash
curl http://localhost:5000/api/results/{analysis_id}
```

- [ ] Returns 200 status
- [ ] Full analysis data returned
- [ ] CAPA section present
- [ ] All analysis components included

### Test Statistics Endpoint
```bash
curl http://localhost:5000/api/stats
```

- [ ] Returns 200 status
- [ ] Statistics calculated correctly
- [ ] CAPA enabled flag present

---

## Logging Verification

### Log File Creation
- [ ] Logs directory created
- [ ] Log files generated
- [ ] Log entries recorded

### Check Log Contents
```bash
tail -20 logs/app.log
```

- [ ] Startup messages logged
- [ ] Analysis events recorded
- [ ] CAPA analysis logged
- [ ] No error traces
- [ ] Performance metrics logged

### Debug Mode (Optional)
```python
# In app.py or manually
import logging
logging.basicConfig(level=logging.DEBUG)
```

- [ ] Debug logs helpful for troubleshooting
- [ ] Performance metrics detailed
- [ ] Component timings recorded

---

## Load Testing

### Single File Upload
- [ ] Time noted: _____ seconds
- [ ] No errors or timeouts
- [ ] Results correct

### Multiple Files (Sequential)
1. Upload 3 different files
2. Time each analysis

- [ ] File 1: _____ seconds
- [ ] File 2: _____ seconds (cache check)
- [ ] File 3: _____ seconds (cache check)
- [ ] All complete successfully

### Stress Test (Optional)
Using Apache Bench or similar:
```bash
ab -n 10 -c 2 http://localhost:5000/
```

- [ ] Server handles multiple requests
- [ ] No crashes or errors
- [ ] Response times reasonable

---

## Documentation Verification

### QUICKSTART.md
- [ ] File readable
- [ ] Code examples work
- [ ] Instructions clear
- [ ] Troubleshooting helpful

### CAPA_IMPLEMENTATION_GUIDE.md
- [ ] Comprehensive
- [ ] Examples functional
- [ ] Categories explained
- [ ] Risk methodology clear

### IMPLEMENTATION_SUMMARY.md
- [ ] Overview complete
- [ ] Architecture diagrams clear
- [ ] Checklist comprehensive
- [ ] Deployment steps clear

---

## Browser Compatibility

Test in multiple browsers (if possible):
- [ ] Chrome/Chromium
- [ ] Firefox
- [ ] Safari
- [ ] Edge

Verify on each:
- [ ] UI renders correctly
- [ ] JavaScript functions work
- [ ] Charts/visualizations display
- [ ] Responsive design works
- [ ] No console errors

---

## Mobile Responsiveness

On mobile device or mobile view:
- [ ] Layout adjusts properly
- [ ] Upload interface usable
- [ ] Results readable
- [ ] Navigation accessible
- [ ] Report tabs functional

---

## Security Verification

### File Permissions
- [ ] Database file not world-readable
- [ ] Uploads directory secure
- [ ] Sensitive data protected
- [ ] Logs not exposing secrets

### Session Security
- [ ] Session cookies secure
- [ ] No plaintext passwords logged
- [ ] API tokens (if any) secure
- [ ] CSRF protection (if applicable)

### Input Sanitization
- [ ] Malicious filenames rejected
- [ ] Large files blocked
- [ ] Invalid extensions blocked
- [ ] Special characters handled

---

## Final Acceptance Testing

### Functional Requirements
- [ ] CAPA integration complete
- [ ] All analyzers working
- [ ] Reports generate correctly
- [ ] Risk scores accurate
- [ ] Cache functioning
- [ ] Error handling graceful

### Non-Functional Requirements
- [ ] Performance acceptable
- [ ] Memory usage reasonable
- [ ] Disk space managed
- [ ] Logging comprehensive
- [ ] Security validated
- [ ] Documentation complete

### User Experience
- [ ] Interface intuitive
- [ ] Results clear
- [ ] Navigation logical
- [ ] Help accessible
- [ ] Errors informative
- [ ] Timeline reasonable

---

## Sign-Off

### Deployment Authorization
- [ ] Tested by: _________________ Date: _______
- [ ] Reviewed by: ________________ Date: _______
- [ ] Approved for production: YES / NO

### Known Issues
(If any)
1. _____________________________________
2. _____________________________________
3. _____________________________________

### Future Improvements
1. _____________________________________
2. _____________________________________
3. _____________________________________

---

## Post-Deployment Tasks

- [ ] Set up automated backups
- [ ] Configure monitoring/alerts
- [ ] Train users on new features
- [ ] Document custom configurations
- [ ] Set up log rotation
- [ ] Plan rule updates
- [ ] Schedule maintenance windows
- [ ] Create incident response plan

---

## Support Resources

- **Quick Help**: QUICKSTART.md
- **Technical Guide**: CAPA_IMPLEMENTATION_GUIDE.md
- **Overview**: IMPLEMENTATION_SUMMARY.md
- **Visual Summary**: IMPROVEMENTS_VISUAL.md
- **Logs**: logs/ directory
- **Issues**: Check logs for error messages

---

**Deployment Status**: _______________ (In Progress / Complete)
**Date Completed**: _______________
**Deployer**: _______________
**Notes**: _______________________________________________

