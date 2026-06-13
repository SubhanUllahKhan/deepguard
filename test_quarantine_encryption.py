
import os
import zipfile
import shutil

# Mock file
test_file = "test_malware.txt"
with open(test_file, "w") as f:
    f.write("This is a test file")

zip_name = "test_encrypted.zip"
password = b"infected"

print("Creating encrypted zip...")
try:
    with zipfile.ZipFile(zip_name, 'w', zipfile.ZIP_DEFLATED) as zf:
        zf.write(test_file, arcname=test_file)
        try:
            zf.setpassword(password)
            print("Password set (Note: Standard zipfile might not encrypt data, just metadata or require external lib for AES)")
        except Exception as e:
            print(f"Set password failed: {e}")
except Exception as e:
    print(f"Zip creation failed: {e}")

print("Verifying encryption...")
try:
    with zipfile.ZipFile(zip_name, 'r') as zf:
        try:
            # Try reading without password
            zf.read(test_file)
            print("FAIL: Able to read without password!")
        except RuntimeError:
            print("SUCCESS: Cannot read without password.")
        except Exception as e:
            print(f"Read error: {e}")
            
        # Try with password
        zf.setpassword(password)
        content = zf.read(test_file)
        print(f"Read with password success: {content}")
except Exception as e:
    print(f"Verification failed: {e}")

# Cleanup
if os.path.exists(test_file): os.remove(test_file)
if os.path.exists(zip_name): os.remove(zip_name)
