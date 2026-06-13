import os
import json
import shutil
import uuid
import logging
import time
import gc
from datetime import datetime
from database.models import db, QuarantinedFile
from flask import current_app

logger = logging.getLogger(__name__)

# =========================
# Metadata Helpers (JSON fallback alongside DB)
# =========================
def _get_metadata_path():
    """Get path to quarantine_metadata.json"""
    base = current_app.config.get('QUARANTINE_FOLDER') if current_app else os.path.join(os.getcwd(), 'quarantine')
    return os.path.join(os.path.dirname(base), 'quarantine_metadata.json')


def load_metadata():
    path = _get_metadata_path()
    if not os.path.exists(path):
        return {}
    try:
        with open(path, "r") as f:
            return json.load(f)
    except Exception:
        return {}


def save_metadata(data):
    path = _get_metadata_path()
    with open(path, "w") as f:
        json.dump(data, f, indent=4)


class QuarantineManager:
    """
    Manages file quarantine by MOVING files into an isolated quarantine folder,
    renaming them with a .quarantine extension, and recording metadata in both
    the SQL database and a JSON file for redundancy.
    
    Quarantine flow:
      1. File is MOVED (not copied) from uploads/ into quarantine/
      2. File is renamed to <uuid>.quarantine
      3. Metadata (original name, path, extension) stored in DB + JSON
    
    Restore flow:
      1. File is MOVED back from quarantine/ to uploads/
      2. Original filename is restored
      3. Metadata entry is removed from DB + JSON
    """
    
    def __init__(self, quarantine_dir=None):
        self._quarantine_dir = quarantine_dir

    def _get_quarantine_dir(self):
        """Get the quarantine directory, creating it if needed"""
        if self._quarantine_dir:
            q_dir = self._quarantine_dir
        elif current_app:
            q_dir = current_app.config.get('QUARANTINE_FOLDER')
            if not q_dir:
                q_dir = os.path.join(os.path.dirname(current_app.config.get('UPLOAD_FOLDER', '')), 'quarantine')
        else:
            q_dir = os.path.join(os.getcwd(), 'quarantine')
        
        os.makedirs(q_dir, exist_ok=True)
        return q_dir

    def _safe_move(self, src, dst, retries=5, delay=2.0):
        """Safely move a file with retries for Windows file locking"""
        gc.collect()
        
        for i in range(retries):
            try:
                if os.path.exists(src):
                    # Ensure destination directory exists
                    os.makedirs(os.path.dirname(dst), exist_ok=True)
                    # Remove destination if it already exists (collision)
                    if os.path.exists(dst):
                        try:
                            os.remove(dst)
                        except:
                            pass
                    shutil.move(src, dst)
                    return True
                else:
                    logger.error(f"Source file not found: {src}")
                    return False
            except PermissionError:
                logger.warning(f"File locked, retrying move ({i+1}/{retries}): {src}")
                time.sleep(delay)
            except Exception as e:
                if i == retries - 1:
                    logger.error(f"Failed to move file {src} to {dst} after {retries} attempts: {e}")
                    raise e
                time.sleep(delay)
        return False

    def _safe_remove(self, path, retries=5, delay=2.0):
        """Safely remove a file with retries for Windows file locking"""
        gc.collect()
        
        for i in range(retries):
            try:
                if os.path.exists(path):
                    os.remove(path)
                return True
            except PermissionError:
                logger.warning(f"File locked, retrying removal ({i+1}/{retries}): {path}")
                time.sleep(delay)
            except Exception as e:
                if i == retries - 1:
                    logger.error(f"Failed to remove file {path} after {retries} attempts: {e}")
                    raise e
                time.sleep(delay)
        return False

    def quarantine_file(self, file_path, original_filename, file_hash, user_id=None, reason="Manual Quarantine"):
        """
        Move a file into the quarantine folder with a .quarantine extension.
        
        Steps:
          1. Generate a unique ID for the quarantined file
          2. MOVE the file from its current location to quarantine/<uuid>.quarantine
          3. Store metadata in both the SQL database and quarantine_metadata.json
        
        Args:
            file_path: Current path to the file on disk
            original_filename: The user-facing original filename
            file_hash: SHA256/MD5 hash of the file
            user_id: ID of user who triggered quarantine (optional)
            reason: Reason for quarantine
            
        Returns:
            QuarantinedFile DB object on success
        """
        if not os.path.exists(file_path):
            logger.error(f"Quarantine failed: File not found {file_path}")
            raise FileNotFoundError(f"File not found: {file_path}")

        quarantine_dir = self._get_quarantine_dir()
        stored_filename = os.path.basename(file_path)
        unique_id = str(uuid.uuid4())
        
        # New quarantined filename: <uuid>.quarantine
        quarantined_name = f"{unique_id}.quarantine"
        quarantined_path = os.path.join(quarantine_dir, quarantined_name)
        
        try:
            # Get file size before moving
            file_size = os.path.getsize(file_path)
            original_extension = os.path.splitext(original_filename)[1]
            
            # MOVE the file (not copy) into quarantine folder
            success = self._safe_move(file_path, quarantined_path)
            if not success:
                raise RuntimeError(f"Failed to move file to quarantine: {file_path}")
            
            # Create DB entry
            q_file = QuarantinedFile(
                user_id=user_id,
                original_filename=original_filename,
                file_hash=file_hash,
                storage_filename=quarantined_name,
                reason=reason,
                file_size=file_size
            )
            
            db.session.add(q_file)
            db.session.commit()
            
            # Also store in JSON metadata for redundancy
            try:
                metadata = load_metadata()
                metadata[unique_id] = {
                    "original_filename": original_filename,
                    "stored_filename": stored_filename,
                    "quarantined_name": quarantined_name,
                    "original_extension": original_extension,
                    "quarantined_path": quarantined_path,
                    "original_path": file_path,
                    "file_hash": file_hash,
                    "reason": reason,
                    "quarantined_at": datetime.utcnow().isoformat(),
                    "db_id": q_file.id
                }
                save_metadata(metadata)
            except Exception as meta_err:
                logger.warning(f"Failed to save JSON metadata (DB record is fine): {meta_err}")
                
            logger.info(f"File quarantined: {original_filename} -> {quarantined_name} in {quarantine_dir}")
            return q_file

        except Exception as e:
            logger.error(f"Quarantine failed: {str(e)}")
            db.session.rollback()
            # If we moved it but DB failed, try to move it back
            if os.path.exists(quarantined_path) and not os.path.exists(file_path):
                try:
                    self._safe_move(quarantined_path, file_path)
                except:
                    pass
            raise e

    def restore_file(self, quarantine_id, target_dir=None):
        """
        Restore a file from quarantine back to the uploads folder
        with its original stored filename.
        
        Steps:
          1. Look up the quarantine record in the DB
          2. MOVE the file from quarantine/ back to uploads/
          3. Restore the original filename
          4. Remove metadata from DB + JSON
        
        Args:
            quarantine_id: ID of the QuarantinedFile record
            target_dir: Optional override for restore destination
            
        Returns:
            True on success, raises on failure
        """
        q_file = QuarantinedFile.query.get(quarantine_id)
        if not q_file:
            logger.warning(f"Restore failed: Quarantine ID {quarantine_id} not found")
            return False
            
        try:
            if not target_dir:
                if current_app:
                    target_dir = current_app.config.get('UPLOAD_FOLDER') or os.path.join(os.getcwd(), 'uploads')
                else:
                    target_dir = os.path.join(os.getcwd(), 'uploads')
            
            quarantine_dir = self._get_quarantine_dir()
            quarantined_path = os.path.join(quarantine_dir, q_file.storage_filename)
            
            if not os.path.exists(quarantined_path):
                logger.error(f"Restore failed: Quarantined file {quarantined_path} not found")
                raise FileNotFoundError("Quarantined file not found on disk.")
            
            # Figure out the original stored filename from JSON metadata
            original_stored_filename = None
            try:
                metadata = load_metadata()
                # Find the matching entry by storage_filename
                for uid, info in metadata.items():
                    if info.get("quarantined_name") == q_file.storage_filename:
                        original_stored_filename = info.get("stored_filename")
                        break
            except Exception:
                pass
            
            # Fallback: use original_filename from DB record
            if not original_stored_filename:
                original_stored_filename = q_file.original_filename
            
            restored_path = os.path.join(target_dir, original_stored_filename)
            
            # Ensure target directory exists
            os.makedirs(target_dir, exist_ok=True)
            
            # MOVE file back from quarantine to uploads
            success = self._safe_move(quarantined_path, restored_path)
            if not success:
                raise RuntimeError(f"Failed to move file back from quarantine: {quarantined_path}")
            
            # Remove from JSON metadata
            try:
                metadata = load_metadata()
                # Find and remove the matching entry
                uid_to_remove = None
                for uid, info in metadata.items():
                    if info.get("quarantined_name") == q_file.storage_filename:
                        uid_to_remove = uid
                        break
                if uid_to_remove:
                    del metadata[uid_to_remove]
                    save_metadata(metadata)
            except Exception as meta_err:
                logger.warning(f"Failed to clean JSON metadata: {meta_err}")
            
            # Remove from DB
            db.session.delete(q_file)
            db.session.commit()
            
            logger.info(f"File restored: {q_file.original_filename} -> {original_stored_filename} in {target_dir}")
            return True
            
        except Exception as e:
            logger.error(f"Restore failed: {str(e)}")
            db.session.rollback()
            raise e

    def delete_quarantined_file(self, quarantine_id):
        """Permanently remove a file from quarantine"""
        q_file = QuarantinedFile.query.get(quarantine_id)
        if not q_file:
            return False
            
        try:
            quarantine_dir = self._get_quarantine_dir()
            quarantined_path = os.path.join(quarantine_dir, q_file.storage_filename)
            
            if os.path.exists(quarantined_path):
                self._safe_remove(quarantined_path)
            
            # Remove from JSON metadata
            try:
                metadata = load_metadata()
                uid_to_remove = None
                for uid, info in metadata.items():
                    if info.get("quarantined_name") == q_file.storage_filename:
                        uid_to_remove = uid
                        break
                if uid_to_remove:
                    del metadata[uid_to_remove]
                    save_metadata(metadata)
            except Exception:
                pass
                
            db.session.delete(q_file)
            db.session.commit()
            return True
            
        except Exception as e:
            logger.error(f"Delete quarantine failed: {str(e)}")
            db.session.rollback()
            return False

    def get_all_quarantined(self):
        """List all quarantined files"""
        return QuarantinedFile.query.order_by(QuarantinedFile.quarantined_at.desc()).all()
