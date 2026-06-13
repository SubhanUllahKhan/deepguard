import os
from app import app
from analysis.quarantine_manager import QuarantineManager
from database.models import db, User
from bson.objectid import ObjectId

with app.app_context():
    from app import mongo_client
    collection = mongo_client.db['analysis_results']
    # Get any recent successful analysis
    result = collection.find_one({'analysis_status': 'success'})
    if not result:
        print("No successful analysis found")
        exit(1)
        
    print(f"Testing on analysis {result['_id']}")
    stored_filename = result.get('stored_filename')
    file_path = os.path.join(app.config['UPLOAD_FOLDER'], stored_filename)
    
    if not os.path.exists(file_path):
        print(f"File not found on disk: {file_path}")
        # touch it just to test rename
        with open(file_path, 'w') as f:
            f.write("test")
        print("Created dummy file")
        
    manager = QuarantineManager()
    
    user = User.query.first()
    user_id = user.id if user else None
    
    try:
        q_file = manager.quarantine_file(
            file_path,
            result.get('filename', 'unknown'),
            result.get('file_hash'),
            user_id=user_id,
            reason="Test"
        )
        print("Quarantine successful! ID:", q_file.id)
    except Exception as e:
        print(f"Quarantine failed with exception: {e}")
        import traceback
        traceback.print_exc()
