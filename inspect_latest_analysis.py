import pymongo
import json
from datetime import datetime
import os

# Connect to Mongo
client = pymongo.MongoClient("mongodb://localhost:27017/")
db = client['virus_detection']
collection = db['analysis_results']

def inspect_latest():
    # Get latest
    doc = collection.find_one(sort=[('created_at', -1)])
    
    if not doc:
        print("No analysis found.")
        return

    print(f"ID: {doc.get('_id')}")
    print(f"Filename: {doc.get('filename')}")
    print(f"Risk Score: {doc.get('risk_score')}")
    
    print("\n--- CUCKOO ANALYSIS ---")
    cuckoo = doc.get('cuckoo_analysis')
    if cuckoo:
        print(f"Type: {type(cuckoo)}")
        if isinstance(cuckoo, dict):
             print(f"Keys: {list(cuckoo.keys())}")
             if 'error' in cuckoo:
                 print(f"ERROR: {cuckoo['error']}")
             if 'info' in cuckoo:
                 print(f"Score: {cuckoo['info'].get('score')}")
             if 'status' in cuckoo:
                 print(f"Status: {cuckoo['status']}")
    else:
        print("MISSING")

    print("\n--- CAPA ANALYSIS ---")
    capa = doc.get('capa_analysis')
    print(json.dumps(capa, default=str, indent=2)[:500] if capa else "MISSING") # Truncate

if __name__ == "__main__":
    inspect_latest()
