import json
from datetime import datetime
from services.ai_analyzer import json_serial

def test_json_serial():
    data = {
        "timestamp": datetime.now(),
        "scan_id": "123"
    }
    
    try:
        json_str = json.dumps(data, default=json_serial, indent=2)
        print("SUCCESS: JSON serialization worked")
        print(json_str)
    except Exception as e:
        print(f"FAILED: {e}")

if __name__ == "__main__":
    test_json_serial()
