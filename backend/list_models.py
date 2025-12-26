import google.generativeai as genai
from config import get_settings
import os

# Load settings
settings = get_settings()

print(f"Using API Key: {settings.gemini_api_key[:5]}...{settings.gemini_api_key[-5:]}")

try:
    genai.configure(api_key=settings.gemini_api_key)
    
    print("Listing available models...")
    for m in genai.list_models():
        if 'generateContent' in m.supported_generation_methods:
            print(f"- {m.name}")
            
except Exception as e:
    print(f"Error: {e}")
