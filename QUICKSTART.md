# Windows Quick Start Guide 🚀

Follow these simple steps to get the AI Security Scanner running on your Windows machine.

## 📋 Prerequisites

Before you begin, make sure you have:

1.  **Python 3.8+**: [Download Python](https://www.python.org/downloads/windows/) (Check "Add Python to PATH" during installation)
2.  **MongoDB**: [Download MongoDB Community Server](https://www.mongodb.com/try/download/community) and install it.
3.  **WordPress**: A local WordPress installation (e.g., using XAMPP, WAMP, or LocalWP).

---

## 🛠️ Step 1: Set Up and Run the Backend

Open **PowerShell** or **Command Prompt** and follow these steps:

### 1. Navigate to the backend directory
```powershell
cd ai-security-scanner\backend
```

### 2. Create a virtual environment
```powershell
python -m venv venv
```

### 3. Activate the virtual environment
```powershell
.\venv\Scripts\activate
```
*(You should see `(venv)` appear at the start of your command line)*

### 4. Install dependencies
```powershell
pip install -r requirements.txt
```

### 5. Configure Environment Variables
Copy the example file to a new `.env` file:
```powershell
copy .env.example .env
```
Open `.env` in a text editor (like Notepad) and add your **Gemini API Key**. You can get one from [Google AI Studio](https://makersuite.google.com/app/apikey).

### 6. Start the Server
```powershell
uvicorn main:app --reload       #uvicorn main:app --reload --host 0.0.0.0 --port [port_number](if you want to change the port)
```

✅ **Success!** Your backend is now running at `http://localhost:8000`.
*Keep this terminal window open.*

---

## 🔌 Step 2: Install the WordPress Plugin

### 1. Copy the Plugin
Copy the entire `ai-security-scanner` folder to your WordPress plugins directory.
*Example path:* `C:\xampp\htdocs\wordpress\wp-content\plugins\`

### 2. Activate the Plugin
1.  Log in to your **WordPress Admin Dashboard**.
2.  Go to **Plugins** > **Installed Plugins**.
3.  Find **AI-Powered Security Scanner** and click **Activate**.

### 3. Configure Settings
1.  In the WordPress sidebar, go to **Security Scanner** > **Settings**.
2.  Ensure the **API URL** is set to `http://localhost:[port_number]`.
3.  Click **Save Settings** and then **Test Connection** to confirm everything is working.

---

## 🚀 Step 3: Run Your First Scan

1.  Go to **Security Scanner** > **Dashboard**.
2.  Click the **Start Security Scan** button.
3.  Wait for the AI to analyze your site and provide recommendations!

---

**Need Help?**
If you encounter issues, check that:
*   MongoDB is running (Task Manager > Services > MongoDB).
*   The backend terminal is still open and running.
*   Your API key is correct in `.env`.
