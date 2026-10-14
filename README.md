🔍 TraceX – Cybersecurity Threat Analysis Platform

TraceX is a web-based cybersecurity platform designed to analyze suspicious files, URLs, domains, and IP addresses to identify potential malware and security threats. It integrates the VirusTotal API for multi-engine threat detection and Google Gemini AI for AI-powered voice analysis that explains scan results in simple language.

🚀 Features

- File Scanning: Upload files and analyze them for potential malware.
- URL Scanning: Check suspicious URLs for malicious activity.
- Domain Analysis: Retrieve domain reputation and security information.
- IP Address Analysis: Examine IP addresses for threat intelligence.
- VirusTotal Integration: Collect scan results from multiple security vendors.
- AI Voice Analysis: Use Google Gemini AI to generate easy-to-understand threat explanations.
- WHOIS Lookup: Retrieve domain registration information, including registrar and domain age when available.
- Geolocation Information: Retrieve approximate IP geolocation details when available.
- Scan History and Collections: Organize and access saved scan results.
- Security Enhancements: Includes basic rate limiting and HTTP security headers.
- Responsive Interface: A modern dark-themed dashboard for viewing security reports.

🛠️ Technologies Used

Technology| Purpose
Python| Backend development
Flask| Web application framework
Flask-CORS| Cross-origin request handling
VirusTotal API v3| Threat intelligence and malware analysis
Google Gemini API| AI-generated voice narration
HTML, CSS, JavaScript| Frontend interface
Python-WHOIS| Domain registration lookup
Python Dotenv| Environment variable management

📁 Project Structure

TraceX/
├── app.py                 # Flask backend server
├── index.html             # Main frontend page
├── requirements.txt       # Python dependencies
├── .env                   # API keys (keep private)
├── collections.json       # Saved collections (created at runtime)
└── README.md              # Project documentation

Adjust the filenames and folders above to match your actual GitHub repository.

⚙️ Installation and Setup

1. Clone the repository

git clone https://github.com/YOUR-USERNAME/YOUR-REPOSITORY.git
cd YOUR-REPOSITORY

Replace the repository URL with your actual GitHub repository URL.

2. Create a virtual environment

python -m venv venv

Activate it:

Windows

venv\Scripts\activate

Linux / macOS

source venv/bin/activate

3. Install dependencies

pip install -r requirements.txt

4. Configure API keys

Create a ".env" file in the project directory:

VT_API_KEY=your_virustotal_api_key
GEMINI_KEY=your_google_gemini_api_key

Obtain API keys from:

- "VirusTotal" (https://www.virustotal.com/gui/my-apikey)
- "Google AI Studio" (https://aistudio.google.com/)

Important: Never upload your real API keys or ".env" file to GitHub. Add ".env" to ".gitignore".

5. Run the application

python app.py

Open your browser and visit:

http://localhost:8080

🔎 How It Works

1. Select a file, URL, or search option in the TraceX interface.
2. Submit the target for analysis.
3. The Flask backend communicates with the VirusTotal API.
4. TraceX processes the returned scan results and displays security vendor detections.
5. For supported domains, URLs, and IP addresses, additional metadata may be retrieved.
6. Use the AI Voice feature to hear a plain-language explanation of the threat assessment.

🔐 Security and Privacy

- Keep all API keys private and store them in environment variables.
- Use HTTPS and appropriate access controls when deploying publicly.
- The current rate limiter uses in-memory storage and is intended for basic protection.
- Uploaded files and submitted URLs may be shared with VirusTotal for analysis. Review the provider's privacy terms before submitting sensitive data.
- Do not treat a clean scan as proof that a file or URL is completely safe.

⚠️ Disclaimer

TraceX is intended for educational purposes, cybersecurity awareness, and authorized security analysis. Scan results are based on available threat intelligence and may contain false positives or false negatives. Always verify findings before making security decisions.

👨‍💻 Author

Department: CSE – Cyber Security
Institution: St. Joseph's Institute of Technology, Chennai, OMR

---

⭐ If you find this project useful, consider giving the repository a star!
