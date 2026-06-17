# SentinelQuery – SQL Injection Detector (Streamlit App)

SentinelQuery is a lightweight SQL Injection detection tool built using Python and Streamlit.
It analyzes HTTP parameters and flags suspicious SQL injection patterns.

## 🚀 Features
- Real‑time SQL injection detection
- Clean Streamlit UI
- Offline, local‑first
- Easy to extend

## 📦 Installation

### 1. Clone the repository
git clone https://github.com/<your-username>/SentinelQuery.git
cd SentinelQuery

### 2. Create a virtual environment
python -m venv venv
venv\Scripts\activate

### 3. Install dependencies
pip install -r requirements.txt

## ▶️ Run the App
streamlit run app.py

## 📸 Screenshot
Place your UI screenshot inside:
screenshots/ui.png

## 🛠️ How It Works
SentinelQuery checks for SQL injection patterns such as:
- ' OR '1'='1
- UNION SELECT
- DROP TABLE
- -- comments

## 📄 License
MIT License
