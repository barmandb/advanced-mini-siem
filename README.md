# 🛡️ Advanced Mini SIEM Dashboard

A Flask-based **Security Information and Event Management (SIEM)** dashboard that analyzes log files to detect suspicious activities such as brute-force attacks, SQL injection attempts, and scanning behavior.

This project simulates how real-world SOC (Security Operations Center) systems monitor and analyze logs for threats.

---

## 🚀 Features

* 📂 Upload and analyze log files
* 🔍 Detect security threats:

  * Brute-force login attempts
  * SQL Injection patterns
  * Excessive 404 scanning activity
  * Suspicious tool signatures (e.g., sqlmap, nmap)
* 📊 Dashboard with alert severity visualization
* 📈 Timeline chart of events
* 🕒 Scan history tracking
* 📄 Download reports:

  * JSON format
  * CSV format
* 🎯 Filter alerts by type
* 🌐 Clean and modern UI

---

## 🧰 Tech Stack

* **Backend:** Python, Flask
* **Frontend:** HTML, CSS, JavaScript
* **Visualization:** Chart.js
* **Data Handling:** JSON, CSV

---

## 📸 Screenshots

### 🏠 Dashboard

![Dashboard](screenshots/dashboard.png)

### 📊 Results Page

![Results](screenshots/results.png)

![Results].<img width="1365" height="767" alt="results (2)" src="https://github.com/user-attachments/assets/441de865-7c43-463d-a83e-dc57296bb5aa" />



---

## ⚙️ Installation & Setup

```bash
# Clone the repository
git clone https://github.com/YOUR_USERNAME/advanced-mini-siem.git

# Navigate into project
cd advanced-mini-siem

# Install dependencies
pip install -r requirements.txt

# Run the application
python app.py
```

Open in browser:

```
http://127.0.0.1:5003
```

---

## 📁 Project Structure

```
advanced-mini-siem/
├── app.py
├── analyzer.py
├── requirements.txt
├── history.json
├── uploads/
├── exports/
├── static/
│   └── style.css
├── templates/
│   ├── index.html
│   ├── results.html
│   └── history.html
└── screenshots/
```

---

## 📄 Sample Log Input

192.168.1.10 - - [15/Apr/2026:10:00:01] "POST /login HTTP/1.1" 401
192.168.1.10 - - [15/Apr/2026:10:00:05] "POST /login HTTP/1.1" 401
192.168.1.10 - - [15/Apr/2026:10:00:08] "POST /login HTTP/1.1" 401
192.168.1.10 - - [15/Apr/2026:10:00:11] "POST /login HTTP/1.1" 401
192.168.1.10 - - [15/Apr/2026:10:00:15] "POST /login HTTP/1.1" 401
Failed password for invalid user admin from 192.168.1.10 port 22 ssh2
Failed password for invalid user test from 192.168.1.10 port 22 ssh2
10.0.0.5 - - [15/Apr/2026:10:01:01] "GET /unknown HTTP/1.1" 404
10.0.0.5 - - [15/Apr/2026:10:01:02] "GET /missing HTTP/1.1" 404
10.0.0.5 - - [15/Apr/2026:10:01:03] "GET /hidden HTTP/1.1" 404
10.0.0.5 - - [15/Apr/2026:10:01:04] "GET /a HTTP/1.1" 404
10.0.0.5 - - [15/Apr/2026:10:01:05] "GET /b HTTP/1.1" 404
10.0.0.5 - - [15/Apr/2026:10:01:06] "GET /c HTTP/1.1" 404
10.0.0.5 - - [15/Apr/2026:10:01:07] "GET /d HTTP/1.1" 404
10.0.0.5 - - [15/Apr/2026:10:01:08] "GET /e HTTP/1.1" 404
10.0.0.5 - - [15/Apr/2026:10:01:09] "GET /f HTTP/1.1" 404
10.0.0.5 - - [15/Apr/2026:10:01:10] "GET /g HTTP/1.1" 404
172.16.0.9 - - [15/Apr/2026:10:02:01] "GET /product?id=1' OR 1=1 HTTP/1.1" 200
172.16.0.9 - - [15/Apr/2026:10:02:02] "GET /search?q=UNION SELECT password FROM users HTTP/1.1" 200

## ⚠️ Disclaimer

This project is intended for **educational purposes only**.
Use only authorized and safe log data for testing.

---

## 🎯 Resume Highlight

> Developed an advanced SIEM dashboard using Flask to analyze logs and detect security threats such as brute-force attacks, SQL injection, and scanning activity, with alert visualization, history tracking, and report generation.

---

## 👨‍💻 Author

**Dibyendu Barman**
