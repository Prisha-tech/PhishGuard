🛡️ PhishGuard
Machine Learning-Based Phishing URL Detection

PhishGuard is a web-based cybersecurity application that uses Machine Learning to identify potentially phishing URLs and distinguish them from legitimate URLs. It combines a Random Forest classification model with URL-based suspicious pattern detection and personalized website protection lists.

The application provides an interactive dashboard where users can scan URLs, view scan results, monitor activity and manage their own trusted and flagged websites.


📌 Table of Contents

- Project Overview
- Objectives
- Key Features
- Machine Learning Model
- Model Evaluation
- System Architecture
- Technology Stack
- Project Structure
- Installation and Setup
- API Endpoints
- Database Design
- Limitations
- Future Enhancements
- Disclaimer
- Author


📖 Project Overview

Phishing is a type of cyberattack in which attackers create deceptive websites or URLs to trick users into revealing sensitive information such as passwords, banking details and personal data.

PhishGuard aims to help users identify potentially malicious URLs through machine learning-based classification.

The system uses a Random Forest Classifier, trained on the UCI Phishing Websites Dataset, to classify URLs into two categories:

- Phishing (1): The URL is classified as potentially phishing.
- Legitimate (0): The URL is classified as legitimate by the model.

In addition to machine learning, PhishGuard includes a rule-based suspicious pattern detector and a personalized Protection Center.


🎯 Project Objectives

- Develop a machine learning-based phishing URL detection system.
- Identify suspicious URL characteristics.
- Classify URLs as phishing or legitimate.
- Display the model's estimated phishing probability.
- Provide users with a personal trusted and flagged website management system.
- Maintain scan history and dashboard analytics.
- Implement secure user authentication and account-level data isolation.

✨ Key Features

1. User Authentication
- User registration and login.
- Password hashing.
- JWT-based authentication.
- Protected API endpoints.
- User-specific data access.

2. URL Scanner
- Accepts HTTP and HTTPS URLs.
- Validates and normalizes submitted URLs.
- Extracts URL-based features.
- Uses a trained Random Forest model for classification.
- Displays the prediction and estimated phishing probability.

3. Suspicious Pattern Detection
The application checks for suspicious characteristics such as:
- Multiple hyphens in the hostname.
- Suspicious keywords such as login, verify, secure and free.
- Unusually long URLs.
- IP addresses used instead of domain names.
These checks are separate from the machine learning prediction and can display warnings even when the model predicts a URL as legitimate.

4. Protection Center
Users can maintain two personal website lists:
- Trusted Websites: Websites saved as trusted by the user.
- Flagged Websites: Websites saved as suspicious by the user.
The application checks these lists before running the machine learning model.
Flagged entries take priority if a domain appears in both lists. Domain matching also supports comparisons between URLs with different paths and common `www` variations.

5. Dashboard and Analytics
- Total number of scans.
- Phishing and legitimate scan statistics.
- Phishing percentage.
- Recent scan activity.
- Daily scanning activity.

6. Scan History
- Saves machine learning scan results.
- Stores the scanned URL and prediction.
- Records phishing probability and model information.
- Displays suspicious pattern warnings in recent activity.

🤖 Machine Learning Model

PhishGuard uses the Random Forest Classifier, a supervised ensemble learning algorithm.
Random Forest builds multiple Decision Trees and combines their predictions to produce a final classification.

Dataset
UCI Phishing Websites Dataset
- Source: UCI Machine Learning Repository
- Dataset ID: 327
- Dataset records: 11,055
- Features: 30
- Problem type: Binary Classification

Dataset: https://archive.ics.uci.edu/dataset/327/phishing+websites

Input Features

The model uses 30 features representing URL and website characteristics.
Examples include:
Feature                                              Description
having_ip_address                                    Checks whether an IP address is used
url_length                                           Measures URL length
shortining_service                                   Detects URL shortening services
having_at_symbol                                     Checks for the @ symbol
double_slash_redirecting                            Checks double slash redirection patterns
prefix_suffix                                        Checks hyphens in the domain
having_sub_domain                                    Examines subdomain structure
sslfinal_state                                       HTTPS-related indicator
domain_registration_length                           Domain registration duration
age_of_domain                                        Domain age
web_traffic                                          Website traffic information
google_index                                         Search engine indexing information

Prediction Classes
Class                                                Prediction
0                                                    Legitimate
1                                                    Phishing

The trained model and supporting feature files are loaded using Joblib.
- phishing_model.pkl
- feature_names.pkl
- feature_medians.pkl

📊 Model Evaluation

The Random Forest model achieved the following results during held-out dataset evaluation:
Evaluation Metric                                 Score 
Accuracy                                          94.02%
Precision                                         95.56%
Recall                                            92.72%
F1-Score                                          94.12%
ROC-AUC                                           0.9845

Metric Explanation

- Accuracy: Percentage of total predictions that were correct.
- Precision: Measures how many predicted phishing URLs were actually phishing.
- Recall: Measures how many actual phishing URLs were correctly identified.
- F1-Score: Harmonic balance between precision and recall.
- ROC-AUC: Measures the model's ability to distinguish between the two classes.

Important Evaluation Note: The 94.02% accuracy represents the model's performance on a held-out evaluation dataset. It is not a measured guarantee of live URL scanning accuracy. The current live feature extraction calculates 12 URL-related features and uses training-set median values for 18 unavailable website-related features. Some calculated features are approximations.

🏗️ System Architecture

PhishGuard follows a frontend-backend-database architecture.
1. Frontend: Users enter URLs and view results through the React interface.
2. Backend: FastAPI validates requests and manages application logic.
3. Protection Center: Checks the authenticated user's trusted and flagged website entries.
4. Feature Extraction: Creates the 30 input features required by the model.
5. Machine Learning: Random Forest generates the classification and probability.
6. Suspicious Pattern Detection: Applies additional rule-based checks.
7. Database: MySQL stores user accounts, scan history and protection entries.
8. Response: The backend returns results to the frontend.

🛠️ Technology Stack

Category                                              Technologies 
Programming Language                                  Python, JavaScript 
Frontend                                              React.js, Vite 
Backend                                               FastAPI 
Machine Learning                                      Scikit-learn
Data Processing                                       Pandas
Model Storage                                         Joblib
Database                                              MySQL
Authentication                                        JWT, Password Hashing
URL Processing                                        urllib, tldextract
API Testing                                           Swagger UI
Development Environment                               Visual Studio Code

📂 Project Structure

Phishing_URL_Detection/
│
├── backend/
│   ├── main.py
│   ├── auth.py
│   ├── database.py
│   ├── .env
│   └── venv/
│
├── frontend/
│   ├── src/
│   │   ├── App.jsx
│   │   ├── App.css
│   │   └── ...
│   ├── package.json
│   └── ...
│
├── phishing_model.pkl
├── feature_names.pkl
├── feature_medians.pkl
├── requirements.txt
├── .gitignore
└── README.md

⚙️ Installation and Setup

Prerequisites
Install the following before running the project:
- Python 3.10 or compatible version.
- Node.js and npm.
- MySQL Server.
- MySQL Workbench (recommended).
- Git.

Step 1: Clone the Repository
git clone https://github.com/Prisha-tech/PhishGuard.git

Navigate into the project directory:
cd PhishGuard

Step 2: Configure the Database
1. Start MySQL Server.
2. Open MySQL Workbench.
3. Create the database:
CREATE DATABASE phishguard_db;
4. Create the required tables: `users`, `scan_history` and `protection_entries`.
Use the table definitions and foreign-key relationships from the project's database implementation.

Step 3: Configure Backend Environment Variables
Navigate to the backend folder:
cd backend

Create a `.env` file:
DB_HOST=localhost
DB_USER=your_mysql_username
DB_PASSWORD=your_mysql_password
DB_NAME=phishguard_db
JWT_SECRET_KEY=your_random_secret_key

Replace the example values with your own private credentials.
Never upload `.env` to GitHub.

Step 4: Create a Python Virtual Environment
python -m venv venv

Activate it on Windows PowerShell:
.\venv\Scripts\Activate.ps1

Step 5: Install Backend Dependencies
Install the required packages:
pip install fastapi "uvicorn[standard]" mysql-connector-python python-dotenv scikit-learn==1.6.1 pandas numpy joblib pwdlib tldextract python-multipart

Step 6: Start the Backend
From the backend folder, run:
python -m uvicorn main:app --reload --port 8000

Backend URL:
http://127.0.0.1:8000

Swagger API documentation:
http://127.0.0.1:8000/docs

Step 7: Install Frontend Dependencies
Open a new terminal:
cd frontend

Install packages:
npm install

Step 8: Start the Frontend
npm run dev

Frontend URL:
http://localhost:5173

PhishGuard should now be available in your browser.

🔗 API Endpoints

The backend provides the following REST API endpoints:

Method         Endpoint                            Description
POST           /api/auth/register                  Register a user 
POST           /api/auth/login                     Authenticate a user
GET            /api/auth/me                        Get current user details
POST           /api/scan                           Scan a URL 
GET            /api/dashboard/analytics            Retrieve dashboard analytics 
GET            /api/protection/entries             Retrieve protection lists 
POST           /api/protection/entries             Add a trusted or flagged website 
DELETE         /api/protection/entries/{entry_id}  Remove a protection entry 
GET            /api/health                         Check backend health 

Authenticated endpoints require a valid JWT Bearer token.

🗄️ Database Design

PhishGuard uses MySQL with three main tables.
1. users
Stores registered user information, password hashes, roles and account status.

2. scan_history
Stores:
- User ID
- Scanned URL
- Prediction
- Classification result
- Phishing probability
- Model name
- Feature values
- Scan timestamp

3. protection_entries
Stores:
- Entry ID
- User ID
- Website URL
- Entry type (`allowlist` or `blocklist`)
- Creation timestamp

User-specific database queries ensure that users can access and manage only their own records.

⚠️ Limitations

- The current live scanner does not collect all 30 original model features.
- Eighteen unavailable features are filled using training-set median values.
- Some URL-based feature calculations are approximations.
- Suspicious pattern detection uses predefined rules and is not a separate trained ML model.
- A legitimate prediction does not guarantee that a website is safe.
- A trusted website entry represents the user's preference, not a verified security assessment.
- The model's dataset evaluation accuracy does not establish real-world live scanning accuracy.

🚀 Future Enhancements

Potential improvements include:
- More comprehensive webpage and domain feature extraction.
- Integration with trusted threat intelligence and reputation services.
- Regular model evaluation and retraining with updated datasets.
- Browser extension integration for real-time URL warnings.
- Improved phishing detection using additional machine learning techniques.
- More advanced reporting and analytics.
- Safe automated validation of domain reputation without exposing users to suspicious webpages.

⚖️ Disclaimer

PhishGuard is an academic cybersecurity project developed for educational and research purposes.

Its predictions are preliminary indicators and should not be treated as a definitive security assessment. The application does not guarantee that a website classified as legitimate is safe.

Users should avoid entering sensitive information on websites they do not trust.

👩‍💻 Author

Prisha Boddupally

B.Tech – Artificial Intelligence and Machine Learning

GitHub: https://github.com/Prisha-tech

Project: PhishGuard – Machine Learning-Based Phishing URL Detection

⭐ If you find this project useful, consider giving the repository a star!
