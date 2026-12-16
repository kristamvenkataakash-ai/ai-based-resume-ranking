# AI-Based Resume Ranking and Candidate Filtering Platform

A cloud-ready, beginner-friendly **Python Flask + HTML/CSS/JS + AWS Boto3** platform for automated resume parsing, AI-based candidate scoring, dynamic filtering, upload history tracking, Amazon SNS recruiter alerts, and an interactive AI recruiter chatbot.

## Folder Structure

```text
ai-resume-ranking-flask/
├── app.py                  # Flask backend, auth (JWT + bcrypt), AI ranking engine, Boto3 AWS clients
├── requirements.txt        # Python dependencies
├── DOCUMENTATION.md        # Full documentation, DynamoDB table design, AWS Console setup & EC2 guide
├── README.md               # Quick start instructions
└── templates/              # All HTML, CSS, and JS files (no static/ folder)
    ├── index.html
    ├── login.html
    ├── register.html
    ├── dashboard.html
    └── jobs.html
```

## Quick Start (Local Development)

1. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```
2. Run the Flask server:
   ```bash
   python app.py
   ```
3. Open `http://127.0.0.1:5000` in your browser.
   - Sign in with the pre-seeded demo recruiter (`recruiter@talentai.cloud` / `Recruiter@123`) or register a new account.
   - Without AWS credentials configured, the app automatically runs in **Local Demo Mode** (`local_db.json`) with sample jobs and candidates pre-loaded.
   - When AWS credentials (or an EC2 IAM Role) and the 4 DynamoDB tables are ready, set `USE_AWS_STORAGE=true` (or leave `auto`) to persist directly to **Amazon DynamoDB** and send **Amazon SNS** alerts.

See [DOCUMENTATION.md](DOCUMENTATION.md) for complete DynamoDB table creation instructions, IAM policies, SNS setup, and EC2 deployment steps.
