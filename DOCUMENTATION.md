# AI-Based Resume Ranking and Candidate Filtering Platform

Complete technical and beginner-friendly documentation for the **AI-Based Resume Ranking and Candidate Filtering Platform** built with **Python Flask**, **HTML/CSS/JavaScript**, and **AWS Services (Amazon DynamoDB, Amazon SNS, AWS IAM, Amazon S3, and Amazon EC2)** via **Boto3**.

---

## 1. Project Overview & Detailed Objectives

### Project Overview
Recruiting teams process large volumes of candidate resumes across multiple roles. This platform provides a centralized, cloud-ready web application where recruiters can register and log in securely (using **bcrypt** password hashing and **JWT** authentication), define job postings with weighted skill requirements, upload resumes (supporting direct browser upload as well as **Amazon S3** pre-signed URLs), automatically parse and score candidates using an AI-inspired NLP/keyword-and-experience matching engine, filter and rank candidates on an interactive dashboard, track centralized upload history, receive real-time **Amazon SNS** alerts for top candidates and shortlist events, and query an interactive **Recruiter Chatbot Assistant**.

### Detailed Objectives
1. **Secure Recruiter Access**: Implement registration and login using `bcrypt` password hashing and `HS256` JSON Web Tokens (`JWT`).
2. **Automated Resume Parsing & AI Scoring**: Extract candidate contact details, years of experience, education, and technical/domain skills from uploaded resumes (`.txt`, `.md`, `.docx`, `.pdf`, or raw text) and compute a transparent 0–100 Match Score.
3. **Interactive Candidate Filtering & Ranking**: Enable recruiters to filter applicants by job role, minimum AI score, required skills, years of experience, pipeline status, and keyword search.
4. **Centralized Cloud Data & Audit History**: Persist users, job postings, candidate evaluations, and upload history in **Amazon DynamoDB** via **Boto3** (with an automatic local JSON fallback for zero-config local testing).
5. **Real-Time Recruiter Notifications**: Integrate **Amazon SNS** to publish instant email/SMS alerts when high-scoring candidates apply or when candidates are shortlisted or moved to interview.
6. **Least-Privilege Security & Cloud Hosting**: Follow **AWS IAM** best practices (IAM Role / least-privilege policy) and provide production-ready **Amazon EC2** deployment support.
7. **Recruiter AI Chatbot Assistant**: Provide an embedded conversational assistant that answers natural-language questions about top candidates, skill gaps, score breakdowns, and pipeline metrics.

---

## 2. Problem Statement

Recruiters receive hundreds or thousands of resumes for every open position, making manual screening slow, repetitive, inconsistent, and prone to human error. Traditional hiring trackers often lack:
- Instant automated skill extraction and objective candidate ranking against job criteria.
- Centralized candidate evaluation history and audit logs.
- Real-time recruiter notifications when high-fit talent arrives.
- An intuitive assistant to quickly compare candidates and surface hiring insights.

This platform solves those challenges with a lightweight, scalable Flask + AWS architecture that automates resume screening, safely stores candidate records in DynamoDB, sends real-time SNS notifications, and gives recruiters fast, actionable insights through a modern web dashboard and chatbot.

---

## 3. Targeted Skills & Technology Stack

| Layer | Technologies & Targeted Skills |
|---|---|
| **Frontend** | HTML5, CSS3 (Responsive Flexbox/Grid, Modern SaaS UI), Vanilla JavaScript (Fetch API, Canvas/SVG Charts, Modal & Chatbot UI) — embedded directly inside `templates/` |
| **Backend** | Python 3, Flask, RESTful JSON APIs, Resume Text Extraction, NLP/Weighted Scoring Engine |
| **Authentication & Security** | `bcrypt` Password Hashing, `PyJWT` / HS256 JWT Tokens, Role-Based Session Control, AWS IAM Least-Privilege Policies |
| **Cloud & Database (Boto3)** | Amazon DynamoDB (NoSQL Modeling), Amazon SNS (Pub/Sub Notifications), AWS IAM (Identity & Access Verification), Amazon S3 (Pre-signed URLs), Amazon EC2 (Linux Hosting, Gunicorn, Systemd) |

---

## 4. System Architecture

```text
+-------------------------------------------------------------------+
|                     Recruiter Browser (HTML/CSS/JS)               |
|  templates/index.html | login.html | register.html | dashboard    |
+---------------------------------+---------------------------------+
                                  | HTTPS / REST API (JWT Auth)
                                  v
+-------------------------------------------------------------------+
|               Amazon EC2 Instance (Python Flask: app.py)          |
|  - Auth Service (bcrypt + JWT)                                    |
|  - Resume Parser & AI Ranking Engine                              |
|  - Candidate Filtering & Upload History API                       |
|  - AI Recruiter Chatbot Engine                                    |
|  - Boto3 AWS Integration Layer (IAM Instance Profile / Env Keys)  |
+----+-------------------+-------------------+-------------------+--+
     |                   |                   |                   |
     v                   v                   v                   v
+----------+       +-----------+       +-----------+       +-----------+
| Amazon   |       | Amazon    |       | Amazon    |       | AWS IAM   |
| DynamoDB |       | SNS       |       | S3        |       | & STS     |
| 4 Tables |       | Alerts    |       | Presigned |       | Identity  |
+----------+       +-----------+       +-----------+       +-----------+
```

---

## 5. Folder Structure

Strictly organized without a separate `static/` folder:

```text
ai-resume-ranking-flask/
├── app.py                   # Complete Flask backend, AI ranking engine, JWT/bcrypt auth, and Boto3 AWS integrations
├── requirements.txt         # Python package dependencies
├── DOCUMENTATION.md         # Complete project documentation & AWS setup guide
├── README.md                # Quick-start guide
└── templates/               # All HTML templates with inline CSS & JavaScript
    ├── index.html           # Landing page, project overview, AWS architecture, and quick navigation
    ├── login.html           # Recruiter sign-in page (JWT + bcrypt)
    ├── register.html        # Recruiter registration page
    ├── dashboard.html       # Main workspace: Resume upload, AI ranking, candidate filtering, upload history, analytics & chatbot
    └── jobs.html            # Job postings manager + AWS DynamoDB/SNS/IAM live connection monitor
```

---

## 6. DynamoDB Database Design

This platform uses **4 dedicated Amazon DynamoDB tables** tailored to resume screening, candidate ranking, job criteria, and upload audit trails.

| # | Table Name | Partition Key (Type) | Sort Key | Purpose & Key Attributes |
|---|---|---|---|---|
| 1 | `ResumePlatform_Users` | `user_id` (`S` - String) | None | Stores registered recruiters (`email`, `full_name`, `role`, `password_hash`, `created_at`). |
| 2 | `ResumePlatform_Jobs` | `job_id` (`S` - String) | None | Stores open job roles & AI scoring rules (`title`, `department`, `required_skills`, `preferred_skills`, `min_experience`, `description`, `status`, `created_by`, `created_at`). |
| 3 | `ResumePlatform_Candidates` | `candidate_id` (`S` - String) | None | Stores parsed candidate resumes & AI scores (`job_id`, `job_title`, `name`, `email`, `phone`, `experience_years`, `education`, `skills`, `matched_skills`, `missing_skills`, `ai_score`, `rank_tier`, `ai_summary`, `status`, `s3_key`, `filename`, `uploaded_by`, `created_at`). |
| 4 | `ResumePlatform_UploadHistory` | `upload_id` (`S` - String) | None | Stores centralized upload & processing audit history (`candidate_id`, `job_id`, `filename`, `storage_mode`, `s3_key`, `ai_score`, `processing_status`, `uploaded_by`, `uploaded_at`). |

---

## 7. Step-by-Step Instructions: Create DynamoDB Tables Manually in AWS Console

Follow these beginner-friendly steps for each of the 4 tables:

1. Sign in to the **AWS Management Console** and select your preferred region (for example, `us-east-1` or `ap-south-1`).
2. Search for **DynamoDB** in the top search bar and open the **Amazon DynamoDB** service console.
3. Click **Tables** in the left navigation menu, then click **Create table**.
4. Create each table using the exact details below:

### Table 1: `ResumePlatform_Users`
- **Table name**: `ResumePlatform_Users`
- **Partition key**: `user_id` (Select data type: **String**)
- **Sort key**: Leave blank
- **Table settings**: Select **Default settings** (or **Customize settings** -> **On-demand** capacity mode to pay only per request)
- Click **Create table**.

### Table 2: `ResumePlatform_Jobs`
- **Table name**: `ResumePlatform_Jobs`
- **Partition key**: `job_id` (Select data type: **String**)
- **Sort key**: Leave blank
- **Table settings**: Default / On-demand
- Click **Create table**.

### Table 3: `ResumePlatform_Candidates`
- **Table name**: `ResumePlatform_Candidates`
- **Partition key**: `candidate_id` (Select data type: **String**)
- **Sort key**: Leave blank
- **Table settings**: Default / On-demand
- **Optional Secondary Index (Recommended for large scale)**:
  - Index name: `job_id-index`, Partition key: `job_id` (`String`)
- Click **Create table**.

### Table 4: `ResumePlatform_UploadHistory`
- **Table name**: `ResumePlatform_UploadHistory`
- **Partition key**: `upload_id` (Select data type: **String**)
- **Sort key**: Leave blank
- **Table settings**: Default / On-demand
- Click **Create table**.

Wait until all 4 tables show **Active** status.

---

## 8. AWS SNS, IAM & S3 Setup Guide

### A. Create an Amazon SNS Topic (for Recruiter Alerts)
1. Open **Amazon SNS** in the AWS Console.
2. Click **Topics** -> **Create topic**.
3. Choose **Standard**, set **Name** to `ResumePlatformAlerts`, and click **Create topic**.
4. Copy the **Topic ARN** (e.g., `arn:aws:sns:us-east-1:123456789012:ResumePlatformAlerts`).
5. Click **Create subscription**:
   - **Protocol**: `Email`
   - **Endpoint**: Your recruiter email address
6. Open your email inbox and click **Confirm subscription**.

### B. Create an AWS IAM Role / Policy (Least Privilege)
Attach the following IAM policy to your EC2 IAM Role (recommended) or IAM User:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "DynamoDBAccess",
      "Effect": "Allow",
      "Action": [
        "dynamodb:PutItem",
        "dynamodb:GetItem",
        "dynamodb:UpdateItem",
        "dynamodb:DeleteItem",
        "dynamodb:Scan",
        "dynamodb:Query",
        "dynamodb:DescribeTable"
      ],
      "Resource": [
        "arn:aws:dynamodb:*:*:table/ResumePlatform_Users",
        "arn:aws:dynamodb:*:*:table/ResumePlatform_Jobs",
        "arn:aws:dynamodb:*:*:table/ResumePlatform_Candidates",
        "arn:aws:dynamodb:*:*:table/ResumePlatform_UploadHistory"
      ]
    },
    {
      "Sid": "SNSPublishAccess",
      "Effect": "Allow",
      "Action": [
        "sns:Publish",
        "sns:GetTopicAttributes"
      ],
      "Resource": "arn:aws:sns:*:*:ResumePlatformAlerts"
    },
    {
      "Sid": "S3PresignedUploadAccess",
      "Effect": "Allow",
      "Action": [
        "s3:PutObject",
        "s3:GetObject"
      ],
      "Resource": "arn:aws:s3:::your-resume-bucket-name/*"
    }
  ]
}
```

### C. Optional Amazon S3 Bucket (for Pre-Signed URL Storage)
1. Open **Amazon S3** -> **Create bucket** (e.g., `ai-resume-platform-uploads-<unique-id>`).
2. Keep **Block all public access** enabled (pre-signed URLs securely grant temporary access).
3. Under **Permissions -> Cross-origin resource sharing (CORS)**, allow `PUT` and `POST` from your app origin if uploading directly from the browser.

---

## 9. How `app.py` Connects to AWS via Boto3

In `app.py`, Boto3 initializes connections using environment variables (or the EC2 Instance IAM Role automatically):

- `AWS_REGION` (default: `us-east-1`)
- `DDB_USERS_TABLE` (default: `ResumePlatform_Users`)
- `DDB_JOBS_TABLE` (default: `ResumePlatform_Jobs`)
- `DDB_CANDIDATES_TABLE` (default: `ResumePlatform_Candidates`)
- `DDB_HISTORY_TABLE` (default: `ResumePlatform_UploadHistory`)
- `SNS_TOPIC_ARN` (your SNS Topic ARN)
- `AWS_S3_BUCKET` (optional S3 bucket name for pre-signed URLs)
- `USE_AWS_STORAGE` (`auto`, `true`, or `false`): In `auto` mode, `app.py` checks if AWS credentials & DynamoDB tables are reachable; if not configured yet, it automatically runs in **Local Demo Mode** using `local_db.json` so you can test every feature immediately.

---

## 10. Amazon EC2 Deployment Guide

1. **Launch an EC2 Instance**:
   - AMI: **Ubuntu Server 22.04 LTS** or **Amazon Linux 2023**
   - Instance Type: `t3.micro` or `t3.small`
   - IAM Instance Profile: Attach the **IAM Role** created in Section 8B (no need to store access keys on disk!).
   - Security Group Inbound Rules:
     - `SSH (22)` from your IP
     - `HTTP (80)` from `0.0.0.0/0`
     - `Custom TCP (5000)` from `0.0.0.0/0` (for direct Flask/Gunicorn testing)

2. **Install Python & Dependencies on EC2**:
   ```bash
   sudo apt update && sudo apt install -y python3 python3-pip python3-venv nginx
   git clone <your-repo-url> ai-resume-ranking-flask
   cd ai-resume-ranking-flask
   python3 -m venv venv
   source venv/bin/activate
   pip install -r requirements.txt
   ```

3. **Configure Environment Variables (`.env`)**:
   ```bash
   export AWS_REGION="us-east-1"
   export USE_AWS_STORAGE="true"
   export SNS_TOPIC_ARN="arn:aws:sns:us-east-1:123456789012:ResumePlatformAlerts"
   export JWT_SECRET="replace-with-a-strong-random-secret"
   ```

4. **Run with Gunicorn**:
   ```bash
   gunicorn --workers 3 --bind 0.0.0.0:5000 app:app
   ```

5. **Run as a Background Systemd Service (`/etc/systemd/system/resume-platform.service`)**:
   ```ini
   [Unit]
   Description=AI Resume Ranking Platform (Flask + Boto3)
   After=network.target

   [Service]
   User=ubuntu
   WorkingDirectory=/home/ubuntu/ai-resume-ranking-flask
   Environment="AWS_REGION=us-east-1"
   Environment="USE_AWS_STORAGE=true"
   Environment="SNS_TOPIC_ARN=arn:aws:sns:us-east-1:123456789012:ResumePlatformAlerts"
   Environment="JWT_SECRET=change-me-in-production"
   ExecStart=/home/ubuntu/ai-resume-ranking-flask/venv/bin/gunicorn --workers 3 --bind 0.0.0.0:5000 app:app
   Restart=always

   [Install]
   WantedBy=multi-user.target
   ```
   Enable and start:
   ```bash
   sudo systemctl daemon-reload
   sudo systemctl enable resume-platform
   sudo systemctl start resume-platform
   ```

---

## 11. API Reference

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/` | Landing page (`templates/index.html`) |
| `GET` | `/login` | Login page (`templates/login.html`) |
| `GET` | `/register` | Registration page (`templates/register.html`) |
| `GET` | `/dashboard` | Recruiter dashboard (`templates/dashboard.html`) |
| `GET` | `/jobs` | Job roles & AWS status console (`templates/jobs.html`) |
| `GET` | `/health` | EC2 / Load Balancer health check |
| `POST` | `/api/auth/register` | Register a new recruiter (bcrypt + JWT) |
| `POST` | `/api/auth/login` | Authenticate user and return JWT |
| `POST` | `/api/auth/logout` | Clear active session |
| `GET` | `/api/auth/me` | Verify current JWT user |
| `GET` | `/api/jobs` | List all job postings |
| `POST` | `/api/jobs` | Create a new job posting |
| `DELETE` | `/api/jobs/<job_id>` | Delete a job posting |
| `POST` | `/api/s3/presign` | Generate an S3 pre-signed PUT URL (when S3 configured) |
| `POST` | `/api/resumes/upload` | Upload/paste a resume, parse skills, compute AI score, log history & notify SNS |
| `GET` | `/api/candidates` | Filter & rank candidates (`job_id`, `min_score`, `skill`, `min_exp`, `status`, `q`) |
| `PATCH` | `/api/candidates/<candidate_id>/status` | Update candidate status (`New`, `Shortlisted`, `Interview`, `Rejected`) & trigger SNS alert |
| `DELETE` | `/api/candidates/<candidate_id>` | Remove a candidate record |
| `GET` | `/api/history` | Fetch centralized upload history |
| `POST` | `/api/chat` | Interactive Recruiter AI Chatbot endpoint |
| `GET` | `/api/aws/status` | Check Boto3 DynamoDB, SNS, IAM, and S3 connectivity |
| `POST` | `/api/aws/test-sns` | Publish a test notification to Amazon SNS |
