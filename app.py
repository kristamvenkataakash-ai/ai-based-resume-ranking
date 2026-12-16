"""
AI-Based Resume Ranking and Candidate Filtering Platform
======================================================
Single-file Python Flask backend (`app.py`) integrating:
- JWT + bcrypt authentication
- Automated resume parsing & AI-weighted candidate ranking
- Dynamic candidate filtering & centralized upload history
- Interactive Recruiter AI Chatbot assistant
- AWS Boto3 integrations: Amazon DynamoDB, Amazon SNS, AWS IAM/STS, Amazon S3 (pre-signed URLs)
- Amazon EC2 deployment support (/health endpoint, 0.0.0.0 binding, IAM Role credential chain)
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import io
import json
import os
import re
import socket
import uuid
import xml.etree.ElementTree as ET
import zipfile
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from functools import wraps
from typing import Any, Dict, List, Optional, Tuple

from flask import Flask, jsonify, make_response, redirect, render_template, request

# Optional third-party imports with clean fallbacks for beginner-friendly execution
try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

try:
    import boto3
    from botocore.exceptions import BotoCoreError, ClientError, NoCredentialsError
    BOTO3_AVAILABLE = True
except ImportError:
    boto3 = None
    BotoCoreError = ClientError = NoCredentialsError = Exception
    BOTO3_AVAILABLE = False

try:
    import bcrypt
    BCRYPT_AVAILABLE = True
except ImportError:
    bcrypt = None
    BCRYPT_AVAILABLE = False

try:
    import jwt as pyjwt
    PYJWT_AVAILABLE = True
except ImportError:
    pyjwt = None
    PYJWT_AVAILABLE = False


# ---------------------------------------------------------------------------
# Application & AWS Configuration
# ---------------------------------------------------------------------------

app = Flask(__name__, template_folder="templates")

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
LOCAL_DB_PATH = os.path.join(BASE_DIR, "local_db.json")

JWT_SECRET = os.getenv("JWT_SECRET", "dev-change-this-secret-in-production-ec2")
JWT_EXPIRY_HOURS = int(os.getenv("JWT_EXPIRY_HOURS", "24"))

AWS_REGION = os.getenv("AWS_REGION", os.getenv("AWS_DEFAULT_REGION", "us-east-1"))
USE_AWS_STORAGE = os.getenv("USE_AWS_STORAGE", "auto").strip().lower()  # auto | true | false

# DynamoDB Table Names (matching DOCUMENTATION.md)
DDB_USERS_TABLE = os.getenv("DDB_USERS_TABLE", "ResumePlatform_Users")
DDB_JOBS_TABLE = os.getenv("DDB_JOBS_TABLE", "ResumePlatform_Jobs")
DDB_CANDIDATES_TABLE = os.getenv("DDB_CANDIDATES_TABLE", "ResumePlatform_Candidates")
DDB_HISTORY_TABLE = os.getenv("DDB_HISTORY_TABLE", "ResumePlatform_UploadHistory")

# SNS & S3 Configuration
SNS_TOPIC_ARN = os.getenv("SNS_TOPIC_ARN", "").strip()
AWS_S3_BUCKET = os.getenv("AWS_S3_BUCKET", "").strip()


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# ---------------------------------------------------------------------------
# Password Hashing (bcrypt with PBKDF2 fallback) & JWT Auth Helpers
# ---------------------------------------------------------------------------

def hash_password(password: str) -> str:
    if BCRYPT_AVAILABLE:
        return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")
    salt = os.urandom(16).hex()
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 120_000).hex()
    return f"pbkdf2${salt}${digest}"


def verify_password(password: str, stored_hash: str) -> bool:
    if not stored_hash:
        return False
    if stored_hash.startswith("$2") and BCRYPT_AVAILABLE:
        try:
            return bcrypt.checkpw(password.encode("utf-8"), stored_hash.encode("utf-8"))
        except ValueError:
            return False
    if stored_hash.startswith("pbkdf2$"):
        parts = stored_hash.split("$")
        if len(parts) != 3:
            return False
        _, salt, expected = parts
        digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 120_000).hex()
        return hmac.compare_digest(digest, expected)
    return False


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(data: str) -> bytes:
    padding = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + padding)


def create_jwt_token(payload: Dict[str, Any]) -> str:
    now = datetime.now(timezone.utc)
    claims = {
        **payload,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(hours=JWT_EXPIRY_HOURS)).timestamp()),
    }
    if PYJWT_AVAILABLE:
        return pyjwt.encode(claims, JWT_SECRET, algorithm="HS256")
    header = _b64url_encode(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode("utf-8"))
    body = _b64url_encode(json.dumps(claims, separators=(",", ":")).encode("utf-8"))
    signing_input = f"{header}.{body}".encode("ascii")
    sig = _b64url_encode(hmac.new(JWT_SECRET.encode("utf-8"), signing_input, hashlib.sha256).digest())
    return f"{header}.{body}.{sig}"


def decode_jwt_token(token: str) -> Optional[Dict[str, Any]]:
    if not token:
        return None
    if PYJWT_AVAILABLE:
        try:
            return pyjwt.decode(token, JWT_SECRET, algorithms=["HS256"])
        except Exception:
            return None
    try:
        parts = token.split(".")
        if len(parts) != 3:
            return None
        header_b64, body_b64, sig_b64 = parts
        signing_input = f"{header_b64}.{body_b64}".encode("ascii")
        expected_sig = _b64url_encode(
            hmac.new(JWT_SECRET.encode("utf-8"), signing_input, hashlib.sha256).digest()
        )
        if not hmac.compare_digest(sig_b64, expected_sig):
            return None
        claims = json.loads(_b64url_decode(body_b64).decode("utf-8"))
        if int(claims.get("exp", 0)) < int(datetime.now(timezone.utc).timestamp()):
            return None
        return claims
    except Exception:
        return None


def extract_token_from_request() -> Optional[str]:
    auth_header = request.headers.get("Authorization", "")
    if auth_header.startswith("Bearer "):
        return auth_header[7:].strip()
    cookie_token = request.cookies.get("auth_token")
    if cookie_token:
        return cookie_token.strip()
    return None


def require_auth(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        token = extract_token_from_request()
        claims = decode_jwt_token(token) if token else None
        if not claims:
            return jsonify({"error": "Authentication required. Please log in."}), 401
        request.current_user = claims
        return fn(*args, **kwargs)
    return wrapper


# ---------------------------------------------------------------------------
# DynamoDB Serialization Helpers & Boto3 DataStore Layer
# ---------------------------------------------------------------------------

def to_ddb_value(value: Any) -> Any:
    if isinstance(value, float):
        return Decimal(str(round(value, 4)))
    if isinstance(value, dict):
        return {k: to_ddb_value(v) for k, v in value.items()}
    if isinstance(value, list):
        return [to_ddb_value(v) for v in value]
    return value


def from_ddb_value(value: Any) -> Any:
    if isinstance(value, Decimal):
        return int(value) if value % 1 == 0 else float(value)
    if isinstance(value, dict):
        return {k: from_ddb_value(v) for k, v in value.items()}
    if isinstance(value, list):
        return [from_ddb_value(v) for v in value]
    return value


class DataStore:
    """
    Unified persistence layer connecting `app.py` to Amazon DynamoDB via Boto3,
    with seamless local JSON fallback (`local_db.json`) when AWS is not yet configured.
    """

    def __init__(self) -> None:
        self.mode = "local"
        self.aws_error: Optional[str] = None
        self.dynamodb = None
        self.tables: Dict[str, Any] = {}
        self.sns_logs: List[Dict[str, Any]] = []
        self._init_backend()
        self._seed_demo_data_if_empty()

    def _init_backend(self) -> None:
        if USE_AWS_STORAGE == "false":
            self.mode = "local"
            return

        if not BOTO3_AVAILABLE:
            self.mode = "local"
            self.aws_error = "boto3 package not installed"
            return

        try:
            ddb = boto3.resource("dynamodb", region_name=AWS_REGION)
            table_map = {
                "users": DDB_USERS_TABLE,
                "jobs": DDB_JOBS_TABLE,
                "candidates": DDB_CANDIDATES_TABLE,
                "history": DDB_HISTORY_TABLE,
            }
            loaded_tables = {}
            for alias, table_name in table_map.items():
                tbl = ddb.Table(table_name)
                tbl.load()  # Verifies credentials + table existence
                loaded_tables[alias] = tbl

            self.dynamodb = ddb
            self.tables = loaded_tables
            self.mode = "aws"
            self.aws_error = None
        except Exception as exc:
            self.aws_error = str(exc)
            if USE_AWS_STORAGE == "true":
                # Keep trying AWS if explicitly forced, but expose clear diagnostic
                self.mode = "local"
            else:
                self.mode = "local"

    def _read_local(self) -> Dict[str, List[Dict[str, Any]]]:
        if not os.path.exists(LOCAL_DB_PATH):
            return {"users": [], "jobs": [], "candidates": [], "history": [], "sns_logs": []}
        try:
            with open(LOCAL_DB_PATH, "r", encoding="utf-8") as fh:
                data = json.load(fh)
                for key in ("users", "jobs", "candidates", "history", "sns_logs"):
                    data.setdefault(key, [])
                return data
        except Exception:
            return {"users": [], "jobs": [], "candidates": [], "history": [], "sns_logs": []}

    def _write_local(self, data: Dict[str, List[Dict[str, Any]]]) -> None:
        with open(LOCAL_DB_PATH, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2)

    def _pk_name(self, collection: str) -> str:
        return {
            "users": "user_id",
            "jobs": "job_id",
            "candidates": "candidate_id",
            "history": "upload_id",
        }[collection]

    def list_items(self, collection: str) -> List[Dict[str, Any]]:
        if self.mode == "aws" and collection in self.tables:
            items: List[Dict[str, Any]] = []
            resp = self.tables[collection].scan()
            items.extend(resp.get("Items", []))
            while "LastEvaluatedKey" in resp:
                resp = self.tables[collection].scan(ExclusiveStartKey=resp["LastEvaluatedKey"])
                items.extend(resp.get("Items", []))
            return [from_ddb_value(i) for i in items]
        return list(self._read_local().get(collection, []))

    def get_item(self, collection: str, key_value: str) -> Optional[Dict[str, Any]]:
        pk = self._pk_name(collection)
        if self.mode == "aws" and collection in self.tables:
            resp = self.tables[collection].get_item(Key={pk: key_value})
            item = resp.get("Item")
            return from_ddb_value(item) if item else None
        for item in self._read_local().get(collection, []):
            if item.get(pk) == key_value:
                return item
        return None

    def put_item(self, collection: str, item: Dict[str, Any]) -> Dict[str, Any]:
        pk = self._pk_name(collection)
        if self.mode == "aws" and collection in self.tables:
            self.tables[collection].put_item(Item=to_ddb_value(item))
            return item
        db = self._read_local()
        rows = [r for r in db.get(collection, []) if r.get(pk) != item.get(pk)]
        rows.append(item)
        db[collection] = rows
        self._write_local(db)
        return item

    def update_item(self, collection: str, key_value: str, updates: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        pk = self._pk_name(collection)
        if self.mode == "aws" and collection in self.tables:
            expr_parts = []
            attr_names = {}
            attr_values = {}
            for idx, (field, val) in enumerate(updates.items()):
                name_key = f"#f{idx}"
                val_key = f":v{idx}"
                expr_parts.append(f"{name_key} = {val_key}")
                attr_names[name_key] = field
                attr_values[val_key] = to_ddb_value(val)
            resp = self.tables[collection].update_item(
                Key={pk: key_value},
                UpdateExpression="SET " + ", ".join(expr_parts),
                ExpressionAttributeNames=attr_names,
                ExpressionAttributeValues=attr_values,
                ReturnValues="ALL_NEW",
            )
            attrs = resp.get("Attributes")
            return from_ddb_value(attrs) if attrs else None

        db = self._read_local()
        updated = None
        for row in db.get(collection, []):
            if row.get(pk) == key_value:
                row.update(updates)
                updated = row
                break
        if updated is not None:
            self._write_local(db)
        return updated

    def delete_item(self, collection: str, key_value: str) -> bool:
        pk = self._pk_name(collection)
        if self.mode == "aws" and collection in self.tables:
            self.tables[collection].delete_item(Key={pk: key_value})
            return True
        db = self._read_local()
        before = len(db.get(collection, []))
        db[collection] = [r for r in db.get(collection, []) if r.get(pk) != key_value]
        self._write_local(db)
        return len(db[collection]) < before

    def log_sns_event(self, event: Dict[str, Any]) -> None:
        self.sns_logs.insert(0, event)
        self.sns_logs = self.sns_logs[:25]
        if self.mode == "local":
            db = self._read_local()
            logs = db.get("sns_logs", [])
            logs.insert(0, event)
            db["sns_logs"] = logs[:25]
            self._write_local(db)

    def get_sns_logs(self) -> List[Dict[str, Any]]:
        if self.mode == "local":
            return self._read_local().get("sns_logs", self.sns_logs)
        return self.sns_logs

    def _seed_demo_data_if_empty(self) -> None:
        existing_users = self.list_items("users")
        existing_jobs = self.list_items("jobs")
        if existing_users or existing_jobs:
            return

        # 1. Seed Demo Recruiter User
        demo_user_id = "usr-demo-recruiter"
        self.put_item("users", {
            "user_id": demo_user_id,
            "email": "recruiter@talentai.cloud",
            "full_name": "Ananya Sharma (Lead Recruiter)",
            "role": "Lead Technical Recruiter",
            "password_hash": hash_password("Recruiter@123"),
            "created_at": utc_now_iso(),
        })

        # 2. Seed Job Postings
        jobs = [
            {
                "job_id": "job-aws-cloud-eng",
                "title": "AWS Cloud & Python Backend Engineer",
                "department": "Cloud Platform",
                "required_skills": ["Python", "AWS", "Flask", "DynamoDB", "Docker", "REST API"],
                "preferred_skills": ["Lambda", "S3", "SNS", "IAM", "CI/CD", "Terraform"],
                "min_experience": 3,
                "description": "Design scalable serverless and Flask/Boto3 microservices on AWS using DynamoDB, S3, SNS, and EC2.",
                "status": "Open",
                "created_by": "recruiter@talentai.cloud",
                "created_at": utc_now_iso(),
            },
            {
                "job_id": "job-fullstack-ai",
                "title": "Full-Stack AI Web Developer",
                "department": "Product Engineering",
                "required_skills": ["JavaScript", "React", "Python", "HTML", "CSS", "SQL"],
                "preferred_skills": ["Tailwind CSS", "TypeScript", "AWS", "FastAPI", "NLP"],
                "min_experience": 2,
                "description": "Build responsive AI-driven web applications with modern frontend UI and intelligent Python APIs.",
                "status": "Open",
                "created_by": "recruiter@talentai.cloud",
                "created_at": utc_now_iso(),
            },
            {
                "job_id": "job-ml-data-eng",
                "title": "Machine Learning & NLP Engineer",
                "department": "Applied AI",
                "required_skills": ["Python", "Machine Learning", "NLP", "Scikit-learn", "SQL", "Pandas"],
                "preferred_skills": ["PyTorch", "TensorFlow", "AWS", "Docker", "Kubernetes"],
                "min_experience": 3,
                "description": "Develop resume parsing, entity extraction, and semantic ranking pipelines in production.",
                "status": "Open",
                "created_by": "recruiter@talentai.cloud",
                "created_at": utc_now_iso(),
            },
        ]
        for j in jobs:
            self.put_item("jobs", j)

        # 3. Seed Realistic Candidate Resumes & Evaluate Through AI Engine
        sample_resumes = [
            (
                "job-aws-cloud-eng",
                "Priya_Nair_Resume.txt",
                """Priya Nair
Email: priya.nair@cloudmail.dev | Phone: +91 98450 22110
Summary: Senior Backend & Cloud Engineer with 5+ years of experience building scalable REST API microservices on AWS.
Education: B.Tech in Computer Science
Experience:
- Cloud Backend Engineer (2021 - Present): Architected Python Flask and AWS Lambda APIs integrated with DynamoDB, S3 pre-signed URLs, Amazon SNS alerts, and IAM least-privilege policies. Containerized services with Docker and automated CI/CD deployments on EC2.
Skills: Python, AWS, Flask, DynamoDB, S3, SNS, IAM, Lambda, Docker, REST API, Git, Linux, PostgreSQL""",
                "Shortlisted",
            ),
            (
                "job-aws-cloud-eng",
                "Rohan_Verma_CV.txt",
                """Rohan Verma
Email: rohan.verma@devbox.io | Phone: +91 97112 44321
Summary: Backend Developer with 3 years of experience in Python, Flask, and cloud deployments.
Education: B.E. in Information Technology
Experience:
- Software Engineer (2023 - Present): Built internal REST API tools using Python, Flask, MySQL, and Docker. Deployed applications on AWS EC2 and configured S3 storage buckets.
Skills: Python, Flask, AWS, S3, Docker, REST API, MySQL, Git, CI/CD""",
                "New",
            ),
            (
                "job-fullstack-ai",
                "Meera_Krishnan_Resume.txt",
                """Meera Krishnan
Email: meera.k@webcraft.ai | Phone: +91 99001 77889
Summary: Full-Stack AI Engineer with 4 years of experience delivering React, JavaScript, and Python web platforms.
Education: M.Tech in Software Systems
Experience:
- Full-Stack Developer (2022 - Present): Led frontend development with React, TypeScript, Tailwind CSS, HTML, and CSS, connected to Python FastAPI and SQL backends on AWS. Built NLP document summarization widgets.
Skills: JavaScript, React, TypeScript, Tailwind CSS, HTML, CSS, Python, FastAPI, SQL, AWS, NLP, Git""",
                "Interview",
            ),
            (
                "job-ml-data-eng",
                "Aarav_Patel_Resume.txt",
                """Aarav Patel
Email: aarav.patel@ailabs.in | Phone: +91 98223 55678
Summary: Machine Learning Engineer with 4+ years specializing in NLP, information extraction, and ranking models.
Education: Master of Science in Data Science
Experience:
- ML Engineer (2022 - Present): Designed candidate-job matching pipelines in Python using Scikit-learn, PyTorch, Pandas, and NLP transformers. Optimized inference latency by 38% using Docker on AWS.
Skills: Python, Machine Learning, NLP, Scikit-learn, PyTorch, Pandas, SQL, AWS, Docker, Git""",
                "Shortlisted",
            ),
            (
                "job-aws-cloud-eng",
                "Karan_Malhotra_Resume.txt",
                """Karan Malhotra
Email: karan.m@freshgrad.com | Phone: +91 91234 56780
Summary: Computer Science graduate with 1 year of internship experience in web development and basic Python scripting.
Education: B.Sc. in Computer Science
Experience:
- Web Intern (2025 - 2026): Built college project pages using HTML, CSS, JavaScript, and Python scripts.
Skills: Python, HTML, CSS, JavaScript, Git, SQL""",
                "New",
            ),
        ]

        for job_id, fname, text, initial_status in sample_resumes:
            job = self.get_item("jobs", job_id)
            if not job:
                continue
            parsed = parse_resume_text(text, fname)
            evaluation = score_candidate_against_job(parsed, job)
            cand_id = f"cand-{uuid.uuid4().hex[:10]}"
            upload_id = f"upl-{uuid.uuid4().hex[:10]}"
            now_iso = utc_now_iso()

            candidate_item = {
                "candidate_id": cand_id,
                "job_id": job["job_id"],
                "job_title": job["title"],
                "filename": fname,
                "s3_key": f"resumes/{job['job_id']}/{fname}",
                "status": initial_status,
                "uploaded_by": "recruiter@talentai.cloud",
                "created_at": now_iso,
                "raw_excerpt": text[:600],
                **parsed,
                **evaluation,
            }
            self.put_item("candidates", candidate_item)
            self.put_item("history", {
                "upload_id": upload_id,
                "candidate_id": cand_id,
                "candidate_name": parsed["name"],
                "job_id": job["job_id"],
                "job_title": job["title"],
                "filename": fname,
                "storage_mode": "local-seed",
                "s3_key": candidate_item["s3_key"],
                "ai_score": evaluation["ai_score"],
                "rank_tier": evaluation["rank_tier"],
                "processing_status": "Analyzed",
                "uploaded_by": "recruiter@talentai.cloud",
                "uploaded_at": now_iso,
            })


# ---------------------------------------------------------------------------
# Resume Text Extraction, Skill Parsing & AI Scoring Engine
# ---------------------------------------------------------------------------

SKILL_SYNONYMS: Dict[str, List[str]] = {
    "Python": ["python", "python3", "py"],
    "Flask": ["flask"],
    "Django": ["django"],
    "FastAPI": ["fastapi"],
    "AWS": ["aws", "amazon web services"],
    "DynamoDB": ["dynamodb", "amazon dynamodb"],
    "SNS": ["sns", "amazon sns"],
    "S3": ["s3", "amazon s3"],
    "EC2": ["ec2", "amazon ec2"],
    "IAM": ["iam", "aws iam"],
    "Lambda": ["lambda", "aws lambda"],
    "API Gateway": ["api gateway"],
    "CloudWatch": ["cloudwatch"],
    "AWS SAM": ["aws sam", "sam cli"],
    "Boto3": ["boto3"],
    "JavaScript": ["javascript", "js", "es6"],
    "TypeScript": ["typescript", "ts"],
    "React": ["react", "reactjs", "react.js"],
    "Node.js": ["node.js", "nodejs", "node"],
    "HTML": ["html", "html5"],
    "CSS": ["css", "css3"],
    "Tailwind CSS": ["tailwind", "tailwindcss", "tailwind css"],
    "SQL": ["sql"],
    "PostgreSQL": ["postgresql", "postgres"],
    "MySQL": ["mysql"],
    "MongoDB": ["mongodb", "mongo"],
    "Redis": ["redis"],
    "Docker": ["docker", "containers"],
    "Kubernetes": ["kubernetes", "k8s"],
    "Terraform": ["terraform", "iac"],
    "CI/CD": ["ci/cd", "cicd", "github actions", "jenkins"],
    "Git": ["git", "github", "gitlab"],
    "Linux": ["linux", "ubuntu", "bash"],
    "REST API": ["rest api", "restful", "rest apis"],
    "GraphQL": ["graphql"],
    "Machine Learning": ["machine learning", "ml"],
    "Deep Learning": ["deep learning"],
    "NLP": ["nlp", "natural language processing"],
    "Scikit-learn": ["scikit-learn", "sklearn"],
    "PyTorch": ["pytorch"],
    "TensorFlow": ["tensorflow"],
    "Pandas": ["pandas"],
    "NumPy": ["numpy"],
    "Java": ["java"],
    "Spring Boot": ["spring boot", "springboot"],
    "C++": ["c++"],
    "Go": ["golang"],
    "Microservices": ["microservices", "microservice"],
    "JWT": ["jwt", "json web token"],
    "Agile": ["agile", "scrum"],
}

IMPACT_KEYWORDS = [
    "architected", "built", "deployed", "designed", "developed", "implemented",
    "led", "managed", "migrated", "optimized", "reduced", "scalable", "automated",
    "production", "improved", "engineered",
]


def extract_text_from_uploaded_file(filename: str, raw_bytes: bytes) -> str:
    lower = (filename or "").lower()
    if lower.endswith(".docx"):
        try:
            with zipfile.ZipFile(io.BytesIO(raw_bytes)) as zf:
                if "word/document.xml" in zf.namelist():
                    xml_data = zf.read("word/document.xml")
                    root = ET.fromstring(xml_data)
                    texts = [elem.text for elem in root.iter() if elem.text]
                    return " ".join(texts)
        except Exception:
            pass
    if lower.endswith(".pdf"):
        try:
            import pypdf  # type: ignore
            reader = pypdf.PdfReader(io.BytesIO(raw_bytes))
            return "\n".join(page.extract_text() or "" for page in reader.pages)
        except Exception:
            # Fallback printable text scan from PDF stream
            decoded = raw_bytes.decode("latin-1", errors="ignore")
            chunks = re.findall(r"[A-Za-z0-9@.,:+/()\- ]{5,}", decoded)
            return "\n".join(chunks[:400])
    try:
        return raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        return raw_bytes.decode("latin-1", errors="ignore")


def normalize_skill_name(skill: str) -> str:
    cleaned = skill.strip()
    low = cleaned.lower()
    for canonical, aliases in SKILL_SYNONYMS.items():
        if low == canonical.lower() or low in aliases:
            return canonical
    return cleaned


def extract_skills(text: str) -> List[str]:
    lowered = f" {text.lower()} "
    found: List[str] = []
    for canonical, aliases in SKILL_SYNONYMS.items():
        for alias in aliases:
            escaped = re.escape(alias)
            if alias in ("c++",):
                matched = alias in lowered
            else:
                matched = re.search(rf"(?<![a-z0-9]){escaped}(?![a-z0-9])", lowered) is not None
            if matched:
                found.append(canonical)
                break
    return found


def extract_experience_years(text: str) -> float:
    matches = re.findall(r"(\d+(?:\.\d+)?)\s*\+?\s*(?:years?|yrs?)\b", text, flags=re.IGNORECASE)
    if matches:
        nums = [float(m) for m in matches if float(m) <= 45]
        if nums:
            return round(max(nums), 1)

    # Fallback: estimate from year ranges like 2021 - Present or 2020 - 2024
    current_year = datetime.now(timezone.utc).year
    ranges = re.findall(r"(20\d{2}|19\d{2})\s*[-–to]+\s*(present|current|20\d{2})", text, flags=re.IGNORECASE)
    total_years = 0
    for start_str, end_str in ranges:
        start_y = int(start_str)
        end_y = current_year if end_str.lower() in ("present", "current") else int(end_str)
        if 0 <= (end_y - start_y) <= 35:
            total_years += max(1, end_y - start_y)
    if total_years > 0:
        return float(min(total_years, 30))
    return 1.0


def extract_education(text: str) -> str:
    lower = text.lower()
    if any(k in lower for k in ("ph.d", "phd", "doctorate")):
        return "Ph.D. / Doctorate"
    if any(k in lower for k in ("m.tech", "master", "m.sc", "mba", "m.s.", "ms in")):
        return "Master's Degree"
    if any(k in lower for k in ("b.tech", "b.e.", "bachelor", "b.sc", "b.s.", "bs in")):
        return "Bachelor's Degree"
    if "diploma" in lower:
        return "Diploma / Certification"
    return "Not Specified"


def extract_candidate_name(text: str, filename: str = "") -> str:
    skip_words = {"resume", "curriculum vitae", "cv", "profile", "summary", "bio", "contact"}
    for line in text.splitlines()[:10]:
        clean = re.sub(r"[^A-Za-z .'-]", " ", line).strip()
        clean = re.sub(r"\s+", " ", clean)
        if not clean or len(clean) < 3 or len(clean) > 48:
            continue
        if "@" in line or "http" in line.lower() or any(ch.isdigit() for ch in line):
            continue
        if clean.lower() in skip_words:
            continue
        words = clean.split()
        if 1 <= len(words) <= 4:
            return clean.title()
    if filename:
        stem = os.path.splitext(os.path.basename(filename))[0]
        stem = re.sub(r"(resume|cv|final|updated|_|-)", " ", stem, flags=re.IGNORECASE)
        stem = re.sub(r"\s+", " ", stem).strip()
        if stem:
            return stem.title()
    return "Unnamed Candidate"


def parse_resume_text(text: str, filename: str = "") -> Dict[str, Any]:
    email_match = re.search(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", text)
    phone_match = re.search(r"(?:\+?\d{1,3}[\s.-]?)?(?:\(?\d{3,5}\)?[\s.-]?)?\d{3,5}[\s.-]?\d{4}", text)
    skills = extract_skills(text)
    return {
        "name": extract_candidate_name(text, filename),
        "email": email_match.group(0) if email_match else "not-provided@unknown.local",
        "phone": phone_match.group(0).strip() if phone_match else "Not Provided",
        "experience_years": extract_experience_years(text),
        "education": extract_education(text),
        "skills": skills,
    }


def score_candidate_against_job(parsed: Dict[str, Any], job: Dict[str, Any]) -> Dict[str, Any]:
    cand_skills = set(normalize_skill_name(s) for s in parsed.get("skills", []))
    req_skills = [normalize_skill_name(s) for s in job.get("required_skills", []) if s.strip()]
    pref_skills = [normalize_skill_name(s) for s in job.get("preferred_skills", []) if s.strip()]

    matched_req = [s for s in req_skills if s in cand_skills]
    missing_req = [s for s in req_skills if s not in cand_skills]
    matched_pref = [s for s in pref_skills if s in cand_skills]

    # 1. Required Skills (50 pts)
    req_ratio = (len(matched_req) / len(req_skills)) if req_skills else 1.0
    req_score = req_ratio * 50.0

    # 2. Preferred / Bonus Skills (20 pts)
    if pref_skills:
        pref_ratio = len(matched_pref) / len(pref_skills)
    else:
        pref_ratio = min(1.0, len(cand_skills) / 8.0)
    pref_score = pref_ratio * 20.0

    # 3. Experience Alignment (20 pts)
    min_exp = max(1.0, float(job.get("min_experience", 1)))
    cand_exp = float(parsed.get("experience_years", 0.0))
    exp_ratio = min(1.0, cand_exp / min_exp)
    exp_score = exp_ratio * 20.0

    # 4. Education & Profile Completeness (10 pts)
    profile_score = 3.0
    if parsed.get("email") and "unknown.local" not in parsed["email"]:
        profile_score += 2.0
    if parsed.get("education") in ("Bachelor's Degree", "Master's Degree", "Ph.D. / Doctorate"):
        profile_score += 3.0
    if len(cand_skills) >= 5:
        profile_score += 2.0

    total_score = round(min(100.0, req_score + pref_score + exp_score + profile_score), 1)

    if total_score >= 80:
        rank_tier = "Top Match"
    elif total_score >= 65:
        rank_tier = "Strong Fit"
    elif total_score >= 45:
        rank_tier = "Moderate Fit"
    else:
        rank_tier = "Low Match"

    matched_all = list(dict.fromkeys(matched_req + matched_pref))
    summary_parts = [
        f"Matched {len(matched_req)}/{len(req_skills)} required skills"
        + (f" ({', '.join(matched_req[:5])})" if matched_req else ""),
        f"{cand_exp} yrs experience vs {int(min_exp)}+ yrs target",
    ]
    if missing_req:
        summary_parts.append(f"Missing: {', '.join(missing_req[:4])}")
    else:
        summary_parts.append("Covers all core required skills")

    return {
        "ai_score": total_score,
        "rank_tier": rank_tier,
        "matched_skills": matched_all,
        "missing_skills": missing_req,
        "score_breakdown": {
            "required_skills_pts": round(req_score, 1),
            "preferred_skills_pts": round(pref_score, 1),
            "experience_pts": round(exp_score, 1),
            "profile_pts": round(profile_score, 1),
        },
        "ai_summary": " | ".join(summary_parts),
    }


# ---------------------------------------------------------------------------
# AWS Service Helpers (SNS, IAM/STS, S3 Pre-Signed URLs)
# ---------------------------------------------------------------------------

def send_sns_alert(subject: str, message: str, event_type: str = "Notification") -> Dict[str, Any]:
    event = {
        "id": f"sns-{uuid.uuid4().hex[:8]}",
        "timestamp": utc_now_iso(),
        "event_type": event_type,
        "subject": subject[:100],
        "message": message,
        "topic_arn": SNS_TOPIC_ARN or "Not Configured (Simulated Log)",
        "delivered": False,
        "message_id": None,
    }
    if BOTO3_AVAILABLE and SNS_TOPIC_ARN:
        try:
            sns = boto3.client("sns", region_name=AWS_REGION)
            resp = sns.publish(TopicArn=SNS_TOPIC_ARN, Subject=subject[:100], Message=message)
            event["delivered"] = True
            event["message_id"] = resp.get("MessageId")
        except Exception as exc:
            event["error"] = str(exc)
    store.log_sns_event(event)
    return event


def get_aws_diagnostics() -> Dict[str, Any]:
    status = {
        "storage_mode": store.mode,
        "region": AWS_REGION,
        "boto3_installed": BOTO3_AVAILABLE,
        "bcrypt_installed": BCRYPT_AVAILABLE,
        "pyjwt_installed": PYJWT_AVAILABLE,
        "ec2_hostname": socket.gethostname(),
        "aws_error": store.aws_error,
        "iam": {"authenticated": False, "arn": None, "account": None, "identity_type": "Not Connected"},
        "dynamodb": {
            "connected": store.mode == "aws",
            "tables": {
                "users": DDB_USERS_TABLE,
                "jobs": DDB_JOBS_TABLE,
                "candidates": DDB_CANDIDATES_TABLE,
                "history": DDB_HISTORY_TABLE,
            },
            "table_statuses": {},
        },
        "sns": {"configured": bool(SNS_TOPIC_ARN), "topic_arn": SNS_TOPIC_ARN or None},
        "s3": {"configured": bool(AWS_S3_BUCKET), "bucket": AWS_S3_BUCKET or None},
    }

    if BOTO3_AVAILABLE:
        try:
            sts = boto3.client("sts", region_name=AWS_REGION)
            ident = sts.get_caller_identity()
            arn = ident.get("Arn", "")
            status["iam"] = {
                "authenticated": True,
                "arn": arn,
                "account": ident.get("Account"),
                "identity_type": "EC2 IAM Role" if ":assumed-role/" in arn else "IAM User / Federated",
            }
        except Exception as exc:
            status["iam"]["error"] = str(exc)

        if store.mode == "aws":
            try:
                ddb_client = boto3.client("dynamodb", region_name=AWS_REGION)
                for alias, tname in status["dynamodb"]["tables"].items():
                    desc = ddb_client.describe_table(TableName=tname)
                    status["dynamodb"]["table_statuses"][alias] = desc["Table"]["TableStatus"]
            except Exception as exc:
                status["dynamodb"]["error"] = str(exc)

    return status


# Initialize global DataStore
store = DataStore()


# ---------------------------------------------------------------------------
# HTML Page Routes (All templates live inside `templates/`)
# ---------------------------------------------------------------------------

@app.route("/")
def index_page():
    return render_template("index.html")


@app.route("/login")
def login_page():
    return render_template("login.html")


@app.route("/register")
def register_page():
    return render_template("register.html")


@app.route("/dashboard")
def dashboard_page():
    token = extract_token_from_request()
    if not decode_jwt_token(token or ""):
        return redirect("/login")
    return render_template("dashboard.html")


@app.route("/jobs")
def jobs_page():
    token = extract_token_from_request()
    if not decode_jwt_token(token or ""):
        return redirect("/login")
    return render_template("jobs.html")


@app.route("/health")
def health_check():
    return jsonify({
        "status": "healthy",
        "service": "ai-resume-ranking-platform",
        "storage_mode": store.mode,
        "region": AWS_REGION,
        "host": socket.gethostname(),
        "timestamp": utc_now_iso(),
    })


# ---------------------------------------------------------------------------
# Authentication API Routes (JWT + bcrypt)
# ---------------------------------------------------------------------------

@app.route("/api/auth/register", methods=["POST"])
def api_register():
    data = request.get_json(silent=True) or {}
    full_name = (data.get("full_name") or "").strip()
    email = (data.get("email") or "").strip().lower()
    password = data.get("password") or ""
    role = (data.get("role") or "Technical Recruiter").strip()

    if not full_name or not email or len(password) < 6:
        return jsonify({"error": "Full name, valid email, and password (min 6 chars) are required."}), 400

    for existing in store.list_items("users"):
        if (existing.get("email") or "").lower() == email:
            return jsonify({"error": "An account with this email already exists."}), 409

    user_id = f"usr-{uuid.uuid4().hex[:10]}"
    user_item = {
        "user_id": user_id,
        "full_name": full_name,
        "email": email,
        "role": role,
        "password_hash": hash_password(password),
        "created_at": utc_now_iso(),
    }
    store.put_item("users", user_item)

    token = create_jwt_token({
        "sub": user_id,
        "email": email,
        "full_name": full_name,
        "role": role,
    })
    resp = make_response(jsonify({
        "message": "Registration successful",
        "token": token,
        "user": {"user_id": user_id, "full_name": full_name, "email": email, "role": role},
    }), 201)
    resp.set_cookie("auth_token", token, httponly=True, samesite="Lax", max_age=JWT_EXPIRY_HOURS * 3600)
    return resp


@app.route("/api/auth/login", methods=["POST"])
def api_login():
    data = request.get_json(silent=True) or {}
    email = (data.get("email") or "").strip().lower()
    password = data.get("password") or ""

    matched_user = None
    for user in store.list_items("users"):
        if (user.get("email") or "").lower() == email:
            matched_user = user
            break

    if not matched_user or not verify_password(password, matched_user.get("password_hash", "")):
        return jsonify({"error": "Invalid email or password."}), 401

    token = create_jwt_token({
        "sub": matched_user["user_id"],
        "email": matched_user["email"],
        "full_name": matched_user["full_name"],
        "role": matched_user.get("role", "Recruiter"),
    })
    resp = make_response(jsonify({
        "message": "Login successful",
        "token": token,
        "user": {
            "user_id": matched_user["user_id"],
            "full_name": matched_user["full_name"],
            "email": matched_user["email"],
            "role": matched_user.get("role", "Recruiter"),
        },
    }))
    resp.set_cookie("auth_token", token, httponly=True, samesite="Lax", max_age=JWT_EXPIRY_HOURS * 3600)
    return resp


@app.route("/api/auth/logout", methods=["POST"])
def api_logout():
    resp = make_response(jsonify({"message": "Logged out"}))
    resp.delete_cookie("auth_token")
    return resp


@app.route("/api/auth/me", methods=["GET"])
@require_auth
def api_me():
    return jsonify({"user": request.current_user})


# ---------------------------------------------------------------------------
# Jobs Management API Routes
# ---------------------------------------------------------------------------

@app.route("/api/jobs", methods=["GET"])
@require_auth
def api_list_jobs():
    jobs = store.list_items("jobs")
    jobs.sort(key=lambda j: j.get("created_at", ""), reverse=True)
    return jsonify({"jobs": jobs})


@app.route("/api/jobs", methods=["POST"])
@require_auth
def api_create_job():
    data = request.get_json(silent=True) or {}
    title = (data.get("title") or "").strip()
    department = (data.get("department") or "Engineering").strip()
    description = (data.get("description") or "").strip()
    min_exp = int(data.get("min_experience") or 1)

    def split_skills(raw: Any) -> List[str]:
        if isinstance(raw, list):
            return [normalize_skill_name(str(s)) for s in raw if str(s).strip()]
        return [normalize_skill_name(s) for s in str(raw or "").split(",") if s.strip()]

    required_skills = split_skills(data.get("required_skills"))
    preferred_skills = split_skills(data.get("preferred_skills"))

    if not title or not required_skills:
        return jsonify({"error": "Job title and at least one required skill are mandatory."}), 400

    job_item = {
        "job_id": f"job-{uuid.uuid4().hex[:10]}",
        "title": title,
        "department": department,
        "required_skills": required_skills,
        "preferred_skills": preferred_skills,
        "min_experience": max(0, min_exp),
        "description": description or f"Evaluate candidates for {title}.",
        "status": "Open",
        "created_by": request.current_user.get("email", "recruiter"),
        "created_at": utc_now_iso(),
    }
    store.put_item("jobs", job_item)
    return jsonify({"message": "Job created", "job": job_item}), 201


@app.route("/api/jobs/<job_id>", methods=["DELETE"])
@require_auth
def api_delete_job(job_id: str):
    if store.delete_item("jobs", job_id):
        return jsonify({"message": "Job deleted"})
    return jsonify({"error": "Job not found"}), 404


# ---------------------------------------------------------------------------
# S3 Pre-Signed URL & Resume Upload / AI Ranking API Routes
# ---------------------------------------------------------------------------

@app.route("/api/s3/presign", methods=["POST"])
@require_auth
def api_presign_s3():
    data = request.get_json(silent=True) or {}
    filename = os.path.basename((data.get("filename") or "resume.pdf").strip())
    content_type = (data.get("content_type") or "application/octet-stream").strip()
    job_id = (data.get("job_id") or "general").strip()
    s3_key = f"resumes/{job_id}/{uuid.uuid4().hex[:8]}_{filename}"

    if BOTO3_AVAILABLE and AWS_S3_BUCKET:
        try:
            s3 = boto3.client("s3", region_name=AWS_REGION)
            presigned_url = s3.generate_presigned_url(
                "put_object",
                Params={"Bucket": AWS_S3_BUCKET, "Key": s3_key, "ContentType": content_type},
                ExpiresIn=300,
            )
            return jsonify({
                "presigned_url": presigned_url,
                "s3_key": s3_key,
                "bucket": AWS_S3_BUCKET,
                "mode": "aws-s3",
            })
        except Exception as exc:
            return jsonify({"error": f"Failed to generate S3 pre-signed URL: {exc}"}), 500

    return jsonify({
        "presigned_url": None,
        "s3_key": s3_key,
        "bucket": "local-simulation",
        "mode": "local-fallback",
        "note": "Set AWS_S3_BUCKET to enable real Amazon S3 pre-signed PUT uploads.",
    })


@app.route("/api/resumes/upload", methods=["POST"])
@require_auth
def api_upload_resume():
    job_id = ""
    raw_text = ""
    filename = "pasted_resume.txt"
    s3_key = ""

    if request.content_type and "multipart/form-data" in request.content_type:
        job_id = (request.form.get("job_id") or "").strip()
        raw_text = (request.form.get("resume_text") or "").strip()
        s3_key = (request.form.get("s3_key") or "").strip()
        uploaded = request.files.get("file")
        if uploaded and uploaded.filename:
            filename = os.path.basename(uploaded.filename)
            file_bytes = uploaded.read()
            extracted = extract_text_from_uploaded_file(filename, file_bytes)
            if extracted.strip():
                raw_text = extracted
    else:
        data = request.get_json(silent=True) or {}
        job_id = (data.get("job_id") or "").strip()
        raw_text = (data.get("resume_text") or "").strip()
        filename = os.path.basename((data.get("filename") or "pasted_resume.txt").strip())
        s3_key = (data.get("s3_key") or "").strip()

    if not job_id:
        return jsonify({"error": "Please select a target Job Role."}), 400
    if not raw_text or len(raw_text) < 20:
        return jsonify({"error": "Please upload a readable resume file or paste resume text (at least 20 characters)."}), 400

    job = store.get_item("jobs", job_id)
    if not job:
        return jsonify({"error": "Selected Job Role not found."}), 404

    if not s3_key:
        s3_key = f"resumes/{job_id}/{uuid.uuid4().hex[:8]}_{filename}"

    parsed = parse_resume_text(raw_text, filename)
    evaluation = score_candidate_against_job(parsed, job)
    now_iso = utc_now_iso()
    cand_id = f"cand-{uuid.uuid4().hex[:10]}"
    upload_id = f"upl-{uuid.uuid4().hex[:10]}"
    uploader = request.current_user.get("email", "recruiter")

    candidate_item = {
        "candidate_id": cand_id,
        "job_id": job["job_id"],
        "job_title": job["title"],
        "filename": filename,
        "s3_key": s3_key,
        "status": "New",
        "uploaded_by": uploader,
        "created_at": now_iso,
        "raw_excerpt": raw_text[:700],
        **parsed,
        **evaluation,
    }
    store.put_item("candidates", candidate_item)

    history_item = {
        "upload_id": upload_id,
        "candidate_id": cand_id,
        "candidate_name": parsed["name"],
        "job_id": job["job_id"],
        "job_title": job["title"],
        "filename": filename,
        "storage_mode": "aws-s3" if AWS_S3_BUCKET else f"{store.mode}-direct",
        "s3_key": s3_key,
        "ai_score": evaluation["ai_score"],
        "rank_tier": evaluation["rank_tier"],
        "processing_status": "Analyzed",
        "uploaded_by": uploader,
        "uploaded_at": now_iso,
    }
    store.put_item("history", history_item)

    sns_event = None
    if evaluation["ai_score"] >= 75:
        sns_event = send_sns_alert(
            subject=f"High-Match Candidate Alert: {parsed['name']} ({evaluation['ai_score']}%)",
            message=(
                f"Candidate: {parsed['name']} ({parsed['email']})\n"
                f"Role: {job['title']}\n"
                f"AI Match Score: {evaluation['ai_score']}/100 ({evaluation['rank_tier']})\n"
                f"Matched Skills: {', '.join(evaluation['matched_skills'])}\n"
                f"Uploaded By: {uploader}\n"
                f"S3 Key: {s3_key}"
            ),
            event_type="High-Score Candidate",
        )

    return jsonify({
        "message": "Resume parsed and ranked successfully",
        "candidate": candidate_item,
        "history": history_item,
        "sns_event": sns_event,
    }), 201


# ---------------------------------------------------------------------------
# Candidate Filtering, Ranking & Status Update API Routes
# ---------------------------------------------------------------------------

@app.route("/api/candidates", methods=["GET"])
@require_auth
def api_list_candidates():
    candidates = store.list_items("candidates")

    job_id = (request.args.get("job_id") or "").strip()
    min_score = float(request.args.get("min_score") or 0)
    min_exp = float(request.args.get("min_exp") or 0)
    skill_filter = (request.args.get("skill") or "").strip().lower()
    status_filter = (request.args.get("status") or "").strip()
    query = (request.args.get("q") or "").strip().lower()

    filtered = []
    for c in candidates:
        if job_id and c.get("job_id") != job_id:
            continue
        if float(c.get("ai_score", 0)) < min_score:
            continue
        if float(c.get("experience_years", 0)) < min_exp:
            continue
        if status_filter and c.get("status") != status_filter:
            continue
        if skill_filter:
            req_tokens = [t.strip() for t in skill_filter.split(",") if t.strip()]
            cand_skills_low = [s.lower() for s in c.get("skills", [])]
            if not all(any(tok in cs for cs in cand_skills_low) for tok in req_tokens):
                continue
        if query:
            haystack = " ".join([
                str(c.get("name", "")),
                str(c.get("email", "")),
                str(c.get("job_title", "")),
                str(c.get("education", "")),
                " ".join(c.get("skills", [])),
                str(c.get("ai_summary", "")),
            ]).lower()
            if query not in haystack:
                continue
        filtered.append(c)

    filtered.sort(key=lambda c: float(c.get("ai_score", 0)), reverse=True)

    # Compute dashboard metrics across all candidates (and filtered count)
    all_count = len(candidates)
    avg_score = round(sum(float(c.get("ai_score", 0)) for c in candidates) / all_count, 1) if all_count else 0.0
    shortlisted = sum(1 for c in candidates if c.get("status") in ("Shortlisted", "Interview"))
    top_matches = sum(1 for c in candidates if float(c.get("ai_score", 0)) >= 80)

    skill_counts: Dict[str, int] = {}
    for c in candidates:
        for sk in c.get("skills", []):
            skill_counts[sk] = skill_counts.get(sk, 0) + 1
    top_skills = sorted(skill_counts.items(), key=lambda kv: kv[1], reverse=True)[:8]

    return jsonify({
        "candidates": filtered,
        "metrics": {
            "total_candidates": all_count,
            "filtered_count": len(filtered),
            "avg_score": avg_score,
            "shortlisted_count": shortlisted,
            "top_match_count": top_matches,
            "top_skills": [{"skill": k, "count": v} for k, v in top_skills],
        },
    })


@app.route("/api/candidates/<candidate_id>/status", methods=["PATCH"])
@require_auth
def api_update_candidate_status(candidate_id: str):
    data = request.get_json(silent=True) or {}
    new_status = (data.get("status") or "").strip()
    if new_status not in ("New", "Shortlisted", "Interview", "Rejected"):
        return jsonify({"error": "Invalid status value."}), 400

    updated = store.update_item("candidates", candidate_id, {
        "status": new_status,
        "updated_at": utc_now_iso(),
    })
    if not updated:
        return jsonify({"error": "Candidate not found."}), 404

    sns_event = None
    if new_status in ("Shortlisted", "Interview"):
        sns_event = send_sns_alert(
            subject=f"Candidate {new_status}: {updated.get('name')} ({updated.get('ai_score')}%)",
            message=(
                f"Recruiter {request.current_user.get('email')} moved {updated.get('name')} "
                f"to '{new_status}' for {updated.get('job_title')}.\n"
                f"AI Match Score: {updated.get('ai_score')}/100\n"
                f"Email: {updated.get('email')}"
            ),
            event_type=f"Status -> {new_status}",
        )

    return jsonify({"message": "Status updated", "candidate": updated, "sns_event": sns_event})


@app.route("/api/candidates/<candidate_id>", methods=["DELETE"])
@require_auth
def api_delete_candidate(candidate_id: str):
    if store.delete_item("candidates", candidate_id):
        return jsonify({"message": "Candidate removed"})
    return jsonify({"error": "Candidate not found"}), 404


# ---------------------------------------------------------------------------
# Upload History & Recruiter AI Chatbot API Routes
# ---------------------------------------------------------------------------

@app.route("/api/history", methods=["GET"])
@require_auth
def api_list_history():
    history = store.list_items("history")
    history.sort(key=lambda h: h.get("uploaded_at", ""), reverse=True)
    return jsonify({"history": history})


@app.route("/api/chat", methods=["POST"])
@require_auth
def api_chatbot():
    data = request.get_json(silent=True) or {}
    prompt = (data.get("message") or "").strip()
    job_id = (data.get("job_id") or "").strip()
    if not prompt:
        return jsonify({"error": "Please enter a question for the AI Assistant."}), 400

    q = prompt.lower()
    candidates = store.list_items("candidates")
    jobs = store.list_items("jobs")
    if job_id:
        scoped = [c for c in candidates if c.get("job_id") == job_id]
        if scoped:
            candidates = scoped

    candidates.sort(key=lambda c: float(c.get("ai_score", 0)), reverse=True)

    # 1. Check if asking about a specific candidate by name
    for c in candidates:
        name_parts = [p.lower() for p in c.get("name", "").split() if len(p) >= 3]
        if any(part in q for part in name_parts):
            reply = (
                f"**{c['name']}** scored **{c['ai_score']}/100 ({c['rank_tier']})** for *{c['job_title']}*.\n"
                f"- **Experience & Education:** {c['experience_years']} yrs | {c['education']}\n"
                f"- **Matched Skills:** {', '.join(c.get('matched_skills') or ['None'])}\n"
                f"- **Missing Required Skills:** {', '.join(c.get('missing_skills') or ['None — full core coverage'])}\n"
                f"- **Status:** {c.get('status')} | **Contact:** {c.get('email')}"
            )
            return jsonify({"reply": reply})

    # 2. Check if asking to compare top 2 candidates
    if "compare" in q and len(candidates) >= 2:
        a, b = candidates[0], candidates[1]
        reply = (
            f"Comparison of the top 2 ranked candidates:\n"
            f"1. **{a['name']}** — Score **{a['ai_score']}%** ({a['experience_years']} yrs, {a['status']}). "
            f"Matched: {', '.join(a.get('matched_skills', [])[:5])}.\n"
            f"2. **{b['name']}** — Score **{b['ai_score']}%** ({b['experience_years']} yrs, {b['status']}). "
            f"Matched: {', '.join(b.get('matched_skills', [])[:5])}."
        )
        return jsonify({"reply": reply})

    # 3. Check if filtering by skill keywords mentioned in the question
    mentioned_skills = extract_skills(prompt)
    if mentioned_skills and any(w in q for w in ("who", "find", "filter", "skill", "know", "has", "with", "candidate")):
        matches = [
            c for c in candidates
            if all(sk in c.get("skills", []) for sk in mentioned_skills)
        ]
        if matches:
            lines = [
                f"- **{c['name']}** ({c['ai_score']}% • {c['experience_years']} yrs • {c['status']})"
                for c in matches[:5]
            ]
            reply = (
                f"Found **{len(matches)}** candidate(s) with **{', '.join(mentioned_skills)}**:\n"
                + "\n".join(lines)
            )
        else:
            reply = f"No candidates currently match all of: {', '.join(mentioned_skills)}."
        return jsonify({"reply": reply})

    # 4. Shortlist / Pipeline / Summary queries
    if any(w in q for w in ("shortlist", "interview", "status", "pipeline", "how many", "summary", "stats")):
        shortlisted = [c for c in candidates if c.get("status") == "Shortlisted"]
        interviews = [c for c in candidates if c.get("status") == "Interview"]
        avg = round(sum(float(c.get("ai_score", 0)) for c in candidates) / len(candidates), 1) if candidates else 0
        reply = (
            f"Pipeline Summary across **{len(candidates)}** candidates and **{len(jobs)}** open roles:\n"
            f"- **Average AI Score:** {avg}%\n"
            f"- **Shortlisted:** {len(shortlisted)} ({', '.join(c['name'] for c in shortlisted[:4]) or 'None'})\n"
            f"- **In Interview:** {len(interviews)} ({', '.join(c['name'] for c in interviews[:4]) or 'None'})"
        )
        return jsonify({"reply": reply})

    # 5. Missing skills / gap analysis
    if any(w in q for w in ("missing", "gap", "weak", "lack")):
        gap_counts: Dict[str, int] = {}
        for c in candidates:
            for m in c.get("missing_skills", []):
                gap_counts[m] = gap_counts.get(m, 0) + 1
        top_gaps = sorted(gap_counts.items(), key=lambda kv: kv[1], reverse=True)[:5]
        if top_gaps:
            gap_text = ", ".join(f"{k} ({v} candidates)" for k, v in top_gaps)
            reply = f"Most common missing required skills in the current pool: **{gap_text}**."
        else:
            reply = "Great news — current candidates cover all required skills for their target roles."
        return jsonify({"reply": reply})

    # 6. Top candidates (default intelligent response)
    if candidates:
        top3 = candidates[:3]
        lines = [
            f"{idx}. **{c['name']}** — **{c['ai_score']}%** ({c['rank_tier']}) for *{c['job_title']}* • {c['experience_years']} yrs"
            for idx, c in enumerate(top3, start=1)
        ]
        reply = (
            f"Here are the top ranked candidates right now:\n" + "\n".join(lines) +
            "\n\nTip: Ask me things like *\"Who knows Python and Docker?\"*, *\"Compare top 2\"*, or *\"Tell me about Priya\"*."
        )
    else:
        reply = "No resumes have been uploaded yet. Upload a resume from the panel on the left to see AI rankings."

    return jsonify({"reply": reply})


# ---------------------------------------------------------------------------
# AWS Status & SNS Test Endpoints
# ---------------------------------------------------------------------------

@app.route("/api/aws/status", methods=["GET"])
@require_auth
def api_aws_status():
    diag = get_aws_diagnostics()
    diag["sns_logs"] = store.get_sns_logs()
    return jsonify(diag)


@app.route("/api/aws/test-sns", methods=["POST"])
@require_auth
def api_test_sns():
    data = request.get_json(silent=True) or {}
    custom_msg = (data.get("message") or "").strip()
    event = send_sns_alert(
        subject="AI Resume Platform: Test Recruiter Alert",
        message=custom_msg or (
            f"Test notification triggered by {request.current_user.get('email')} "
            f"from host {socket.gethostname()} at {utc_now_iso()}."
        ),
        event_type="Manual SNS Test",
    )
    return jsonify({"message": "SNS alert processed", "sns_event": event})


# ---------------------------------------------------------------------------
# Application Entrypoint (Local & Amazon EC2 Compatible)
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    port = int(os.getenv("PORT", "5000"))
    debug_mode = os.getenv("FLASK_DEBUG", "true").lower() == "true"
    print(f"Starting AI Resume Ranking Platform on 0.0.0.0:{port} (Storage Mode: {store.mode})")
    app.run(host="0.0.0.0", port=port, debug=debug_mode)
