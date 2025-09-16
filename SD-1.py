import re
import csv
import requests
import json
from flask import Flask, render_template_string, request, jsonify, make_response
from bs4 import BeautifulSoup
from typing import List, Dict
from datetime import datetime
from functools import lru_cache
import firebase_admin
from firebase_admin import credentials, db as rtdb, firestore
import webbrowser
import threading
import time
import tkinter as tk
from tkinter import ttk, scrolledtext, messagebox, filedialog
from threading import Thread
import os
from dotenv import load_dotenv

# Load environment variables
load_dotenv()

# Initialize Flask app
app = Flask(__name__)
app.secret_key = os.getenv('FLASK_SECRET_KEY', 'default-secret-key')

# Initialize Firebase with RTDB and Firestore
try:
    cred = credentials.Certificate("firebase-key.json")
    firebase_app = firebase_admin.initialize_app(cred, {
        'databaseURL': 'https://cybersecurityproject-4b080-default-rtdb.firebaseio.com/'
    })
    db = firestore.client()
except FileNotFoundError:
    print("Warning: Firebase credentials file not found. Some features will be disabled.")
    firebase_app = firebase_admin.initialize_app(credentials.Certificate({}), {
        'databaseURL': 'https://cybersecurityproject-4b080-default-rtdb.firebaseio.com/'
    })
    db = None

# Configuration URLs
TEMPLATES_CSV_URL = "https://raw.githubusercontent.com/ShounakPalnitkar/csvfile/main/question_templates-1.csv"
CIS_CONTROLS_URL = "https://www.cisecurity.org/controls/cis-controls-list"
CIS_BENCHMARKS_URL = "https://www.cisecurity.org/cis-benchmarks"
HEADERS = {"User-Agent": "Mozilla/5.0"}
LLAMA_API_URL = "https://api.llama.ai/v1/complete"

# Maturity scale options
MATURITY_SCALE = [
    "Not Implemented",
    "Partially Implemented",
    "Mostly Implemented",
    "Fully Implemented"
]

# Theme colors
PRIMARY_COLOR = "#2c3e50"
SECONDARY_COLOR = "#3498db"
ACCENT_COLOR = "#e74c3c"
LIGHT_BG = "#ecf0f1"
DARK_TEXT = "#2c3e50"
LIGHT_TEXT = "#ecf0f1"

# CIS Controls Metadata
CIS_CONTROLS = {
    "001": {
        "name": "Inventory and Control of Enterprise Assets",
        "description": "Actively manage all enterprise assets connected to the infrastructure to prevent unauthorized access.",
        "guidance": "Maintain an accurate inventory of all devices that store, process, or transmit organizational data."
    },
    "002": {
        "name": "Inventory and Control of Software Assets",
        "description": "Actively manage all software on the network to prevent unauthorized or malicious software execution.",
        "guidance": "Implement application whitelisting and maintain an approved software inventory."
    },
    "003": {
        "name": "Data Protection",
        "description": "Protect sensitive information through processes and controls like encryption and access restrictions.",
        "guidance": "Classify data sensitivity and implement appropriate protection mechanisms."
    },
    "004": {
        "name": "Secure Configuration of Enterprise Assets and Software",
        "description": "Establish and maintain secure configurations for devices and software.",
        "guidance": "Implement and enforce security baselines for all systems."
    },
    "005": {
        "name": "Account Management",
        "description": "Control access to systems and data through proper account management.",
        "guidance": "Implement least privilege, role-based access controls, and regular account reviews."
    },
    "006": {
        "name": "Access Control Management",
        "description": "Limit access to systems and data to only authorized users and processes.",
        "guidance": "Implement strong authentication and authorization controls."
    },
    "007": {
        "name": "Continuous Vulnerability Management",
        "description": "Identify and remediate vulnerabilities through scanning and patching.",
        "guidance": "Establish a vulnerability management program with regular scanning."
    },
    "008": {
        "name": "Audit Log Management",
        "description": "Collect and analyze audit logs to detect and investigate incidents.",
        "guidance": "Implement centralized logging with appropriate retention periods."
    },
    "009": {
        "name": "Email and Web Browser Protections",
        "description": "Protect against malicious content from email and web browsing.",
        "guidance": "Implement filtering for malicious email attachments and web content."
    },
    "010": {
        "name": "Malware Defenses",
        "description": "Prevent or control the installation and execution of malicious code.",
        "guidance": "Implement anti-malware solutions with automatic updates."
    },
    "011": {
        "name": "Data Recovery",
        "description": "Maintain backups to restore systems and data after incidents.",
        "guidance": "Implement regular automated backups with periodic testing."
    },
    "012": {
        "name": "Network Infrastructure Management",
        "description": "Secure network devices to prevent unauthorized access.",
        "guidance": "Harden network devices and segment networks appropriately."
    },
    "013": {
        "name": "Network Monitoring and Defense",
        "description": "Monitor networks to detect and respond to attacks.",
        "guidance": "Implement intrusion detection/prevention systems."
    },
    "014": {
        "name": "Security Awareness and Training",
        "description": "Educate staff to recognize and avoid security risks.",
        "guidance": "Provide regular security training and phishing simulations."
    },
    "015": {
        "name": "Service Provider Management",
        "description": "Ensure third parties meet security requirements.",
        "guidance": "Establish security requirements in contracts and assess compliance."
    },
    "016": {
        "name": "Application Software Security",
        "description": "Develop secure software practices for in-house applications.",
        "guidance": "Implement secure SDLC practices and regular security testing."
    },
    "017": {
        "name": "Incident Response Management",
        "description": "Prepare for security incidents with response plans and testing.",
        "guidance": "Establish and regularly test an incident response plan."
    },
    "018": {
        "name": "Penetration Testing",
        "description": "Test organizational defenses through simulated attacks.",
        "guidance": "Conduct regular penetration tests and remediate findings."
    }
}

def get_control_name(control_id):
    """Get the official name of a CIS Control"""
    control_num = control_id.split('-')[1]
    return CIS_CONTROLS.get(control_num, {}).get("name", "CIS Control")

def get_control_description(control_id):
    """Get the official description of a CIS Control"""
    control_num = control_id.split('-')[1]
    return CIS_CONTROLS.get(control_num, {}).get("description", "No description available")

def get_control_guidance(control_id):
    """Get implementation guidance for a CIS Control"""
    control_num = control_id.split('-')[1]
    return CIS_CONTROLS.get(control_num, {}).get("guidance", "Refer to CIS documentation for implementation guidance")

def refine_question(text: str) -> str:
    """Refine question text with standard formatting improvements"""
    text = text.replace("{scope}", "").strip()
    text = re.sub(r'\bcis control (\d+)', r'CIS Control \1', text, flags=re.IGNORECASE)
    text = re.sub(r'\bcis benchmark', 'CIS Benchmark', text, flags=re.IGNORECASE)
    text = re.sub(r'\beffective utilize\b', 'effective implementation of', text, flags=re.IGNORECASE)
    text = re.sub(r'\bimplementations\b', 'implementations', text, flags=re.IGNORECASE)
    text = re.sub(r'\bmust\b', 'should', text, flags=re.IGNORECASE)
    text = re.sub(r'\bwill\b', 'can', text, flags=re.IGNORECASE)
    text = re.sub(r'\bmight\b', 'could', text, flags=re.IGNORECASE)
    text = text.strip()
    if not text.endswith('?'):
        text += '?'
    return text[0].upper() + text[1:]

def load_questions_from_firebase(source_type: str = None) -> List[Dict]:
    """Load the latest questions from Firebase Realtime Database with timestamps"""
    try:
        ref = rtdb.reference('/questions')
        questions = ref.get()
        if questions:
            questions_list = []
            for q_id, q_data in questions.items():
                if isinstance(q_data, dict):
                    if source_type is None or q_data.get('metadata', {}).get('source') == source_type:
                        questions_list.append(q_data)
            
            questions_list.sort(key=lambda x: x.get('template_id', ''))
            return questions_list
        return []
    except Exception as e:
        print(f"Error loading questions from Firebase RTDB: {e}")
        return []

def save_questions_to_firebase(questions: List[Dict]) -> bool:
    """Save questions to Firebase Realtime Database with timestamps"""
    try:
        ref = rtdb.reference('/questions')
        questions_dict = {}
        
        for q in questions:
            if not isinstance(q, dict):
                continue
                
            if 'last_updated' not in q:
                q['last_updated'] = datetime.utcnow().isoformat()
            
            if 'metadata' not in q:
                q['metadata'] = {}
            
            if 'source' not in q['metadata']:
                if q.get('template_id', '').startswith('CON-'):
                    q['metadata']['source'] = 'controls'
                elif q.get('template_id', '').startswith('BEN-'):
                    q['metadata']['source'] = 'benchmarks'
            
            if 'text' in q:
                q['text'] = refine_question(q['text'])
            
            questions_dict[q['template_id']] = q
            
        ref.update(questions_dict)
        return True
    except Exception as e:
        print(f"Error saving questions to Firebase RTDB: {e}")
        return False

def update_question_in_firebase(question_id: str, updated_data: Dict) -> bool:
    """Update a single question in Firebase"""
    try:
        ref = rtdb.reference(f'/questions/{question_id}')
        updated_data['last_updated'] = datetime.utcnow().isoformat()
        
        if 'text' in updated_data:
            updated_data['text'] = refine_question(updated_data['text'])
            
        ref.update(updated_data)
        return True
    except Exception as e:
        print(f"Error updating question {question_id} in Firebase: {e}")
        return False

def delete_question_from_firebase(question_id: str) -> bool:
    """Delete a question from Firebase"""
    try:
        ref = rtdb.reference(f'/questions/{question_id}')
        ref.delete()
        return True
    except Exception as e:
        print(f"Error deleting question {question_id} from Firebase: {e}")
        return False

@lru_cache(maxsize=1)
def fetch_templates() -> List[Dict[str, str]]:
    """Fetch question templates from CSV"""
    try:
        response = requests.get(TEMPLATES_CSV_URL, headers=HEADERS, timeout=10)
        response.raise_for_status()
        lines = response.text.strip().splitlines()
        reader = csv.DictReader(lines)
        templates = []
        for row in reader:
            template = row.get("question_template", "").strip()
            template = template.replace("{scope}", "").strip()
            ttype = row.get("template_type", "").strip().upper()
            if template and ttype in ["CONTROLS", "BENCHMARKS"]:
                templates.append({"template": template, "type": ttype})
        return templates
    except Exception as e:
        print(f"Error fetching templates: {e}")
        return []

def clean_control_text(text: str) -> str:
    """Clean CIS Controls text"""
    text = re.sub(r'(Subscribe Now|Click on the individual CIS Control.*|Learn More|Download|More Info).*', '', text, flags=re.IGNORECASE).strip()
    text = re.sub(r'\s*\|\s*$', '', text)
    if len(text) < 20 or re.match(r'^[\W\d_]+$', text):
        return ''
    return text

def clean_benchmark_text(text: str) -> str:
    """Clean CIS Benchmarks text"""
    text = re.sub(r'\| Subscribe Now|DOWNLOAD BENCHMARKS|Learn More|Click here.*', '', text, flags=re.IGNORECASE)
    text = re.sub(r'Step \d+.*', '', text, flags=re.IGNORECASE)
    text = re.sub(r'\s{2,}', ' ', text).strip()
    if len(text) < 20 or re.match(r'^[\W\d_]+$', text):
        return ''
    return text

def scrape_cis_content(url: str, source_type: str = "controls") -> List[str]:
    """Scrape content from CIS website"""
    try:
        response = requests.get(url, headers=HEADERS, timeout=15)
        response.raise_for_status()
        soup = BeautifulSoup(response.text, "html.parser")

        for tag in ["script", "style", "footer", "nav", "header"]:
            for el in soup.find_all(tag):
                el.decompose()

        raw_texts = []
        for text in soup.find_all(string=True):
            text = text.strip()
            if 20 < len(text) < 180 and re.search(r"[a-zA-Z]", text):
                if source_type == "controls":
                    if re.match(r"CIS Control \d+: ", text):
                        cleaned = clean_control_text(text)
                        if cleaned:
                            raw_texts.append(cleaned)
                else:
                    if re.match(r"^[A-Z][\w\s\.-]+(?:STIG)?\s*\(\d+\.\d+(?:\.\d+)?\)", text):
                        cleaned = clean_benchmark_text(text)
                        if cleaned:
                            raw_texts.append(cleaned)

        return list(dict.fromkeys(raw_texts))
    except Exception as e:
        print(f"Error scraping {url}: {e}")
        return []

def refine_question_with_llama(question_text: str, context: str, api_key: str) -> str:
    """Refine the question text using the Llama API with enhanced prompt engineering"""
    if not api_key or not question_text:
        return question_text
        
    try:
        headers = {
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json"
        }
        
        prompt = f"""As a senior cybersecurity professional, refine this assessment question to be more professional, precise, and suitable for maturity evaluation:

Original Question: "{question_text}"

Context: {context}

Guidelines:
1. Maintain technical accuracy
2. Use formal, professional language
3. Ensure clarity and specificity
4. Align with NIST CSF, CIS, and ISO 27001 standards
5. Make it suitable for maturity-scale evaluation
6. Avoid ambiguity and leading phrasing
7. Include measurable criteria where possible

Examples:
- "Do you have backups?" → "What is the frequency and verification process for critical data backups?"
- "Is logging enabled?" → "To what extent are security events logged, centralized, and retained according to policy?"

Provide only the refined question:"""
        
        data = {
            "prompt": prompt,
            "max_tokens": 250,
            "temperature": 0.3,
            "top_p": 0.9,
            "frequency_penalty": 0.2,
            "presence_penalty": 0.1,
            "stop": ["\n\n"]
        }
        
        response = requests.post(LLAMA_API_URL, headers=headers, json=data, timeout=25)
        response.raise_for_status()
        
        refined_question = response.json().get("choices", [{}])[0].get("text", "").strip()
        refined_question = re.sub(r'^["\']|["\']$', '', refined_question)
        
        if not refined_question or len(refined_question) < len(question_text)/2:
            return question_text
            
        return refined_question
        
    except Exception as e:
        print(f"Error refining question with Llama API: {e}")
        return question_text

def improve_question(original_question: str) -> str:
    """Improve the question using professional cybersecurity standards"""
    improved = original_question
    
    if not improved.endswith("?"):
        improved += "?"
    improved = improved[0].upper() + improved[1:]
    
    professional_replacements = {
        r'\byou\b': 'the organization',
        r'\byour\b': "the organization's",
        r'\bdo you\b': 'does the organization',
        r'\bare you\b': 'is the organization',
        r'\bhave you\b': 'has the organization',
        r'\bis there\b': 'are there',
        r'\bdo we\b': 'does the organization',
        r'\bare we\b': 'is the organization',
        r'\bimplemented\?': 'in place and operational?',
        r'\buse\b': 'utilize',
        r'\bset up\b': 'configured and implemented',
        r'\bcheck\b': 'verify and validate',
        r'\bmake sure\b': 'ensure',
        r'\blook at\b': 'review and analyze',
        r'\bhow often\b': 'what is the frequency with which',
        r'\bwho\b': 'which personnel or roles',
        r'\bwhat\b': 'which specific',
        r'\bwhy\b': 'for what purpose',
    }
    
    for pattern, replacement in professional_replacements.items():
        improved = re.sub(pattern, replacement, improved, flags=re.IGNORECASE)
    
    return improved

def extract_control_title(text: str) -> str:
    """Extract a clean title from control text"""
    if re.match(r"CIS Control \d+: ", text):
        return text.strip()
    if len(text.split()) <= 12:
        return text.strip()
    return " ".join(text.split()[:10]) + "..."

def extract_benchmark_title(text: str) -> str:
    """Extract a clean title from benchmark text"""
    match = re.match(r"^([A-Z][\w\s\.-]+(?:STIG)?\s*\(\d+\.\d+(?:\.\d+)?\))", text)
    if match:
        return match.group(1).strip()
    if len(text.split()) <= 12:
        return text.strip()
    return " ".join(text.split()[:10]) + "..."

def format_question(template: str, content: str, source_type: str, api_key: str = None) -> str:
    """Format a question using the template and content"""
    if source_type == "controls":
        title = extract_control_title(content)
    else:
        title = extract_benchmark_title(content)
    
    if len(title) > 100:
        title = title[:100].rsplit(" ", 1)[0] + "..."
    
    q = template.replace("{control}", title).replace("{content}", content)
    
    q = refine_question(q)
    q = improve_question(q)
    
    if api_key:
        context = f"""
        {'Control' if source_type == 'controls' else 'Benchmark'}: {content}
        Template Used: {template}
        Assessment Framework: CIS Maturity Scale
        Target Audience: Senior Security Professionals
        """
        q = refine_question_with_llama(q, context, api_key)
    
    return q

def generate_questions(all_templates: List[Dict[str, str]], contents: List[str], source_type: str, api_key: str = None) -> List[Dict[str, str]]:
    """Generate questions from templates and scraped content"""
    questions = []
    target_type = "CONTROLS" if source_type == "controls" else "BENCHMARKS"
    templates = [t["template"] for t in all_templates if t["type"] == target_type]
    limit = min(20, len(templates), len(contents))
    
    prefix = "CON" if source_type == "controls" else "BEN"
    
    existing_questions = load_questions_from_firebase(source_type)
    existing_ids = {q['template_id'] for q in existing_questions}
    
    for i in range(limit):
        template_id = f"{prefix}-{i+1:03d}"
        
        if template_id in existing_ids:
            continue
            
        q = format_question(templates[i], contents[i], source_type, api_key)
        questions.append({
            "template_id": template_id,
            "text": q,
            "options": MATURITY_SCALE,
            "metadata": {
                "source": source_type,
                "template_used": templates[i],
                "content": contents[i],
                "generated_at": datetime.utcnow().isoformat()
            },
            "last_updated": datetime.utcnow().isoformat()
        })
    
    if questions:
        save_questions_to_firebase(questions)
    
    all_questions = load_questions_from_firebase(source_type)
    all_questions.sort(key=lambda x: x.get('template_id', ''))
    return all_questions

HTML_TEMPLATE = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>CIS Security Assessment</title>
    <link href="https://fonts.googleapis.com/css2?family=Roboto:wght@300;400;500;700&display=swap" rel="stylesheet">
    <style>
        :root {
            --primary-color: {{ primary_color }};
            --secondary-color: {{ secondary_color }};
            --accent-color: {{ accent_color }};
            --light-bg: {{ light_bg }};
            --dark-text: {{ dark_text }};
            --light-text: {{ light_text }};
        }
        
        body {
            font-family: 'Roboto', sans-serif;
            margin: 0;
            padding: 0;
            background-color: #f5f7fa;
            color: #333;
        }
        
        .container {
            max-width: 1200px;
            margin: 0 auto;
            padding: 20px;
        }
        
        header {
            background-color: var(--primary-color);
            color: white;
            padding: 20px 0;
            margin-bottom: 30px;
            box-shadow: 0 2px 10px rgba(0,0,0,0.1);
        }
        
        h1 {
            margin: 0;
            font-weight: 500;
            font-size: 28px;
        }
        
        .card {
            background: white;
            border-radius: 8px;
            box-shadow: 0 2px 10px rgba(0,0,0,0.05);
            margin-bottom: 20px;
            overflow: hidden;
        }
        
        .card-header {
            background-color: var(--secondary-color);
            color: white;
            padding: 15px 20px;
            font-weight: 500;
        }
        
        .card-body {
            padding: 20px;
        }
        
        .form-group {
            margin-bottom: 20px;
        }
        
        label {
            display: block;
            margin-bottom: 8px;
            font-weight: 500;
            color: var(--dark-text);
        }
        
        select, input {
            width: 100%;
            padding: 10px;
            border: 1px solid #ddd;
            border-radius: 4px;
            font-size: 14px;
            transition: border 0.3s;
        }
        
        select:focus, input:focus {
            outline: none;
            border-color: var(--secondary-color);
        }
        
        .btn {
            background-color: var(--secondary-color);
            color: white;
            border: none;
            padding: 10px 20px;
            border-radius: 4px;
            cursor: pointer;
            font-size: 14px;
            font-weight: 500;
            transition: background-color 0.3s;
        }
        
        .btn:hover {
            background-color: var(--primary-color);
        }
        
        .btn-block {
            display: block;
            width: 100%;
        }
        
        .question-container {
            display: flex;
            margin-bottom: 25px;
            gap: 20px;
        }
        
        .question {
            flex: 2;
            border-left: 4px solid var(--secondary-color);
            padding-left: 15px;
        }
        
        .question h3 {
            margin-top: 0;
            color: var(--primary-color);
            font-weight: 500;
        }
        
        .control-info {
            flex: 1;
            background-color: #f8f9fa;
            border-radius: 8px;
            padding: 15px;
            border-left: 4px solid var(--accent-color);
            box-shadow: 0 2px 5px rgba(0,0,0,0.05);
        }
        
        .control-info h4 {
            margin-top: 0;
            color: var(--accent-color);
            border-bottom: 1px solid #ddd;
            padding-bottom: 8px;
        }
        
        .control-info p {
            margin-bottom: 10px;
            font-size: 14px;
            line-height: 1.5;
        }
        
        .control-info strong {
            color: var(--primary-color);
        }
        
        .options {
            margin: 15px 0;
        }
        
        .options label {
            display: block;
            margin-bottom: 10px;
            padding: 10px;
            background-color: var(--light-bg);
            border-radius: 4px;
            cursor: pointer;
            transition: background-color 0.2s;
        }
        
        .options label:hover {
            background-color: #e0e5eb;
        }
        
        .options input {
            width: auto;
            margin-right: 10px;
        }
        
        .last-updated {
            font-size: 12px;
            color: #777;
            font-style: italic;
        }
        
        .progress-container {
            margin: 30px 0;
        }
        
        .progress-bar {
            height: 6px;
            background-color: #e0e0e0;
            border-radius: 3px;
            overflow: hidden;
        }
        
        .progress {
            height: 100%;
            background-color: var(--secondary-color);
            width: 0%;
            transition: width 0.3s;
        }
        
        .status-bar {
            display: flex;
            justify-content: space-between;
            margin-top: 5px;
            font-size: 12px;
            color: #777;
        }
        
        .tab-container {
            display: flex;
            border-bottom: 1px solid #ddd;
            margin-bottom: 20px;
        }
        
        .tab {
            padding: 10px 20px;
            cursor: pointer;
            border-bottom: 3px solid transparent;
            transition: all 0.3s;
        }
        
        .tab.active {
            border-bottom-color: var(--secondary-color);
            color: var(--secondary-color);
            font-weight: 500;
        }
        
        .tab:hover:not(.active) {
            border-bottom-color: #ccc;
        }
        
        .hidden {
            display: none;
        }
        
        .assessment-result {
            margin-bottom: 20px;
            padding: 15px;
            background-color: #f8f9fa;
            border-radius: 8px;
            border-left: 4px solid var(--secondary-color);
        }
        
        .assessment-result h3 {
            margin-top: 0;
            color: var(--primary-color);
        }
        
        .assessment-result p {
            margin: 5px 0;
        }
        
        .assessment-result strong {
            color: var(--primary-color);
        }
        
        .score-meter {
            height: 20px;
            background-color: #e0e0e0;
            border-radius: 10px;
            margin: 10px 0;
            overflow: hidden;
        }
        
        .score-progress {
            height: 100%;
            background-color: var(--secondary-color);
            width: 0%;
            transition: width 1s;
        }
        
        @media (max-width: 768px) {
            .container {
                padding: 10px;
            }
            
            .card-body {
                padding: 15px;
            }
            
            .question-container {
                flex-direction: column;
            }
            
            .question, .control-info {
                flex: none;
                width: 100%;
            }
        }
    </style>
</head>
<body>
    <header>
        <div class="container">
            <h1>CIS Security Assessment Questionnaire</h1>
        </div>
    </header>
    
    <div class="container">
        <div class="card">
            <div class="card-body">
                <div class="tab-container">
                    <div class="tab active" onclick="switchTab('generate')">Generate Questions</div>
                    <div class="tab" onclick="switchTab('view')">View Assessment</div>
                    <div class="tab" onclick="switchTab('results')">View Results</div>
                </div>
                
                <div id="generate-tab">
                    <form method="POST">
                        <div class="form-group">
                            <label for="source">Question Source:</label>
                            <select name="source" id="source">
                                <option value="controls">CIS Controls</option>
                                <option value="benchmarks">CIS Benchmarks</option>
                            </select>
                        </div>
                        
                        <div class="form-group">
                            <label for="api_key">Llama API Key (optional):</label>
                            <input type="password" name="api_key" id="api_key" placeholder="Enter your API key for question refinement">
                        </div>
                        
                        <button type="submit" class="btn btn-block">Generate Questions</button>
                    </form>
                </div>
                
                <div id="view-tab" class="hidden">
                    <div class="progress-container">
                        <div class="progress-bar">
                            <div class="progress" id="assessment-progress"></div>
                        </div>
                        <div class="status-bar">
                            <span id="progress-text">0% Complete</span>
                            <span id="question-count">0 of {{ questions|length }} questions answered</span>
                        </div>
                    </div>
                    
                    <form id="assessment-form">
                        <div class="form-group">
                            <label for="assessment-name">Assessment Name:</label>
                            <input type="text" id="assessment-name" name="assessment_name" required placeholder="Enter a name for this assessment">
                        </div>
                        
                        {% for question in questions %}
                        <div class="question-container">
                            <div class="question">
                                <h3>Q{{ loop.index }}: {{ question.text }}</h3>
                                <div class="options">
                                    {% for option in question.options %}
                                    <label>
                                        <input type="radio" name="q{{ question.template_id }}" value="{{ option }}" onchange="updateProgress()">
                                        {{ option }}
                                    </label>
                                    {% endfor %}
                                </div>
                                <div class="last-updated">Last updated: {{ question.last_updated }}</div>
                            </div>
                            
                            {% if question.template_id.startswith('CON-') %}
                            <div class="control-info">
                                <h4>CIS Control {{ question.template_id.split('-')[1] }}: {{ get_control_name(question.template_id) }}</h4>
                                <p><strong>Description:</strong> {{ get_control_description(question.template_id) }}</p>
                                <p><strong>Implementation Guidance:</strong> {{ get_control_guidance(question.template_id) }}</p>
                            </div>
                            {% endif %}
                        </div>
                        {% endfor %}
                        
                        <button type="button" class="btn" onclick="submitAssessment()">Submit Assessment</button>
                    </form>
                </div>
                
                <div id="results-tab" class="hidden">
                    <h2>Assessment Results</h2>
                    <button class="btn" onclick="clearResults()" style="margin-bottom: 15px;">Clear All Results</button>
                    <div id="results-container">
                        <p>Loading assessment results...</p>
                    </div>
                </div>
            </div>
        </div>
    </div>
    
    <script>
        function switchTab(tabName) {
            document.querySelectorAll('.tab').forEach(tab => {
                tab.classList.remove('active');
            });
            
            document.querySelectorAll('[id$="-tab"]').forEach(tab => {
                tab.classList.add('hidden');
            });
            
            document.querySelector(`.tab[onclick="switchTab('${tabName}')"]`).classList.add('active');
            document.getElementById(`${tabName}-tab`).classList.remove('hidden');
            
            if (tabName === 'results') {
                loadAssessmentResults();
            }
        }
        
        function updateProgress() {
            const form = document.getElementById('assessment-form');
            const totalQuestions = {{ questions|length }};
            const answered = Array.from(form.elements).filter(el => el.checked).length;
            const percentage = Math.round((answered / totalQuestions) * 100);
            
            document.getElementById('assessment-progress').style.width = `${percentage}%`;
            document.getElementById('progress-text').textContent = `${percentage}% Complete`;
            document.getElementById('question-count').textContent = `${answered} of ${totalQuestions} questions answered`;
        }
        
        function submitAssessment() {
            const form = document.getElementById('assessment-form');
            const assessmentName = document.getElementById('assessment-name').value;
            
            if (!assessmentName) {
                alert("Please enter an assessment name");
                return;
            }
            
            const formData = new FormData(form);
            const answers = {};
            
            // Collect all answers
            formData.forEach((value, key) => {
                if (key.startsWith('q')) {
                    answers[key] = value;
                }
            });
            
            // Prepare data for submission
            const submission = {
                assessment_name: assessmentName,
                answers: answers,
                timestamp: new Date().toISOString(),
                total_questions: {{ questions|length }},
                answered_questions: Object.keys(answers).length,
                completion_percentage: Math.round((Object.keys(answers).length / {{ questions|length }}) * 100)
            };
            
            // Send to server
            fetch('/submit-assessment', {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                },
                body: JSON.stringify(submission)
            })
            .then(response => response.json())
            .then(data => {
                if (data.success) {
                    alert("Assessment submitted successfully!");
                    loadAssessmentResults();
                    switchTab('results');
                } else {
                    alert("Error submitting assessment: " + data.message);
                }
            })
            .catch(error => {
                alert("Error submitting assessment: " + error);
            });
        }
        
        function loadAssessmentResults() {
            fetch('/api/assessments')
                .then(response => {
                    if (!response.ok) {
                        throw new Error('Network response was not ok');
                    }
                    return response.json();
                })
                .then(data => {
                    const container = document.getElementById('results-container');
                    if (data.length === 0) {
                        container.innerHTML = '<p>No assessment results found.</p>';
                        return;
                    }
                    
                    let html = '';
                    data.forEach(assessment => {
                        const date = new Date(assessment.timestamp);
                        const formattedDate = date.toLocaleString();
                        
                        html += `
                            <div class="assessment-result">
                                <h3>${assessment.assessment_name}</h3>
                                <p><strong>Date:</strong> ${formattedDate}</p>
                                <p><strong>Completed:</strong> ${assessment.completion_percentage}% (${assessment.answered_questions}/${assessment.total_questions} questions)</p>
                                
                                <div class="score-meter">
                                    <div class="score-progress" style="width: ${assessment.overall_score || 0}%"></div>
                                </div>
                                <p><strong>Overall Score:</strong> ${assessment.overall_score || 0}%</p>
                                
                                <p><strong>Maturity Breakdown:</strong></p>
                                <ul>
                                    <li>Fully Implemented: ${assessment.maturity_scores?.['Fully Implemented'] || 0}</li>
                                    <li>Mostly Implemented: ${assessment.maturity_scores?.['Mostly Implemented'] || 0}</li>
                                    <li>Partially Implemented: ${assessment.maturity_scores?.['Partially Implemented'] || 0}</li>
                                    <li>Not Implemented: ${assessment.maturity_scores?.['Not Implemented'] || 0}</li>
                                </ul>
                                
                                <button class="btn" onclick="viewAssessmentDetails('${assessment.id}')">View Details</button>
                            </div>
                        `;
                    });
                    
                    container.innerHTML = html;
                })
                .catch(error => {
                    document.getElementById('results-container').innerHTML = 
                        '<p>Error loading assessment results: ' + error + '</p>';
                });
        }
        
        function viewAssessmentDetails(assessmentId) {
            fetch(`/api/assessments/${assessmentId}`)
                .then(response => response.json())
                .then(data => {
                    let detailsHtml = `
                        <h3>${data.assessment_name} - Detailed Results</h3>
                        <p><strong>Date:</strong> ${new Date(data.timestamp).toLocaleString()}</p>
                        <p><strong>Overall Score:</strong> ${data.overall_score || 0}%</p>
                        <hr>
                        <h4>Question Responses:</h4>
                        <ul>
                    `;
                    
                    for (const [questionId, answer] of Object.entries(data.answers)) {
                        detailsHtml += `
                            <li>
                                <strong>${questionId}:</strong> ${answer}
                            </li>
                        `;
                    }
                    
                    detailsHtml += '</ul>';
                    
                    document.getElementById('results-container').innerHTML = detailsHtml;
                })
                .catch(error => {
                    alert('Error loading assessment details: ' + error);
                });
        }
        
        function clearResults() {
            if (confirm("Are you sure you want to delete all assessment results? This cannot be undone.")) {
                fetch('/clear-results', {
                    method: 'POST'
                })
                .then(response => response.json())
                .then(data => {
                    if (data.success) {
                        alert("All results cleared successfully");
                        loadAssessmentResults();
                    } else {
                        alert("Error clearing results: " + data.message);
                    }
                })
                .catch(error => {
                    alert("Error clearing results: " + error);
                });
            }
        }
        
        document.addEventListener('DOMContentLoaded', updateProgress);
    </script>
</body>
</html>
"""

class QuestionEditorGUI:
    def __init__(self):
        self.root = tk.Tk()
        self.root.title("CIS Security Assessment Tool - Professional Editor")
        self.root.geometry("1200x800")
        self.current_question_id = None
        self.api_key = None
        
        self.style = ttk.Style()
        self.style.theme_use('clam')
        
        self.style.configure('.', background=LIGHT_BG)
        self.style.configure('TFrame', background=LIGHT_BG)
        self.style.configure('TLabel', background=LIGHT_BG, font=('Roboto', 10), foreground=DARK_TEXT)
        self.style.configure('Header.TLabel', font=('Roboto', 12, 'bold'), foreground=PRIMARY_COLOR)
        self.style.configure('TButton', font=('Roboto', 10), padding=5, background=SECONDARY_COLOR, foreground=LIGHT_TEXT)
        self.style.map('TButton', 
                      background=[('active', PRIMARY_COLOR), ('disabled', '#cccccc')],
                      foreground=[('active', LIGHT_TEXT), ('disabled', '#666666')])
        
        self.style.configure('Treeview', font=('Roboto', 10), rowheight=25)
        self.style.configure('Treeview.Heading', font=('Roboto', 10, 'bold'))
        self.style.map('Treeview', background=[('selected', SECONDARY_COLOR)])
        
        self.create_widgets()
        self.load_questions()
        self.auto_refresh()
    
    def create_widgets(self):
        main_container = ttk.Frame(self.root)
        main_container.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
        
        header_frame = ttk.Frame(main_container)
        header_frame.pack(fill=tk.X, pady=(0, 10))
        
        ttk.Label(
            header_frame,
            text="CIS Security Assessment Question Editor",
            style='Header.TLabel'
        ).pack(side=tk.LEFT)
        
        ttk.Button(
            header_frame,
            text="Refresh",
            command=self.load_questions
        ).pack(side=tk.RIGHT, padx=5)
        
        content_frame = ttk.Frame(main_container)
        content_frame.pack(fill=tk.BOTH, expand=True)
        
        list_frame = ttk.Frame(content_frame)
        list_frame.pack(side=tk.LEFT, fill=tk.Y, padx=(0, 10))
        
        search_frame = ttk.Frame(list_frame)
        search_frame.pack(fill=tk.X, pady=(0, 10))
        
        ttk.Label(search_frame, text="Search:").pack(side=tk.LEFT)
        self.search_entry = ttk.Entry(search_frame)
        self.search_entry.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=5)
        self.search_entry.bind('<KeyRelease>', self.filter_questions)
        
        self.tree = ttk.Treeview(
            list_frame,
            columns=('id', 'text', 'last_updated'),
            show='headings',
            selectmode='browse'
        )
        
        self.tree.heading('id', text='ID')
        self.tree.column('id', width=100, anchor=tk.W)
        self.tree.heading('text', text='Question Text')
        self.tree.column('text', width=400, anchor=tk.W)
        self.tree.heading('last_updated', text='Last Updated')
        self.tree.column('last_updated', width=150, anchor=tk.W)
        
        scrollbar = ttk.Scrollbar(list_frame, orient=tk.VERTICAL, command=self.tree.yview)
        self.tree.configure(yscroll=scrollbar.set)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)
        self.tree.pack(fill=tk.BOTH, expand=True)
        
        self.tree.bind('<<TreeviewSelect>>', self.on_question_select)
        
        editor_frame = ttk.Frame(content_frame)
        editor_frame.pack(side=tk.RIGHT, fill=tk.BOTH, expand=True)
        
        id_frame = ttk.Frame(editor_frame)
        id_frame.pack(fill=tk.X, pady=(0, 10))
        
        ttk.Label(id_frame, text="Question ID:").pack(side=tk.LEFT)
        self.question_id_label = ttk.Label(id_frame, text="", font=('Roboto', 10, 'bold'))
        self.question_id_label.pack(side=tk.LEFT, padx=5)
        
        ttk.Label(editor_frame, text="Question Text:").pack(anchor=tk.W)
        self.question_text = scrolledtext.ScrolledText(
            editor_frame,
            wrap=tk.WORD,
            width=80,
            height=5,
            font=('Roboto', 10),
            padx=5,
            pady=5,
            bd=2,
            relief=tk.GROOVE
        )
        self.question_text.pack(fill=tk.BOTH, expand=True, pady=(0, 10))
        
        options_frame = ttk.Frame(editor_frame)
        options_frame.pack(fill=tk.X, pady=(0, 10))
        
        ttk.Label(options_frame, text="Options (one per line):").pack(anchor=tk.W)
        self.options_text = scrolledtext.ScrolledText(
            options_frame,
            wrap=tk.WORD,
            width=80,
            height=3,
            font=('Roboto', 10),
            padx=5,
            pady=5,
            bd=2,
            relief=tk.GROOVE
        )
        self.options_text.pack(fill=tk.BOTH, expand=True)
        
        button_frame = ttk.Frame(editor_frame)
        button_frame.pack(fill=tk.X, pady=(10, 0))
        
        ttk.Button(
            button_frame,
            text="Save Changes",
            command=self.save_question
        ).pack(side=tk.LEFT, padx=5)
        
        ttk.Button(
            button_frame,
            text="Delete Question",
            command=self.delete_question
        ).pack(side=tk.LEFT, padx=5)
        
        ttk.Button(
            button_frame,
            text="New Question",
            command=self.new_question
        ).pack(side=tk.LEFT, padx=5)
        
        ttk.Button(
            button_frame,
            text="Export Questions",
            command=self.export_questions
        ).pack(side=tk.RIGHT, padx=5)
        
        self.status_bar = ttk.Label(
            editor_frame,
            text="Ready",
            relief=tk.SUNKEN,
            anchor=tk.W
        )
        self.status_bar.pack(fill=tk.X, pady=(10, 0))
    
    def load_questions(self):
        try:
            for item in self.tree.get_children():
                self.tree.delete(item)
            
            questions = load_questions_from_firebase()
            
            for q in questions:
                self.tree.insert('', tk.END, values=(
                    q.get('template_id', ''),
                    q.get('text', '')[:100] + '...' if len(q.get('text', '')) > 100 else q.get('text', ''),
                    q.get('last_updated', '')[:16]
                ))
                
            self.status_bar.config(text=f"Loaded {len(questions)} questions")
                
        except Exception as e:
            messagebox.showerror("Error", f"Failed to load questions: {str(e)}")
            self.status_bar.config(text="Error loading questions")
    
    def filter_questions(self, event=None):
        search_term = self.search_entry.get().lower()
        
        for item in self.tree.get_children():
            values = self.tree.item(item)['values']
            if (search_term in values[0].lower() or 
                search_term in values[1].lower() or
                search_term in values[2].lower()):
                self.tree.item(item, tags=('match',))
                self.tree.selection_set(item)
            else:
                self.tree.item(item, tags=('no-match',))
    
    def on_question_select(self, event):
        selected = self.tree.focus()
        if not selected:
            return
            
        question_id = self.tree.item(selected)['values'][0]
        self.current_question_id = question_id
        
        questions = load_questions_from_firebase()
        question = next((q for q in questions if q.get('template_id') == question_id), None)
        
        if question:
            self.question_id_label.config(text=question_id)
            self.question_text.delete(1.0, tk.END)
            self.question_text.insert(tk.END, question.get('text', ''))
            
            self.options_text.delete(1.0, tk.END)
            self.options_text.insert(tk.END, '\n'.join(question.get('options', [])))
            
            self.status_bar.config(text=f"Editing question {question_id}")
    
    def save_question(self):
        if not self.current_question_id:
            messagebox.showwarning("Warning", "No question selected")
            return
            
        try:
            new_text = self.question_text.get(1.0, tk.END).strip()
            new_options = [opt.strip() for opt in self.options_text.get(1.0, tk.END).split('\n') if opt.strip()]
            
            if not new_text or not new_options:
                messagebox.showwarning("Warning", "Question text and options cannot be empty")
                return
                
            update_data = {
                'text': new_text,
                'options': new_options,
                'last_updated': datetime.utcnow().isoformat()
            }
            
            if update_question_in_firebase(self.current_question_id, update_data):
                messagebox.showinfo("Success", "Question updated successfully")
                self.load_questions()
                self.status_bar.config(text=f"Question {self.current_question_id} updated")
            else:
                messagebox.showerror("Error", "Failed to update question")
                self.status_bar.config(text="Error updating question")
                
        except Exception as e:
            messagebox.showerror("Error", f"Failed to save question: {str(e)}")
            self.status_bar.config(text=f"Error: {str(e)}")
    
    def delete_question(self):
        if not self.current_question_id:
            messagebox.showwarning("Warning", "No question selected")
            return
            
        if messagebox.askyesno("Confirm", "Are you sure you want to delete this question?"):
            try:
                if delete_question_from_firebase(self.current_question_id):
                    messagebox.showinfo("Success", "Question deleted successfully")
                    self.current_question_id = None
                    self.question_id_label.config(text="")
                    self.question_text.delete(1.0, tk.END)
                    self.options_text.delete(1.0, tk.END)
                    self.load_questions()
                    self.status_bar.config(text="Question deleted")
                else:
                    messagebox.showerror("Error", "Failed to delete question")
                    self.status_bar.config(text="Error deleting question")
            except Exception as e:
                messagebox.showerror("Error", f"Failed to delete question: {str(e)}")
                self.status_bar.config(text=f"Error: {str(e)}")
    
    def new_question(self):
        try:
            questions = load_questions_from_firebase()
            control_ids = [int(q['template_id'].split('-')[1]) for q in questions if q['template_id'].startswith('CON-')]
            benchmark_ids = [int(q['template_id'].split('-')[1]) for q in questions if q['template_id'].startswith('BEN-')]
            
            new_id = None
            if control_ids:
                new_id = f"CON-{max(control_ids) + 1:03d}"
            elif benchmark_ids:
                new_id = f"BEN-{max(benchmark_ids) + 1:03d}"
            else:
                new_id = "CON-001"
            
            new_question = {
                "template_id": new_id,
                "text": "Enter your question text here",
                "options": ["Option 1", "Option 2", "Option 3"],
                "metadata": {
                    "source": "controls" if new_id.startswith('CON-') else "benchmarks",
                    "content": "Manually added question",
                    "generated_at": datetime.utcnow().isoformat()
                },
                "last_updated": datetime.utcnow().isoformat()
            }
            
            if save_questions_to_firebase([new_question]):
                messagebox.showinfo("Success", "New question created successfully")
                self.load_questions()
                
                for item in self.tree.get_children():
                    if self.tree.item(item)['values'][0] == new_id:
                        self.tree.selection_set(item)
                        self.tree.focus(item)
                        self.on_question_select(None)
                        break
                
                self.status_bar.config(text=f"New question {new_id} created")
            else:
                messagebox.showerror("Error", "Failed to create new question")
                self.status_bar.config(text="Error creating question")
                
        except Exception as e:
            messagebox.showerror("Error", f"Failed to create new question: {str(e)}")
            self.status_bar.config(text=f"Error: {str(e)}")
    
    def export_questions(self):
        try:
            questions = load_questions_from_firebase()
            if not questions:
                messagebox.showwarning("Warning", "No questions to export")
                return
                
            file_path = filedialog.asksaveasfilename(
                defaultextension=".json",
                filetypes=[("JSON Files", "*.json"), ("All Files", "*.*")],
                title="Export Questions"
            )
            
            if not file_path:
                return
                
            export_data = {
                "metadata": {
                    "exported_at": datetime.utcnow().isoformat(),
                    "count": len(questions),
                    "source": "CIS Security Assessment Tool"
                },
                "questions": questions
            }
            
            with open(file_path, 'w') as f:
                json.dump(export_data, f, indent=2)
                
            messagebox.showinfo("Success", f"Exported {len(questions)} questions successfully")
            self.status_bar.config(text=f"Questions exported to {os.path.basename(file_path)}")
            
        except Exception as e:
            messagebox.showerror("Error", f"Failed to export questions: {str(e)}")
            self.status_bar.config(text=f"Error: {str(e)}")
    
    def auto_refresh(self):
        self.load_questions()
        self.root.after(30000, self.auto_refresh)
    
    def run(self):
        self.root.mainloop()

@app.route("/api/assessments")
def api_assessments():
    """Get assessments from both Firestore and RTDB"""
    assessments = []
    
    # Try Firestore first
    if db:
        try:
            docs = db.collection('assessments').order_by('timestamp', direction='DESCENDING').limit(10).get()
            for doc in docs:
                assessment = doc.to_dict()
                assessment['id'] = doc.id
                assessments.append(assessment)
        except Exception as e:
            print(f"Error fetching from Firestore: {e}")
    
    # If no results from Firestore, try RTDB
    if not assessments and rtdb:
        try:
            ref = rtdb.reference('/assessments')
            rtdb_assessments = ref.order_by_child('timestamp').limit_to_last(10).get()
            if rtdb_assessments:
                for assessment_id, assessment_data in rtdb_assessments.items():
                    assessment_data['id'] = assessment_id
                    assessments.append(assessment_data)
        except Exception as e:
            print(f"Error fetching from RTDB: {e}")
    
    # Sort by timestamp descending
    assessments.sort(key=lambda x: x.get('timestamp', ''), reverse=True)
    
    return jsonify(assessments[:10])  # Return only the 10 most recent

@app.route("/api/assessments/<assessment_id>")
def api_assessment_details(assessment_id):
    """Get assessment details from either Firestore or RTDB"""
    # Try Firestore first
    if db:
        try:
            doc = db.collection('assessments').document(assessment_id).get()
            if doc.exists:
                assessment = doc.to_dict()
                assessment['id'] = doc.id
                return jsonify(assessment)
        except Exception as e:
            print(f"Error fetching from Firestore: {e}")
    
    # If not found in Firestore, try RTDB
    if rtdb:
        try:
            ref = rtdb.reference(f'/assessments/{assessment_id}')
            assessment = ref.get()
            if assessment:
                assessment['id'] = assessment_id
                return jsonify(assessment)
        except Exception as e:
            print(f"Error fetching from RTDB: {e}")
    
    return jsonify({"error": "Assessment not found"}), 404

@app.route("/clear-results", methods=["POST"])
def clear_results():
    if not db or not rtdb:
        return jsonify({"success": False, "message": "Firebase not initialized"})
    
    try:
        # Clear Firestore assessments
        if db:
            docs = db.collection('assessments').get()
            for doc in docs:
                doc.reference.delete()
        
        # Clear RTDB assessments
        if rtdb:
            ref = rtdb.reference('/assessments')
            ref.delete()
        
        return jsonify({"success": True, "message": "All assessment results cleared"})
    except Exception as e:
        return jsonify({"success": False, "message": f"Error clearing results: {str(e)}"})

def sync_assessments():
    """Sync assessments between Firestore and RTDB"""
    if not db or not rtdb:
        return False
    
    try:
        # Get all from Firestore
        firestore_assessments = {}
        docs = db.collection('assessments').get()
        for doc in docs:
            firestore_assessments[doc.id] = doc.to_dict()
        
        # Get all from RTDB
        rtdb_ref = rtdb.reference('/assessments')
        rtdb_assessments = rtdb_ref.get() or {}
        
        # Find missing in RTDB and add them
        for assessment_id, assessment in firestore_assessments.items():
            if assessment_id not in rtdb_assessments:
                rtdb_ref.child(assessment_id).set(assessment)
        
        # Find missing in Firestore and add them
        for assessment_id, assessment in rtdb_assessments.items():
            if assessment_id not in firestore_assessments:
                db.collection('assessments').document(assessment_id).set(assessment)
        
        return True
    except Exception as e:
        print(f"Error syncing assessments: {e}")
        return False

def open_browser():
    time.sleep(1)
    webbrowser.open_new('http://localhost:5000/')

def run_flask_app():
    app.run(debug=True, use_reloader=False)

@app.route("/", methods=["GET", "POST"])
def index():
    questions = []
    if request.method == "POST":
        source = request.form.get("source", "controls")
        url = CIS_CONTROLS_URL if source == "controls" else CIS_BENCHMARKS_URL
        contents = scrape_cis_content(url, source_type=source)
        templates = fetch_templates()
        
        api_key = request.form.get("api_key", None)
        questions = generate_questions(templates, contents, source, api_key)
    else:
        controls_questions = load_questions_from_firebase("controls")
        benchmarks_questions = load_questions_from_firebase("benchmarks")
        questions = controls_questions + benchmarks_questions
        questions.sort(key=lambda x: x.get('template_id', ''))
    
    template_vars = {
        "questions": questions,
        "primary_color": PRIMARY_COLOR,
        "secondary_color": SECONDARY_COLOR,
        "accent_color": ACCENT_COLOR,
        "light_bg": LIGHT_BG,
        "dark_text": DARK_TEXT,
        "light_text": LIGHT_TEXT,
        "get_control_name": get_control_name,
        "get_control_description": get_control_description,
        "get_control_guidance": get_control_guidance
    }
    
    response = make_response(render_template_string(
        HTML_TEMPLATE, 
        **template_vars
    ))
    
    response.headers["Cache-Control"] = "no-cache, no-store, must-revalidate"
    response.headers["Pragma"] = "no-cache"
    response.headers["Expires"] = "0"
    
    return response

@app.route("/submit-assessment", methods=["POST"])
def submit_assessment():
    if not db or not rtdb:
        return jsonify({"success": False, "message": "Firebase not initialized"})
    
    try:
        data = request.get_json()
        if not data:
            return jsonify({"success": False, "message": "No data provided"})
        
        # Add additional metadata
        data['user_agent'] = request.headers.get('User-Agent', '')
        data['ip_address'] = request.remote_addr
        data['submission_date'] = datetime.utcnow().isoformat()
        
        # Calculate maturity scores
        maturity_scores = {
            "Not Implemented": 0,
            "Partially Implemented": 0,
            "Mostly Implemented": 0,
            "Fully Implemented": 0
        }
        
        for answer in data['answers'].values():
            if answer in maturity_scores:
                maturity_scores[answer] += 1
        
        data['maturity_scores'] = maturity_scores
        data['overall_score'] = round((
            maturity_scores["Partially Implemented"] * 0.33 +
            maturity_scores["Mostly Implemented"] * 0.66 +
            maturity_scores["Fully Implemented"]
        ) / data['total_questions'] * 100, 2)
        
        # Generate a unique ID for this assessment
        assessment_id = f"assessment_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}"
        data['id'] = assessment_id
        
        # Store in Firestore
        doc_ref = db.collection('assessments').document(assessment_id)
        doc_ref.set(data)
        
        # Store in Realtime Database
        rtdb_ref = rtdb.reference(f'/assessments/{assessment_id}')
        rtdb_ref.set(data)
        
        return jsonify({
            "success": True,
            "message": "Assessment saved successfully",
            "assessment_id": assessment_id
        })
        
    except Exception as e:
        return jsonify({
            "success": False,
            "message": f"Error saving assessment: {str(e)}"
        })

@app.route("/api/questions")
def api_questions():
    source = request.args.get("source", "controls")
    url = CIS_CONTROLS_URL if source == "controls" else CIS_BENCHMARKS_URL
    contents = scrape_cis_content(url, source_type=source)
    templates = fetch_templates()
    questions = generate_questions(templates, contents, source)
    return jsonify({
        "count": len(questions),
        "source": source,
        "questions": questions
    })

@app.route("/api/last-updated")
def api_last_updated():
    ref = rtdb.reference('/questions')
    questions = ref.order_by_child('last_updated').limit_to_last(1).get()
    if questions:
        last_q = list(questions.values())[0]
        return jsonify({"last_updated": last_q.get('last_updated')})
    return jsonify({"last_updated": None})

if __name__ == "__main__":
    flask_thread = Thread(target=run_flask_app)
    flask_thread.daemon = True
    flask_thread.start()
    
    threading.Thread(target=open_browser).start()
    
    editor = QuestionEditorGUI()
    editor.run()