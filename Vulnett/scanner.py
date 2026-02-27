import subprocess
import xml.etree.ElementTree as ET
import json
import sys
import os
from datetime import datetime
from flask import Flask, render_template, send_file, request, redirect, url_for
from pyngrok import ngrok
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak, Image
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.units import inch
import shutil
import platform
import socket

# Configuration
PORT = 5001
MAX_PORT_ATTEMPTS = 10
STATIC_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'static')
TEMPLATE_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'templates')

app = Flask(__name__, static_folder=STATIC_DIR, template_folder=TEMPLATE_DIR)

# Global State
CURRENT_TARGET = "scanme.nmap.org"
PUBLIC_URL = ""

# Ensure directories exist
os.makedirs(STATIC_DIR, exist_ok=True)
os.makedirs(TEMPLATE_DIR, exist_ok=True)

# ---------------- CORE LOGIC ----------------

def run_nmap(target):
    print(f"[*] Analyzing network perimeter: {target}")
    # standard scan for better coverage
    subprocess.run(["nmap", "-sV", "-T4", "--top-ports", "1000", "-oX", "scan.xml", target], capture_output=True)

def parse_nmap():
    if not os.path.exists("scan.xml"): return []
    try:
        tree = ET.parse("scan.xml")
        root = tree.getroot()
        results = []
        for port in root.findall('.//port'):
            state_node = port.find('state')
            if state_node is not None and state_node.get('state') == 'open':
                service_node = port.find('service')
                results.append({
                    "port": port.get('portid'),
                    "service": service_node.get('name') if service_node is not None else "unknown",
                    "product": service_node.get('product') if service_node is not None else ""
                })
        return results
    except Exception as e:
        print(f"[!] Nmap parse error: {e}")
        return []

def run_nuclei(target):
    print(f"[*] Probing for vulnerabilities...")
    subprocess.run(["nuclei", "-u", target, "-jsonl", "-o", "nuclei.json", "-ni"], capture_output=True)

def parse_nuclei():
    findings = []
    if not os.path.exists("nuclei.json"): return []
    try:
        with open("nuclei.json") as f:
            for line in f:
                if not line.strip(): continue
                data = json.loads(line)
                findings.append({
                    "name": data.get("info", {}).get("name") or data.get("template-id"),
                    "severity": data.get("info", {}).get("severity", "info").lower(),
                    "description": data.get("info", {}).get("description", "No description provided."),
                    "reference": data.get("info", {}).get("reference", []),
                    "host": data.get("host")
                })
    except Exception as e:
        print(f"[!] Nuclei parse error: {e}")
    return findings

# ---------------- CORE LOGIC ----------------

def find_available_port(start_port, max_attempts=MAX_PORT_ATTEMPTS):
    for port in range(start_port, start_port + max_attempts):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            try:
                s.bind(('0.0.0.0', port))
                return port
            except socket.error:
                continue
    return start_port 

def get_stats(findings):
    stats = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for f in findings:
        sev = f["severity"]
        if sev in stats:
            stats[sev] += 1
    return stats

def calculate_score(findings):
    weights = {"critical": 10, "high": 7, "medium": 4, "low": 2, "info": 0}
    total_score = sum(weights.get(f["severity"], 0) for f in findings)
    normalized = min(total_score * 5, 100) 
    level = "High" if normalized >= 50 else "Medium" if normalized >= 20 else "Low"
    return normalized, level

# ---------------- PDF GENERATOR (VulnettReport class same as before) ----------------
# [Keeping VulnettReport class from previous step]

class VulnettReport:
    def __init__(self, filename, target, ports, findings, score, level, stats):
        self.filename = filename
        self.target = target
        self.ports = ports
        self.findings = findings
        self.score = score
        self.level = level
        self.stats = stats
        self.styles = getSampleStyleSheet()
        self._setup_custom_styles()

    def _setup_custom_styles(self):
        self.styles.add(ParagraphStyle(name='VulnettTitle', parent=self.styles['Title'], fontSize=28, textColor=colors.black, alignment=1, spaceAfter=20))
        self.styles.add(ParagraphStyle(name='AppleBody', parent=self.styles['Normal'], fontSize=11, leading=14, textColor=colors.HexColor("#333333")))

    def generate(self):
        doc = SimpleDocTemplate(self.filename, pagesize=A4, rightMargin=40, leftMargin=40, topMargin=40, bottomMargin=40)
        elements = [Paragraph("VULNETT SECURITY SYSTEMS", self.styles['VulnettTitle']), Paragraph(f"Digital Intelligence Audit: {self.target}", self.styles['Heading2']), Spacer(1, 15)]
        risk_data = [["Client Identity", self.target], ["Risk Classification", self.level.upper()], ["Assessment Date", datetime.now().strftime("%Y-%m-%d %H:%M")], ["Risk Score Index", f"{self.score} / 100"]]
        t_risk = Table(risk_data, colWidths=[2*inch, 3*inch])
        t_risk.setStyle(TableStyle([('FONTNAME', (0,0), (-1,-1), 'Helvetica-Bold'), ('GRID', (0,0), (-1,-1), 0.5, colors.whitesmoke), ('BACKGROUND', (0,0), (0,-1), colors.HexColor("#f5f5f7")), ('PADDING', (0,0), (-1,-1), 10)]))
        elements.extend([t_risk, Spacer(1, 20), Paragraph("Perimeter Service Inventory", self.styles['Heading3'])])
        port_list = [["Port", "Service", "Detection"]]
        for p in self.ports: port_list.append([p['port'], p['service'], p.get('product', 'Standard')])
        tp = Table(port_list, colWidths=[1*inch, 2*inch, 2*inch])
        tp.setStyle(TableStyle([('BACKGROUND', (0,0), (-1,0), colors.HexColor("#007aff")), ('TEXTCOLOR', (0,0), (-1,0), colors.white), ('GRID', (0,0), (-1,-1), 0.5, colors.lightgrey), ('FONTSIZE', (0,0), (-1,-1), 9)]))
        elements.extend([tp, Spacer(1, 25), Paragraph("Security Intelligence & Remediation", self.styles['Heading3'])])
        if self.findings:
            for f in self.findings:
                # Finding Header
                elements.append(Paragraph(f"<b>{f['name']}</b>", self.styles['AppleBody']))
                elements.append(Paragraph(f"Severity: <font color='{self._get_severity_color(f['severity'])}'>{f['severity'].upper()}</font> | Instance: {f.get('host', 'N/A')}", self.styles['AppleBody']))
                elements.append(Spacer(1, 6))
                
                # Description
                elements.append(Paragraph("<b>Description:</b>", self.styles['AppleBody']))
                elements.append(Paragraph(f"{f.get('description', 'N/A')}", self.styles['AppleBody']))
                elements.append(Spacer(1, 6))
                
                # References
                if f.get('reference'):
                    refs = f['reference'] if isinstance(f['reference'], list) else [f['reference']]
                    elements.append(Paragraph("<b>Insight References:</b>", self.styles['AppleBody']))
                    for r in refs[:3]: # limit to top 3
                        elements.append(Paragraph(f"• {r}", self.styles['AppleBody']))
                    elements.append(Spacer(1, 6))
                
                elements.append(Spacer(1, 12))
        else:
            elements.append(Paragraph("No critical vulnerabilities were identified in the public surface. The infrastructure appears to follow baseline security hardening guidelines.", self.styles['AppleBody']))
        
        elements.append(PageBreak())
        elements.append(Paragraph("Methodology & Scope", self.styles['Heading3']))
        elements.append(Paragraph("This assessment was performed using the Vulnett Autonomous Security Engine. The scope included port-level service identification and signature-based vulnerability detection. This report is a point-in-time assessment and does not guarantee immunity against zero-day exploits or internal lateral movement.", self.styles['AppleBody']))

        doc.build(elements)

    def _get_severity_color(self, severity):
        colors_map = {"critical": colors.red, "high": colors.orange, "medium": colors.gold, "low": colors.green, "info": colors.blue}
        return colors_map.get(severity.lower(), colors.black)

# ---------------- ROUTES ----------------

@app.route("/")
def landing():
    return render_template("landing.html")

@app.route("/initiate_scan", methods=["POST"])
def initiate_scan():
    global CURRENT_TARGET
    target = request.form.get("target")
    if not target: return redirect(url_for("landing"))
    
    CURRENT_TARGET = target
    # Clean up previous results
    if os.path.exists("scan.xml"): os.remove("scan.xml")
    if os.path.exists("nuclei.json"): os.remove("nuclei.json")
    
    # Execute Scan
    run_nmap(CURRENT_TARGET)
    run_nuclei(CURRENT_TARGET)
    
    # Generate Link (use ngrok public url if available, else local)
    link = PUBLIC_URL if PUBLIC_URL else f"http://127.0.0.1:{PORT}"
    dashboard_url = f"{link}/dashboard"
    
    return render_template("success.html", url=dashboard_url, target=CURRENT_TARGET)

@app.route("/dashboard")
def dashboard():
    ports = parse_nmap()
    findings = parse_nuclei()
    stats = get_stats(findings)
    score, level = calculate_score(findings)
    return render_template("index.html", target=CURRENT_TARGET, ports=ports, findings=findings, score=score, level=level, stats=stats, timestamp=datetime.now().strftime("%Y-%m-%d %H:%M:%S"))

@app.route("/download")
def download():
    ports = parse_nmap()
    findings = parse_nuclei()
    stats = get_stats(findings)
    score, level = calculate_score(findings)
    report_path = os.path.join(os.path.dirname(__file__), "Vulnett_Security_Report.pdf")
    rep = VulnettReport(report_path, CURRENT_TARGET, ports, findings, score, level, stats)
    rep.generate()
    return send_file(report_path, mimetype='application/pdf', as_attachment=True, download_name=f"Vulnett_Report_{CURRENT_TARGET}.pdf")

# ---------------- MAIN ----------------

if __name__ == "__main__":
    print("🚀 VULNETT BOOTSTRAP INITIALIZED")
    
    # Dynamic Port Selection
    original_port = PORT
    PORT = find_available_port(original_port)
    if PORT != original_port:
        print(f"[!] PORT {original_port} IN USE. Dynamically routed to: {PORT}")
    else:
        print(f"[*] Port check passed: Binding to {PORT}")
    
    
    # Check for System Dependencies (Cross-Platform)
    missing = []
    if not shutil.which("nmap"): missing.append("nmap")
    if not shutil.which("nuclei"): missing.append("nuclei")
    
    if missing:
        print(f"❌ CRITICAL ERROR: Missing system tools: {', '.join(missing)}")
        if platform.system() == "Windows":
            print("Please run 'Set-ExecutionPolicy Bypass -Scope Process; .\setup.ps1' in PowerShell to install all requirements.")
        else:
            print("Please run './setup.sh' to install all requirements.")
        sys.exit(1)

    try:
        ngrok.kill()
        tunn = ngrok.connect(PORT)
        PUBLIC_URL = tunn.public_url
        print(f"\n[+] GATEWAY ACTIVE: {PUBLIC_URL}\n")
    except Exception as e:
        print(f"[!] TUNNEL FAILURE: {e}. Falling back to local orchestration.")

    app.run(port=PORT, debug=False)
