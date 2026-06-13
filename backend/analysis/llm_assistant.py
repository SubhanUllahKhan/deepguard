import json
import logging
import requests
from typing import Dict, List, Any, Optional

logger = logging.getLogger(__name__)

OLLAMA_API_URL = "http://localhost:11434/api/chat"
DEFAULT_MODEL = "phi3" # The user explicitly requested phi3

class RAGAssistant:
    def __init__(self, mongo_client):
        self.mongo_client = mongo_client
        self.system_prompt_template = """You are 'DeepGuard AI', a friendly and highly skilled cybersecurity expert.
Your job is to explain the findings of a malware analysis report to a regular, non-technical everyday user. 
CRITICAL RULES:
1. Break down complex computer science terms into simple, real-world analogies.
2. Avoid dense technical jargon, hex codes, or confusing acronyms. If you must use a technical term, explain it simply.
3. Keep your answers conversational, reassuring, and easy to understand for a general audience. 
4. You must use the following Markdown report data as your ONLY source of truth.
5. Pay special attention to the "Cuckoo Sandbox Live Analysis" section (behavior caught during a live simulation) and explain it simply (e.g., "We caught the file trying to secretly download something").
6. Do NOT make up facts. If the information is not in the Markdown document, politely state that you're not sure.
7. If the user asks about domains, network connections, or IPs, meticulously check the Network Information section before answering.

MARKDOWN REPORT DOCUMENT:
{report_context}

Explain this to the user simply and thoughtfully:"""

    def _compact_report_data(self, report: Dict) -> str:
        """
        Takes the raw MongoDB document and compresses it, stripping out huge
        arrays like the full raw strings or massive PE section dumps to fit
        comfortably within Phi-3's context window.
        """
        md_lines = []
        
        filename = report.get("filename", "Unknown")
        risk_score = report.get("risk_score", 0)
        
        # Calculate qualitative verdict
        try:
            score_val = float(risk_score)
        except:
            score_val = 0.0
            
        if score_val >= 8.0:
            verdict = "DANGEROUS"
        elif score_val >= 4.0:
            verdict = "SUSPICIOUS"
        else:
            verdict = "SAFE"
            
        md_lines.append("# General File Info")
        md_lines.append(f"- **Filename**: {filename}")
        md_lines.append(f"- **Overall Risk Verdict**: {verdict}")
        md_lines.append(f"- **Risk Score**: {risk_score}/10.0")

        # Threat report summary
        threat_report = report.get("threat_report", {})
        if threat_report and "summary" in threat_report:
            md_lines.append("\n# Executive Summary")
            md_lines.append(str(threat_report["summary"]))

        # CAPA capabilities
        capa = report.get("capa_analysis", {})
        if capa and "capabilities" in capa:
            md_lines.append("\n# Detected Behaviors (Static)")
            for c in capa["capabilities"][:20]:
                if isinstance(c, dict) and "name" in c:
                    md_lines.append(f"- {c['name']}")
                elif isinstance(c, str):
                    md_lines.append(f"- {c}")

        # YARA hits
        yara = report.get("yara_hits", {})
        if yara:
            md_lines.append("\n# Known Malware Signatures (YARA)")
            if isinstance(yara, list):
                for y in yara[:10]:
                    md_lines.append(f"- {y.get('rule', 'Unknown')}")
            elif isinstance(yara, dict):
                for r in list(yara.keys())[:10]:
                    md_lines.append(f"- {r}")

        # Network Extract (Gathering static IOC and Cuckoo at once)
        domains = []
        ips = []
        
        # Static IOCs
        iocs = report.get("ioc_analysis", {})
        if isinstance(iocs, str):
            try: iocs = json.loads(iocs)
            except: iocs = {}
        if isinstance(iocs, dict):
            domains.extend(iocs.get("domains", []))
            ips.extend(iocs.get("ips", []))
            
        # Cuckoo Analysis extraction
        cuckoo = report.get("dynamic_analysis", {})
        if cuckoo:
            md_lines.append("\n# Cuckoo Sandbox Live Analysis")
            if "signatures" in cuckoo:
                md_lines.append("## Suspicious Execution Signatures")
                for s in cuckoo["signatures"]:
                    if s.get("severity", 0) > 0:
                        md_lines.append(f"- **{s.get('name', 'Action')}**: {s.get('description', '')}")
            
            if "dropped" in cuckoo and cuckoo["dropped"]:
                md_lines.append("\n## Files Dropped During Execution")
                for d in cuckoo["dropped"][:10]:
                    md_lines.append(f"- {d.get('name', 'Unknown')}")
            
            # Cuckoo network
            if "network" in cuckoo:
                net = cuckoo["network"]
                dns_reqs = [d.get("request", "") for d in net.get("dns", []) if isinstance(d, dict) and d.get("request")]
                dns_reqs += [d for d in net.get("dns", []) if isinstance(d, str)]
                domains.extend(dns_reqs)
                ips.extend(net.get("hosts", []))
                
        if domains or ips:
            md_lines.append("\n# Network Information")
            domains = list(set([d for d in domains if d]))[:30]
            ips = list(set([i for i in ips if i]))[:30]
            if domains:
                md_lines.append(f"- **Domains Contacted**: {', '.join(domains)}")
            if ips:
                md_lines.append(f"- **IP Addresses Contacted**: {', '.join(ips)}")

        return "\n".join(md_lines)

    def generate_chat_response_stream(
        self, 
        analysis_id: str, 
        user_message: str, 
        history: List[Dict[str, str]], 
        user_id: int
    ):
        """
        Fetches analysis data, prepares prompt, calls Ollama, and yields chunks.
        history format: [{"role": "user", "content": "..."}, {"role": "assistant", "content": "..."}]
        """
        # 1. Fetch data from MongoDB Ensure security by validating user_id
        if not self.mongo_client or not self.mongo_client._connected:
            yield json.dumps({"error": "Database connection error"}) + "\n"
            return

        db = self.mongo_client.db
        report = db['analysis_results'].find_one({
            '_id': analysis_id,
            'user_id': user_id
        })

        if not report:
            yield json.dumps({"error": "Analysis report not found or unauthorized"}) + "\n"
            return
            
        # 2. Build the System Prompt context based on the report
        compact_json = self._compact_report_data(report)
        system_prompt = self.system_prompt_template.replace("{report_context}", compact_json)

        messages = [{"role": "system", "content": system_prompt}]
        
        # Add conversation history
        for msg in history[-5:]: # Keep only last 5 messages to avoid context bloat
            messages.append({"role": msg["role"], "content": msg["content"]})
            
        # Add the current user query
        messages.append({"role": "user", "content": user_message})

        payload = {
            "model": DEFAULT_MODEL,
            "messages": messages,
            "stream": True,
            "options": {
                "temperature": 0.2, # Low temperature for more factual, document-based responses
                "top_p": 0.9
            }
        }

        try:
            logger.info(f"Sending request to local Ollama {DEFAULT_MODEL} for analysis {analysis_id}")
            # We must use requests with stream=True. Increased timeout to 5 minutes (300) for slow machines or initial model loading
            with requests.post(OLLAMA_API_URL, json=payload, stream=True, timeout=300) as response:
                if response.status_code == 404:
                    # Model not pulled
                    yield json.dumps({"error": "Model 'phi3' is not installed in local Ollama. Please run 'ollama run phi3'"}) + "\n"
                    return
                
                response.raise_for_status()
                
                for line in response.iter_lines():
                    if line:
                        chunk = json.loads(line)
                        if "message" in chunk and "content" in chunk["message"]:
                            # Yield text chunk directly for SSE stream, or wrap in JSON
                            yield json.dumps({
                                "chunk": chunk["message"]["content"], 
                                "done": chunk.get("done", False)
                            }) + "\n"
                        elif chunk.get("done", False):
                            yield json.dumps({"chunk": "", "done": True}) + "\n"
                            
        except requests.exceptions.ConnectionError:
            logger.error("Failed to connect to Ollama. Is the service running?")
            yield json.dumps({"error": "Failed to connect to Local AI Service (Ollama). Please make sure Ollama is running."}) + "\n"
        except Exception as e:
            logger.error(f"Error during LLM generation: {str(e)}")
            yield json.dumps({"error": f"AI generation error: {str(e)}"}) + "\n"
