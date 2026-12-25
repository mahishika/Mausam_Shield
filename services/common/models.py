"""Shared state, plain-language attack guides, flow traces, and incident/report helpers."""

import json
import time
from typing import Any

from services.common.db import get_private_db, sync_public_db, utc_now


ATTACK_PLAIN_GUIDE: dict[str, dict[str, Any]] = {
    "sql_injection": {
        "label_en": "SQL Injection",
        "label_hi": "SQL इंजेक्शन हमला",
        "short_en": "Fake database command inside URL",
        "short_hi": "URL में नकली डेटाबेस कमांड",
        "category": "prevented",
        "defense_layer": "gateway",
        "flow_path": ["attacker", "gateway", "citizen"],
        "layman_what_en": "An attacker typed a sneaky database trick (like ' OR 1=1 --) into the city search box hoping to steal or break weather data.",
        "layman_what_hi": "हमलावर ने शहर खोजने वाले URL में नकली डेटाबेस कोड (' OR 1=1 --) भेजा ताकि वह डेटा चुरा या खराब कर सके।",
        "layman_how_en": "The WAF Shield at the front door spotted the dangerous pattern instantly and blocked it with HTTP 403 before it ever touched the database.",
        "layman_how_hi": "गेटवे के WAF शील्ड ने दरवाज़े पर ही इस खतरनाक कोड को पहचानकर HTTP 403 से रोक दिया — यह डेटाबेस तक पहुँचा ही नहीं।",
        "layman_impact_en": "ZERO impact. Citizens kept seeing verified live weather without interruption.",
        "layman_impact_hi": "कोई असर नहीं। आम लोगों को सत्यापित मौसम पहले की तरह लगातार मिलता रहा।",
        "sample_curl": "curl -i \"http://127.0.0.1:8080/api/weather?city=' OR 1=1 --\"",
    },
    "xss_defacement": {
        "label_en": "XSS Script Attack",
        "label_hi": "XSS स्क्रिप्ट हमला",
        "short_en": "Hidden script trying to hijack page",
        "short_hi": "पेज हाइजैक करने वाली स्क्रिप्ट",
        "category": "prevented",
        "defense_layer": "gateway",
        "flow_path": ["attacker", "gateway", "citizen"],
        "layman_what_en": "An attacker tried injecting browser code (<script>...</script>) into a request to trick visitors or alter what they see.",
        "layman_what_hi": "हमलावर ने रिक्वेस्ट में खतरनाक स्क्रिप्ट (<script>) भेजकर यूज़र्स के ब्राउज़र को हैक करने की कोशिश की।",
        "layman_how_en": "Gateway WAF detected the script tag, rejected it with HTTP 403, and kept the page clean.",
        "layman_how_hi": "गेटवे WAF ने स्क्रिप्ट टैग को पकड़कर HTTP 403 से ब्लॉक कर दिया और पोर्टल को सुरक्षित रखा।",
        "layman_impact_en": "ZERO impact. No malicious script ever reached any citizen browser.",
        "layman_impact_hi": "कोई असर नहीं। किसी भी यूज़र के ब्राउज़र तक कोई खतरनाक कोड नहीं पहुँचा।",
        "sample_curl": "curl -i \"http://127.0.0.1:8080/api/weather?city=<script>alert(1)</script>\"",
    },
    "path_traversal": {
        "label_en": "Path Traversal Probe",
        "label_hi": "सिस्टम फ़ाइल चोरी की कोशिश",
        "short_en": "Trying to read secret server files",
        "short_hi": "सर्वर की गुप्त फ़ाइलें पढ़ने की कोशिश",
        "category": "prevented",
        "defense_layer": "gateway",
        "flow_path": ["attacker", "gateway", "citizen"],
        "layman_what_en": "An attacker used ../ tricks in the URL to escape the public folder and read private server files.",
        "layman_what_hi": "हमलावर ने URL में ../ लगाकर सर्वर की निजी और गुप्त फ़ाइलें खोलने की कोशिश की।",
        "layman_how_en": "Gateway WAF blocked the path traversal pattern immediately with HTTP 403.",
        "layman_how_hi": "गेटवे WAF ने तुरंत इस रिक्वेस्ट को पहचानकर HTTP 403 से ब्लॉक कर दिया।",
        "layman_impact_en": "ZERO impact. Private files remained completely unreachable.",
        "layman_impact_hi": "कोई असर नहीं। सभी निजी फ़ाइलें पूरी तरह सुरक्षित रहीं।",
        "sample_curl": "curl -i \"http://127.0.0.1:8080/api/weather?city=../../etc/passwd\"",
    },
    "malicious_redirect": {
        "label_en": "Malicious Redirect",
        "label_hi": "नकली वेबसाइट रीडायरेक्ट",
        "short_en": "Sending citizens to a phishing site",
        "short_hi": "यूज़र्स को फ़र्ज़ी वेबसाइट पर भेजना",
        "category": "prevented",
        "defense_layer": "gateway",
        "flow_path": ["attacker", "gateway", "citizen"],
        "layman_what_en": "An attacker attached an untrusted external link (next=https://evil...) hoping to trick citizens onto a fake phishing site.",
        "layman_what_hi": "हमलावर ने URL में एक नकली बाहरी लिंक जोड़ा ताकि लोग धोखे से फ़र्ज़ी वेबसाइट पर चले जाएँ।",
        "layman_how_en": "Only official allowlisted domains (like sachet.ndma.gov.in) are permitted. The fake redirect was blocked with HTTP 403.",
        "layman_how_hi": "सिर्फ़ आधिकारिक लिंक (sachet.ndma.gov.in) को अनुमति है। नकली लिंक को HTTP 403 से ब्लॉक कर दिया गया।",
        "layman_impact_en": "ZERO impact. Citizens stayed safely on MausamShield.",
        "layman_impact_hi": "कोई असर नहीं। यूज़र्स सुरक्षित रूप से MausamShield पर ही रहे।",
        "sample_curl": "curl -i \"http://127.0.0.1:8080/api/weather?next=https://evil-phishing.example.com\"",
    },
    "honeypot_triggered": {
        "label_en": "Honeypot Trap Hit",
        "label_hi": "हनीपॉट जाल में फँसा",
        "short_en": "Scanner probed fake secret path (/.env)",
        "short_hi": "नकली गुप्त फ़ाइल (/.env) खोलने की कोशिश",
        "category": "prevented",
        "defense_layer": "gateway",
        "flow_path": ["attacker", "gateway", "monitor", "citizen"],
        "layman_what_en": "Someone probed a secret decoy path (like /.env or /wp-login.php) that normal citizens never visit.",
        "layman_what_hi": "किसी ने /.env या /wp-login.php जैसी गुप्त फ़ाइल खोजने की कोशिश की जो आम यूज़र कभी नहीं खोलते।",
        "layman_how_en": "Our honeypot trap caught the scanner, returned HTTP 404, and temporarily banned that IP address.",
        "layman_how_hi": "हमारे हनीपॉट जाल ने उसे पकड़ लिया, HTTP 404 दिया और उस IP पते को अस्थायी रूप से ब्लॉक कर दिया।",
        "layman_impact_en": "ZERO impact. Normal weather portal stayed open for everyone else.",
        "layman_impact_hi": "कोई असर नहीं। बाकी सभी नागरिकों के लिए मौसम सेवा चालू रही।",
        "sample_curl": "curl -i -H \"X-Forwarded-For: 203.0.113.88\" \"http://127.0.0.1:8080/.env\"",
    },
    "denied_route": {
        "label_en": "Unauthorized Route",
        "label_hi": "अनाधिकृत रास्ता ब्लॉक",
        "short_en": "Blocked unknown / private URL path",
        "short_hi": "अज्ञात या निजी URL ब्लॉक किया गया",
        "category": "prevented",
        "defense_layer": "gateway",
        "flow_path": ["attacker", "gateway", "citizen"],
        "layman_what_en": "A request tried visiting a hidden or non-public API path outside the allowlist.",
        "layman_what_hi": "किसी ने पब्लिक पोर्टल के बाहर किसी निजी या अनजान URL को खोलने की कोशिश की।",
        "layman_how_en": "Deny-by-default firewall only allows approved public weather routes and returned HTTP 404.",
        "layman_how_hi": "डिनाई-बाय-डिफ़ॉल्ट फ़ायरवॉल सिर्फ़ मंज़ूरशुदा रास्तों को जाने देता है, बाकी सब HTTP 404 से ब्लॉक होता है।",
        "layman_impact_en": "ZERO impact. Internal APIs stayed invisible to the public.",
        "layman_impact_hi": "कोई असर नहीं। अंदरूनी API बाहर से पूरी तरह छिपे रहे।",
        "sample_curl": "curl -i \"http://127.0.0.1:8080/api/internal-secret\"",
    },
    "brute_force": {
        "label_en": "Brute Force Login",
        "label_hi": "लगातार ग़लत पासवर्ड हमला",
        "short_en": "Guessing admin password repeatedly",
        "short_hi": "बार-बार पासवर्ड अनुमान लगाने की कोशिश",
        "category": "prevented",
        "defense_layer": "auth",
        "flow_path": ["attacker", "admin", "monitor", "citizen"],
        "layman_what_en": "An attacker tried guessing the admin password over and over at high speed.",
        "layman_what_hi": "हमलावर ने बहुत तेज़ी से बार-बार एडमिन पासवर्ड का अनुमान लगाने की कोशिश की।",
        "layman_how_en": "After 5 wrong attempts, the account locked automatically, the attacker IP was banned, and an incident alert fired.",
        "layman_how_hi": "5 ग़लत कोशिशों के बाद अकाउंट अपने-आप लॉक हो गया, हमलावर का IP ब्लॉक हुआ और अलर्ट जारी हुआ।",
        "layman_impact_en": "ZERO impact. Admin access stayed locked and public weather kept running.",
        "layman_impact_hi": "कोई असर नहीं। एडमिन सुरक्षित रहा और पब्लिक मौसम चलता रहा।",
        "sample_curl": "",
    },
    "weak_password": {
        "label_en": "Weak Password",
        "label_hi": "कमज़ोर पासवर्ड",
        "short_en": "Rejected easy-to-guess password",
        "short_hi": "आसान पासवर्ड को अस्वीकार किया",
        "category": "prevented",
        "defense_layer": "auth",
        "flow_path": ["attacker", "admin", "monitor", "citizen"],
        "layman_what_en": "Someone tried setting an easily guessable password like \"password123\".",
        "layman_what_hi": "किसी ने \"password123\" जैसा बेहद आसान पासवर्ड सेट करने की कोशिश की।",
        "layman_how_en": "Strict password policy blocked it instantly and enforced length, uppercase, lowercase, digit, and symbol rules.",
        "layman_how_hi": "सुरक्षा नीति ने इसे तुरंत रोक दिया और मज़बूत पासवर्ड नियम लागू किए।",
        "layman_impact_en": "ZERO impact. Weak credentials can never enter the system.",
        "layman_impact_hi": "कोई असर नहीं। सिस्टम में कमज़ोर पासवर्ड लागू नहीं हो सकता।",
        "sample_curl": "",
    },
    "flood": {
        "label_en": "HTTP Traffic Flood",
        "label_hi": "ट्रैफ़िक फ़्लड (DDoS) हमला",
        "short_en": "Too many requests to crash the site",
        "short_hi": "साइट क्रैश करने के लिए तेज़ रिक्वेस्ट बाढ़",
        "category": "prevented",
        "defense_layer": "gateway",
        "flow_path": ["attacker", "gateway", "monitor", "citizen"],
        "layman_what_en": "An attacker hammered the weather API with dozens of rapid requests to overload and crash the server.",
        "layman_what_hi": "हमलावर ने सर्वर को जाम करने के लिए सेकंडों में बहुत सारी रिक्वेस्ट भेजीं।",
        "layman_how_en": "The sliding-window rate limiter caught the spike, returned HTTP 429 (Too Many Requests), and temporarily banned the flooding IP.",
        "layman_how_hi": "रेट लिमिटर ने ट्रैफ़िक बाढ़ को पकड़ा, HTTP 429 भेजा और हमलावर IP को कुछ समय के लिए ब्लॉक कर दिया।",
        "layman_impact_en": "ZERO impact for normal users — the server stayed fast and responsive.",
        "layman_impact_hi": "आम लोगों पर कोई असर नहीं — वेबसाइट तेज़ और सामान्य बनी रही।",
        "sample_curl": "for i in $(seq 1 65); do curl -s -o /dev/null -w \"%{http_code} \" \"http://127.0.0.1:8080/api/weather\"; done; echo",
    },
    "defacement": {
        "label_en": "Website Defacement",
        "label_hi": "वेबसाइट / रडार फ़ाइल से छेड़छाड़",
        "short_en": "Radar image tampered with fake text",
        "short_hi": "रडार इमेज में नकली टेक्स्ट जोड़ा गया",
        "category": "integrity",
        "defense_layer": "recovery",
        "flow_path": ["attacker", "monitor", "backup", "citizen"],
        "layman_what_en": "An attacker illegally altered the radar map image to say \"HACKED BY DEMO\".",
        "layman_what_hi": "हमलावर ने रडार इमेज फ़ाइल को बदलकर \"HACKED BY DEMO\" लिख दिया।",
        "layman_how_en": "Monitor spotted the SHA-256 fingerprint mismatch, restored the untouched image from the read-only append-only backup in milliseconds, and sealed evidence.",
        "layman_how_hi": "मॉनिटर ने SHA-256 फ़िंगरप्रिंट बदलाव तुरंत पकड़ा और सुरक्षित बैकअप से असली इमेज मिलीसेकंड में वापस बहाल कर दी।",
        "layman_impact_en": "Self-healed automatically with 0 rows lost!",
        "layman_impact_hi": "अपने-आप ठीक हो गया और 0 डेटा नुकसान हुआ!",
        "sample_curl": "",
    },
    "data_tampering": {
        "label_en": "Data Tampering",
        "label_hi": "मौसम डेटा में छेड़छाड़",
        "short_en": "Fake 99.9°C inserted into database",
        "short_hi": "डेटाबेस में नकली 99.9°C डाला गया",
        "category": "integrity",
        "defense_layer": "recovery",
        "flow_path": ["attacker", "monitor", "backup", "citizen"],
        "layman_what_en": "Someone silently changed New Delhi's temperature to a fake 99.9°C inside the private database.",
        "layman_what_hi": "किसी ने डेटाबेस के अंदर नई दिल्ली का तापमान बदलकर नकली 99.9°C कर दिया।",
        "layman_how_en": "The cryptographic Ed25519 signature check failed immediately. The tampered row was quarantined and the signed, clean snapshot was restored from backup.",
        "layman_how_hi": "Ed25519 डिजिटल हस्ताक्षर जांच तुरंत फेल हुई। नकली डेटा अलग करके सुरक्षित बैकअप से सही डेटा वापस लाया गया।",
        "layman_impact_en": "Citizens never received fake panic weather data (0 rows lost).",
        "layman_impact_hi": "नागरिकों को कभी ग़लत तापमान नहीं दिखा (0 डेटा नुकसान)।",
        "sample_curl": "",
    },
    "server_compromise": {
        "label_en": "Server Compromise",
        "label_hi": "मुख्य सर्वर हैक / बंद",
        "short_en": "Primary server isolated, backup takes over",
        "short_hi": "मुख्य सर्वर अलग, स्टैंडबाय चालू",
        "category": "failover",
        "defense_layer": "failover",
        "flow_path": ["attacker", "main", "monitor", "standby", "gateway", "citizen"],
        "layman_what_en": "The primary API server (api-main) became compromised or stopped responding properly.",
        "layman_what_hi": "मुख्य API सर्वर (api-main) पर हमला हुआ या वह ख़राब हो गया।",
        "layman_how_en": "Monitor immediately isolated api-main (503) and auto-switched the Gateway to the clean read-only backup server (api-standby).",
        "layman_how_hi": "मॉनिटर ने api-main को तुरंत अलग किया और गेटवे का सारा ट्रैफ़िक सुरक्षित बैकअप सर्वर (api-standby) पर भेज दिया।",
        "layman_impact_en": "ZERO downtime! Switch to the Citizen Weather tab — weather & bot keep working live on api-standby.",
        "layman_impact_hi": "जीरो डाउनटाइम! अब यूज़र टैब खोलकर देखें — मौसम और बॉट api-standby से बिना रुके चल रहे हैं।",
        "sample_curl": "",
    },
    "stolen_credentials": {
        "label_en": "Stolen Admin Login",
        "label_hi": "चोरी हुआ एडमिन सेशन",
        "short_en": "Logs out all sessions & rotates keys",
        "short_hi": "सभी सेशन रद्द व नई सुरक्षा कुंजी",
        "category": "failover",
        "defense_layer": "auth",
        "flow_path": ["attacker", "admin", "monitor", "citizen"],
        "layman_what_en": "An attacker used stolen admin login credentials from an unknown IP address (198.51.100.42).",
        "layman_what_hi": "किसी अजनबी IP (198.51.100.42) से चोरी हुए एडमिन पासवर्ड/सेशन का उपयोग हुआ।",
        "layman_how_en": "All active sessions were instantly revoked, signing keys were rotated, the attacker IP was banned, and a password reset was forced.",
        "layman_how_hi": "सभी लॉगिन सेशन तुरंत रद्द किए गए, नई डिजिटल कुंजी (key) बनी, और हमलावर का IP ब्लॉक हो गया।",
        "layman_impact_en": "Admin is kicked out safely for protection — public weather stays live!",
        "layman_impact_hi": "सुरक्षा के लिए एडमिन सेशन लॉगआउट होगा — लेकिन पब्लिक मौसम चालू रहेगा!",
        "sample_curl": "",
    },
    "malicious_upload": {
        "label_en": "Malicious File Upload",
        "label_hi": "खतरनाक फ़ाइल अपलोड",
        "short_en": "Blocked hidden PHP webshell upload",
        "short_hi": "छुपी हुई PHP वायरस फ़ाइल रोकी",
        "category": "prevented",
        "defense_layer": "quarantine",
        "flow_path": ["attacker", "admin", "monitor", "citizen"],
        "layman_what_en": "An attacker tried uploading a disguised server virus file (radar_payload.php).",
        "layman_what_hi": "हमलावर ने radar_payload.php जैसी खतरनाक सर्वर फ़ाइल अपलोड करने की कोशिश की।",
        "layman_how_en": "File extension allowlist and malware signature scan rejected it immediately and quarantined the incident.",
        "layman_how_hi": "फ़ाइल सुरक्षा स्कैन ने इसे तुरंत अस्वीकार करके क्वारंटीन कर दिया।",
        "layman_impact_en": "ZERO impact. The malicious file never executed.",
        "layman_impact_hi": "कोई असर नहीं। खतरनाक फ़ाइल कभी चल ही नहीं सकी।",
        "sample_curl": "",
    },
    "bad_dependency": {
        "label_en": "Vulnerable Package",
        "label_hi": "असुरक्षित सॉफ्टवेयर पैकेज",
        "short_en": "CI gate flags risky library (CVE)",
        "short_hi": "CI सुरक्षा जाँच ने कमज़ोरी पकड़ी",
        "category": "integrity",
        "defense_layer": "supply_chain",
        "flow_path": ["attacker", "monitor", "citizen"],
        "layman_what_en": "A supply-chain scan detected a risky/outdated software library with a known security hole (CVE).",
        "layman_what_hi": "सुरक्षा स्कैन ने एक पुराने/असुरक्षित सॉफ्टवेयर पैकेज (CVE) को पकड़ा।",
        "layman_how_en": "Pre-deploy security gate flagged it, logged the incident for admin approval, and blocked unsafe deployment.",
        "layman_how_hi": "डिप्लॉयमेंट गेट ने इसे रोका और एडमिन की मंज़ूरी के लिए घटना दर्ज की।",
        "layman_impact_en": "ZERO impact. Vulnerable code stayed off the live server.",
        "layman_impact_hi": "कोई असर नहीं। असुरक्षित कोड लाइव सर्वर पर नहीं गया।",
        "sample_curl": "",
    },
    "unknown_anomaly": {
        "label_en": "Unknown Anomaly",
        "label_hi": "अज्ञात संदिग्ध गतिविधि",
        "short_en": "Isolates & restores, awaits human review",
        "short_hi": "अलग करके बैकअप बहाल, जांच लंबित",
        "category": "unknown",
        "defense_layer": "unknown",
        "flow_path": ["attacker", "main", "monitor", "backup", "standby", "gateway", "citizen"],
        "layman_what_en": "Something strange and never-seen-before happened — it did not match any known attack signature.",
        "layman_what_hi": "कुछ अजीब और नई गतिविधि दिखी जो किसी भी पुराने हमले से मेल नहीं खाती।",
        "layman_how_en": "Safety-first mode: api-main was isolated, traffic moved to api-standby, backup was restored, and status stays Unknown — awaiting admin investigation (honest reporting, never pretends it's fixed).",
        "layman_how_hi": "सुरक्षा पहले: api-main को अलग किया, ट्रैफ़िक api-standby पर भेजा, बैकअप बहाल किया और ईमानदारी से स्थिति जांच लंबित रखी।",
        "layman_impact_en": "Citizens stayed safe on api-standby while admins investigate the root cause.",
        "layman_impact_hi": "एडमिन के जाँच करने तक नागरिक api-standby पर पूरी तरह सुरक्षित रहे।",
        "sample_curl": "",
    },
}


def get_attack_guide(attack_type: str) -> dict[str, Any]:
    return ATTACK_PLAIN_GUIDE.get(
        attack_type,
        {
            "label_en": attack_type.replace("_", " ").title(),
            "label_hi": attack_type.replace("_", " ").title(),
            "short_en": "Security event detected",
            "short_hi": "सुरक्षा घटना पकड़ी गई",
            "category": "unknown",
            "defense_layer": "gateway",
            "flow_path": ["attacker", "gateway", "monitor", "citizen"],
            "layman_what_en": f"An unusual request or security event ({attack_type}) arrived.",
            "layman_what_hi": f"एक संदिग्ध सुरक्षा गतिविधि ({attack_type}) पकड़ी गई।",
            "layman_how_en": "MausamShield inspected, contained, and logged the event automatically.",
            "layman_how_hi": "MausamShield ने इसे अपने-आप जाँचा, रोका और रिकॉर्ड कर लिया।",
            "layman_impact_en": "Public weather service continued operating safely.",
            "layman_impact_hi": "सार्वजनिक मौसम सेवा सुरक्षित रूप से चलती रही।",
            "sample_curl": "",
        },
    )


def build_flow_steps(
    attack_type: str,
    *,
    origin: str = "external",
    source_ip: str = "127.0.0.1",
    target: str = "/",
    http_status: int | None = None,
    actions_taken: list[str] | None = None,
    active_api: str = "api-main",
    recovery_time_ms: int = 0,
    data_lost_rows: int = 0,
    shield_active: bool = True,
    is_unknown: bool = False,
    evidence_saved: bool = False,
    alert_sent: bool = False,
) -> list[dict[str, Any]]:
    """Build a crisp, chronological plain-language storyboard for both Admin UI and demo videos."""
    guide = get_attack_guide(attack_type)
    actions = actions_taken or []
    ts_base = utc_now()
    origin_en = "External client" if origin == "external" else "Local simulator"
    origin_hi = "बाहरी रिक्वेस्ट" if origin == "external" else "डेमो सिम्युलेटर"

    steps: list[dict[str, Any]] = [
        {
            "step": 1,
            "ts": ts_base,
            "elapsed_ms": 0,
            "node": "attacker",
            "phase": "detected",
            "status": "alert",
            "title_en": f"Attack Detected ({guide['label_en']})",
            "title_hi": f"हमला पकड़ा गया ({guide['label_hi']})",
            "detail_en": f"{origin_en} from {source_ip} hit {target}. {guide['layman_what_en']}",
            "detail_hi": f"{origin_hi} ({source_ip}) ने {target} पर प्रयास किया। {guide['layman_what_hi']}",
        }
    ]

    if not shield_active:
        steps.append(
            {
                "step": 2,
                "ts": ts_base,
                "elapsed_ms": 4,
                "node": "gateway",
                "phase": "warning",
                "status": "warn",
                "title_en": "Shield Was OFF (Unprotected Demo Mode)",
                "title_hi": "शील्ड बंद थी (असुरक्षित डेमो मोड)",
                "detail_en": "Because WAF Shield was manually toggled OFF, this request was logged without gateway blocking.",
                "detail_hi": "क्योंकि WAF शील्ड बंद की गई थी, यह रिक्वेस्ट बिना ब्लॉक किए आगे रिकॉर्ड हुई।",
            }
        )
        return steps

    step_no = 2
    elapsed = 3

    # Step 2: Defense layer response
    if guide["defense_layer"] == "gateway":
        code_txt = f"HTTP {http_status}" if http_status else "HTTP 403"
        steps.append(
            {
                "step": step_no,
                "ts": ts_base,
                "elapsed_ms": elapsed,
                "node": "gateway",
                "phase": "blocked",
                "status": "safe",
                "title_en": f"Blocked at Front Door ({code_txt})",
                "title_hi": f"गेटवे पर ही ब्लॉक ({code_txt})",
                "detail_en": guide["layman_how_en"],
                "detail_hi": guide["layman_how_hi"],
            }
        )
    elif guide["defense_layer"] == "auth":
        steps.append(
            {
                "step": step_no,
                "ts": ts_base,
                "elapsed_ms": elapsed,
                "node": "admin",
                "phase": "blocked",
                "status": "safe",
                "title_en": "Access Locked & Credentials Protected",
                "title_hi": "लॉगिन लॉक व सुरक्षा कुंजी सुरक्षित",
                "detail_en": guide["layman_how_en"],
                "detail_hi": guide["layman_how_hi"],
            }
        )
    elif guide["defense_layer"] == "quarantine":
        steps.append(
            {
                "step": step_no,
                "ts": ts_base,
                "elapsed_ms": elapsed,
                "node": "admin",
                "phase": "blocked",
                "status": "safe",
                "title_en": "Malicious File Quarantined",
                "title_hi": "खतरनाक फ़ाइल क्वारंटीन की गई",
                "detail_en": guide["layman_how_en"],
                "detail_hi": guide["layman_how_hi"],
            }
        )
    else:
        steps.append(
            {
                "step": step_no,
                "ts": ts_base,
                "elapsed_ms": elapsed,
                "node": "monitor",
                "phase": "analyzing",
                "status": "active",
                "title_en": "Monitor Detected Anomaly",
                "title_hi": "मॉनिटर ने गड़बड़ी पकड़ी",
                "detail_en": guide["layman_what_en"],
                "detail_hi": guide["layman_what_hi"],
            }
        )
    step_no += 1
    elapsed += max(2, min(15, recovery_time_ms // 4 or 4))

    # Optional containment actions
    if any("blocked_ip:" in a for a in actions):
        ip_entry = next(a.split(":", 1)[1] for a in actions if a.startswith("blocked_ip:"))
        steps.append(
            {
                "step": step_no,
                "ts": ts_base,
                "elapsed_ms": elapsed,
                "node": "gateway",
                "phase": "contained",
                "status": "safe",
                "title_en": f"Attacker IP Banned ({ip_entry})",
                "title_hi": f"हमलावर IP ब्लॉक ({ip_entry})",
                "detail_en": f"Future requests from {ip_entry} are temporarily blocked for 5 minutes.",
                "detail_hi": f"{ip_entry} से आने वाली आगे की रिक्वेस्ट 5 मिनट के लिए रोक दी गई हैं।",
            }
        )
        step_no += 1
        elapsed += 3

    if any("revoked_sessions:" in a for a in actions) or any("rotated_keys:" in a for a in actions):
        steps.append(
            {
                "step": step_no,
                "ts": ts_base,
                "elapsed_ms": elapsed,
                "node": "monitor",
                "phase": "contained",
                "status": "safe",
                "title_en": "Sessions Revoked & Keys Rotated",
                "title_hi": "सेशन रद्द व नई Ed25519 कुंजी जारी",
                "detail_en": "All active admin sessions were killed and warnings were re-signed with a brand-new Ed25519 key.",
                "detail_hi": "सभी एडमिन सेशन रद्द कर दिए गए और चेतावनियों पर नई डिजिटल कुंजी से हस्ताक्षर किए गए।",
            }
        )
        step_no += 1
        elapsed += 5

    if any("isolated:api-main" in a for a in actions):
        steps.append(
            {
                "step": step_no,
                "ts": ts_base,
                "elapsed_ms": elapsed,
                "node": "standby",
                "phase": "failover",
                "status": "safe",
                "title_en": "Auto-Failover: api-main → api-standby",
                "title_hi": "ऑटो-फ़ेलओवर: api-main → api-standby",
                "detail_en": "Primary server api-main was isolated (HTTP 503). Gateway smoothly shifted all citizens to clean api-standby.",
                "detail_hi": "मुख्य सर्वर api-main को अलग कर दिया गया और सभी यूज़र्स बिना रुके api-standby पर शिफ़्ट हो गए।",
            }
        )
        step_no += 1
        elapsed += 6

    if any("restored_verified_backup" in a for a in actions):
        loss_msg_en = f"{data_lost_rows} rows lost" if data_lost_rows >= 0 else "verification pending"
        loss_msg_hi = f"{data_lost_rows} डेटा नुकसान" if data_lost_rows >= 0 else "सत्यापन जारी"
        steps.append(
            {
                "step": step_no,
                "ts": ts_base,
                "elapsed_ms": max(elapsed, recovery_time_ms),
                "node": "backup",
                "phase": "restored",
                "status": "safe",
                "title_en": f"Self-Healed from Backup ({recovery_time_ms} ms)",
                "title_hi": f"बैकअप से अपने-आप ठीक ({recovery_time_ms} ms)",
                "detail_en": f"Verified SHA-256 append-only snapshot restored cleanly ({loss_msg_en}).",
                "detail_hi": f"SHA-256 जाँचे हुए सुरक्षित बैकअप से असली डेटा वापस लाया गया ({loss_msg_hi})।",
            }
        )
        step_no += 1
        elapsed = max(elapsed + 4, recovery_time_ms + 2)

    if evidence_saved or alert_sent:
        parts_en = []
        parts_hi = []
        if evidence_saved:
            parts_en.append("SHA-256 forensic evidence sealed")
            parts_hi.append("SHA-256 सबूत सील")
        if alert_sent:
            parts_en.append("Telegram alert queued")
            parts_hi.append("टेलीग्राम अलर्ट भेजा गया")
        steps.append(
            {
                "step": step_no,
                "ts": ts_base,
                "elapsed_ms": elapsed,
                "node": "monitor",
                "phase": "logged",
                "status": "info",
                "title_en": "Recorded & Admin Alerted",
                "title_hi": "सबूत दर्ज व एडमिन को अलर्ट",
                "detail_en": " + ".join(parts_en) + (
                    ". Cause marked UNKNOWN — awaiting human investigation." if is_unknown else "."
                ),
                "detail_hi": " + ".join(parts_hi) + (
                    "। कारण अज्ञात है — एडमिन जाँच लंबित है।" if is_unknown else "।"
                ),
            }
        )
        step_no += 1
        elapsed += 2

    steps.append(
        {
            "step": step_no,
            "ts": ts_base,
            "elapsed_ms": max(elapsed, recovery_time_ms),
            "node": "citizen",
            "phase": "protected",
            "status": "safe",
            "title_en": f"Citizens Safe (Live on {active_api})",
            "title_hi": f"नागरिक सुरक्षित ({active_api} चालू)",
            "detail_en": guide["layman_impact_en"],
            "detail_hi": guide["layman_impact_hi"],
        }
    )
    return steps


def get_state(key: str, default: str = "") -> str:
    with get_private_db() as conn:
        row = conn.execute(
            "SELECT value FROM system_state WHERE key = ?", (key,)
        ).fetchone()
        return row["value"] if row else default


def set_state(key: str, value: str, sync_public: bool = True) -> None:
    now = utc_now()
    with get_private_db() as conn:
        conn.execute(
            """
            INSERT INTO system_state (key, value, updated_at) VALUES (?, ?, ?)
            ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
            """,
            (key, value, now),
        )
    if sync_public:
        sync_public_db()


def get_all_state() -> dict[str, str]:
    with get_private_db() as conn:
        rows = conn.execute("SELECT key, value FROM system_state").fetchall()
        return {r["key"]: r["value"] for r in rows}


def is_shield_enabled() -> bool:
    return get_state("shield_enabled", "true").lower() == "true"


def build_cert_in_draft(incident: dict[str, Any]) -> str:
    """Generate a CERT-In incident report draft (never auto-sent)."""
    return (
        f"CERT-IN INCIDENT REPORT DRAFT (MANUAL REVIEW REQUIRED - NEVER AUTO-SENT)\n"
        f"========================================================================\n"
        f"Organization: MausamShield Public Weather Service (Demo)\n"
        f"Incident ID: MS-INC-{incident['id']:04d}\n"
        f"Category: {incident['attack_type']}\n"
        f"Status: {incident['status']} (Public Stage: {incident['public_stage']})\n"
        f"Detected At (UTC): {incident['started_at']}\n"
        f"Contained At (UTC): {incident['contained_at'] or 'Pending'}\n"
        f"Resolved At (UTC): {incident['resolved_at'] or 'Pending'}\n"
        f"Recovery Time (ms): {incident['recovery_time_ms']}\n"
        f"Verified Data Loss (rows): {incident['data_lost_rows'] if incident['data_lost_rows'] >= 0 else 'Unverified / Under Investigation'}\n"
        f"Root Cause Summary:\n"
        f"  - How: {incident['root_cause_how']}\n"
        f"  - Where: {incident['root_cause_where']}\n"
        f"  - Why: {incident['root_cause_why']}\n"
        f"Evidence Reference: {incident['evidence_path']}\n"
    )


def build_hindi_report(incident: dict[str, Any]) -> str:
    """Generate a clear Hindi incident summary for admin and public record."""
    stage_hi = {
        "started": "प्रारंभ (जांच जारी)",
        "contained": "नियंत्रित (प्रभाव अलग किया गया)",
        "resolved": "समाधान पूर्ण",
    }.get(incident["public_stage"], incident["public_stage"])
    loss_text = (
        f"{incident['data_lost_rows']} पंक्तियाँ"
        if incident["data_lost_rows"] >= 0
        else "सत्यापन लंबित (जब तक सत्यापित न हो, शून्य क्षति का दावा नहीं)"
    )
    return (
        f"मौसमशील्ड घटना रिपोर्ट (MS-INC-{incident['id']:04d})\n"
        f"शीर्षक: {incident['title']}\n"
        f"स्थिति: {stage_hi}\n"
        f"प्रारंभ समय: {incident['started_at']}\n"
        f"रिकवरी समय: {incident['recovery_time_ms']} मिलीसेकंड\n"
        f"डेटा क्षति स्थिति: {loss_text}\n"
        f"मूल कारण (कहाँ / कैसे): {incident['root_cause_where']} - {incident['root_cause_how']}\n"
    )
