"""
=============================================================
  FUTURE INTERNS - Cyber Security Internship
  Task 2: Phishing Email Detection & Awareness System
  Track Code: CS | Repo: FUTURE_CS_02
=============================================================
  Analyses email samples for phishing indicators and
  classifies each as SAFE / SUSPICIOUS / PHISHING.
"""

import re
import json
import os
import sys
from datetime import datetime
from colorama import Fore, Style, init
from urllib.parse import urlparse

init(autoreset=True)

BANNER = r"""
  ██████╗ ██╗  ██╗██╗███████╗██╗  ██╗██╗███╗   ██╗ ██████╗
  ██╔══██╗██║  ██║██║██╔════╝██║  ██║██║████╗  ██║██╔════╝
  ██████╔╝███████║██║███████╗███████║██║██╔██╗ ██║██║  ███╗
  ██╔═══╝ ██╔══██║██║╚════██║██╔══██║██║██║╚██╗██║██║   ██║
  ██║     ██║  ██║██║███████║██║  ██║██║██║ ╚████║╚██████╔╝
  ╚═╝     ╚═╝  ╚═╝╚═╝╚══════╝╚═╝  ╚═╝╚═╝╚═╝  ╚═══╝ ╚═════╝

        Future Interns | CS Task 2 | Phishing Email Detector
"""


# ──────────────────────────────────────────────────────────
#  SAMPLE PHISHING EMAILS (public-domain / synthetic)
# ──────────────────────────────────────────────────────────

SAMPLE_EMAILS = [
    {
        "id": "EMAIL-001",
        "from": "security-alert@paypa1.com",
        "reply_to": "noreply@paypa1-support.net",
        "to": "victim@example.com",
        "subject": "URGENT: Your PayPal account has been limited!",
        "body": """Dear Valued Customer,

We have noticed unusual activity on your PayPal account and have temporarily limited your access.
To restore full access, please verify your identity immediately by clicking the link below:

http://paypa1-secure-verify.xyz/login?token=abc123&redirect=paypal.com

Failure to verify within 24 hours will result in permanent account suspension.

PayPal Security Team
""",
        "headers": {
            "X-Originating-IP": "185.220.101.45",
            "Received-SPF": "fail",
            "DKIM-Signature": "none",
            "Message-ID": "<abc@paypa1.com>",
        },
    },
    {
        "id": "EMAIL-002",
        "from": "hr@yourcompany.com",
        "reply_to": "hr@yourcompany.com",
        "to": "employee@yourcompany.com",
        "subject": "Q3 Salary Revision Notice",
        "body": """Hi Team,

Please find the Q3 salary revision details in the attached PDF.
Review and confirm receipt by replying to this email.

Best regards,
HR Department
""",
        "headers": {
            "X-Originating-IP": "192.168.1.10",
            "Received-SPF": "pass",
            "DKIM-Signature": "pass",
            "Message-ID": "<hr2024@yourcompany.com>",
        },
    },
    {
        "id": "EMAIL-003",
        "from": "noreply@microsoft-account-verify.info",
        "reply_to": "support@microsoft-helpcenter.ru",
        "to": "user@example.com",
        "subject": "Your Microsoft account password will expire in 24 hours",
        "body": """Microsoft Account Team,

Your password is about to expire. To avoid being locked out, reset it NOW:

https://bit.ly/3xMsReset

If you did not request this, ignore this email — but your account will be locked.

© Microsoft Corporation, One Microsoft Way, Redmond
""",
        "headers": {
            "X-Originating-IP": "91.108.56.129",
            "Received-SPF": "softfail",
            "DKIM-Signature": "none",
            "Message-ID": "<ms-reset@microsoft-account-verify.info>",
        },
    },
    {
        "id": "EMAIL-004",
        "from": "newsletter@medium.com",
        "reply_to": "newsletter@medium.com",
        "to": "reader@example.com",
        "subject": "Your weekly reading list is ready",
        "body": """Hi there,

Your personalised reading list for this week is ready. Check out the top stories:

1. Understanding Zero-Knowledge Proofs
2. The Future of Quantum Computing
3. How to Build Secure APIs

Read all stories at https://medium.com/reading-list

Happy reading!
— The Medium Team
""",
        "headers": {
            "X-Originating-IP": "167.89.122.43",
            "Received-SPF": "pass",
            "DKIM-Signature": "pass",
            "Message-ID": "<newsletter-2024@medium.com>",
        },
    },
    {
        "id": "EMAIL-005",
        "from": "tax-refund@irs-gov-refund.com",
        "reply_to": "refunds@irs-official-portal.net",
        "to": "taxpayer@example.com",
        "subject": "IRS Tax Refund — $2,340 Pending — Action Required",
        "body": """Dear Taxpayer,

Our records indicate you are eligible for a tax refund of $2,340.00.
To claim your refund, submit your bank details within 48 hours:

CLICK HERE: http://irs-refund-portal.xyz/claim?id=TAX2024US

You will need: Social Security Number, Bank Account, Routing Number.

Internal Revenue Service
Washington, D.C. 20224
""",
        "headers": {
            "X-Originating-IP": "45.142.212.100",
            "Received-SPF": "fail",
            "DKIM-Signature": "none",
            "Message-ID": "<refund@irs-gov-refund.com>",
        },
    },
    {
        "id": "EMAIL-006",
        "from": "alerts@chase.com",
        "reply_to": "alerts@chase.com",
        "to": "customer@example.com",
        "subject": "Your Chase statement is ready",
        "body": """Hello,

Your monthly statement for account ending in 4521 is now available.
Log in to view it at https://chase.com/statements

Thank you for banking with Chase.
— Chase Customer Service
""",
        "headers": {
            "X-Originating-IP": "206.191.153.6",
            "Received-SPF": "pass",
            "DKIM-Signature": "pass",
            "Message-ID": "<stmt-aug2024@chase.com>",
        },
    },
]


# ──────────────────────────────────────────────────────────
#  DETECTION ENGINE
# ──────────────────────────────────────────────────────────

class PhishingDetector:
    """Analyses email attributes and assigns a classification."""

    # Known legitimate domains (partial list for demo)
    TRUSTED_DOMAINS = {
        "google.com", "gmail.com", "microsoft.com", "apple.com",
        "amazon.com", "paypal.com", "chase.com", "bankofamerica.com",
        "irs.gov", "linkedin.com", "twitter.com", "facebook.com",
        "github.com", "medium.com", "yourcompany.com",
    }

    SUSPICIOUS_TLDS = {".xyz", ".ru", ".info", ".top", ".click", ".tk", ".ml", ".ga", ".cf"}

    URL_SHORTENERS = {"bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly", "buff.ly", "is.gd"}

    URGENCY_WORDS = [
        r"\burgent\b", r"\bimmediately\b", r"\bexpires?\b", r"\b24 hours?\b",
        r"\b48 hours?\b", r"\bsuspend(ed)?\b", r"\blimited\b", r"\bverify now\b",
        r"\baction required\b", r"\bclick here\b", r"\bconfirm now\b",
    ]

    SENSITIVE_REQUESTS = [
        r"\bpassword\b", r"\bsocial security\b", r"\bssn\b",
        r"\bcredit card\b", r"\bbank account\b", r"\brouting number\b",
        r"\bpin\b", r"\bcvv\b",
    ]

    def __init__(self, email: dict):
        self.email = email
        self.indicators = []   # list of (category, severity, description)
        self.score = 0         # higher = more phishy

    # ── individual checks ──────────────────────────────────

    def _check_sender_domain(self):
        sender = self.email.get("from", "")
        domain = sender.split("@")[-1].lower() if "@" in sender else ""
        base = ".".join(domain.split(".")[-2:]) if domain else ""

        # Typosquatting / lookalike domains
        for trusted in self.TRUSTED_DOMAINS:
            t_base = ".".join(trusted.split(".")[-2:])
            if base != trusted and base != t_base and self._similar(base, t_base):
                self.indicators.append(("Sender Domain", "HIGH",
                    f"Possible typosquat of '{trusted}': '{domain}'"))
                self.score += 35
                return

        # Suspicious TLD
        for tld in self.SUSPICIOUS_TLDS:
            if domain.endswith(tld):
                self.indicators.append(("Sender Domain", "HIGH",
                    f"Sender uses suspicious TLD: '{tld}' in domain '{domain}'"))
                self.score += 25
                return

        # Reply-to mismatch
        reply = self.email.get("reply_to", "")
        reply_domain = reply.split("@")[-1].lower() if "@" in reply else ""
        if reply_domain and reply_domain != domain:
            self.indicators.append(("Reply-To Mismatch", "MEDIUM",
                f"From: {domain}  |  Reply-To: {reply_domain}"))
            self.score += 20

    def _similar(self, a: str, b: str) -> bool:
        """Simple edit-distance ≤ 2 check."""
        if a == b:
            return False
        if abs(len(a) - len(b)) > 3:
            return False
        # count char differences
        if len(a) == len(b):
            diffs = sum(c1 != c2 for c1, c2 in zip(a, b))
            return diffs <= 2
        return False

    def _check_spf_dkim(self):
        headers = self.email.get("headers", {})
        spf = headers.get("Received-SPF", "").lower()
        dkim = headers.get("DKIM-Signature", "").lower()

        if spf in ("fail", "softfail"):
            self.indicators.append(("SPF Failure", "HIGH",
                f"SPF check result: '{spf}'. Sender may be spoofing the domain."))
            self.score += 30 if spf == "fail" else 15

        if dkim in ("none", "fail", ""):
            self.indicators.append(("DKIM Missing/Fail", "MEDIUM",
                f"DKIM signature: '{dkim}'. Email integrity cannot be verified."))
            self.score += 15

    def _check_subject(self):
        subject = self.email.get("subject", "").lower()
        for pattern in self.URGENCY_WORDS:
            if re.search(pattern, subject, re.IGNORECASE):
                self.indicators.append(("Urgency in Subject", "MEDIUM",
                    f"Urgency-inducing language detected: matches pattern '{pattern}'"))
                self.score += 10
                break

        if subject.isupper():
            self.indicators.append(("ALL-CAPS Subject", "LOW",
                "Subject line is entirely uppercase — common phishing tactic."))
            self.score += 5

    def _check_body_content(self):
        body = self.email.get("body", "")

        # Urgency in body
        urgency_hits = []
        for pattern in self.URGENCY_WORDS:
            if re.search(pattern, body, re.IGNORECASE):
                urgency_hits.append(pattern)
        if len(urgency_hits) >= 2:
            self.indicators.append(("Urgency in Body", "MEDIUM",
                f"Multiple urgency triggers found: {urgency_hits[:3]}"))
            self.score += 15

        # Sensitive info requests
        sensitive_hits = []
        for pattern in self.SENSITIVE_REQUESTS:
            if re.search(pattern, body, re.IGNORECASE):
                sensitive_hits.append(pattern)
        if sensitive_hits:
            self.indicators.append(("Sensitive Data Request", "HIGH",
                f"Email requests sensitive information: {sensitive_hits}"))
            self.score += 30

        # Extract & analyse URLs
        urls = re.findall(r'https?://[^\s\'"<>]+', body)
        for url in urls:
            self._check_url(url)

    def _check_url(self, url: str):
        try:
            parsed = urlparse(url)
            host = parsed.netloc.lower()
            # URL shorteners
            if any(s in host for s in self.URL_SHORTENERS):
                self.indicators.append(("URL Shortener", "HIGH",
                    f"Shortened URL hides destination: {url}"))
                self.score += 25
                return

            # Suspicious TLD
            for tld in self.SUSPICIOUS_TLDS:
                if host.endswith(tld):
                    self.indicators.append(("Suspicious URL TLD", "HIGH",
                        f"URL uses suspicious TLD: {url}"))
                    self.score += 20
                    return

            # IP address as host
            if re.match(r'^\d{1,3}(\.\d{1,3}){3}$', host):
                self.indicators.append(("IP-Based URL", "HIGH",
                    f"URL uses raw IP address instead of domain: {url}"))
                self.score += 25
                return

            # Legit domain in path (deceptive)
            for trusted in self.TRUSTED_DOMAINS:
                if trusted in parsed.path and trusted not in host:
                    self.indicators.append(("Domain Deception in URL", "HIGH",
                        f"Trusted domain name '{trusted}' used in URL path to deceive: {url}"))
                    self.score += 30
                    return

        except Exception:
            self.indicators.append(("Malformed URL", "MEDIUM",
                f"Could not parse URL: {url}"))
            self.score += 10

    def _check_originating_ip(self):
        ip = self.email.get("headers", {}).get("X-Originating-IP", "")
        if ip:
            # Check for known Tor exit node ranges (simplified)
            if ip.startswith(("185.220.", "45.142.", "91.108.")):
                self.indicators.append(("Suspicious Originating IP", "HIGH",
                    f"Originating IP {ip} associated with anonymisation networks."))
                self.score += 20

    # ── classifier ────────────────────────────────────────

    def classify(self) -> str:
        if self.score >= 50:
            return "PHISHING"
        elif self.score >= 25:
            return "SUSPICIOUS"
        else:
            return "SAFE"

    def analyse(self) -> dict:
        self._check_sender_domain()
        self._check_spf_dkim()
        self._check_subject()
        self._check_body_content()
        self._check_originating_ip()
        classification = self.classify()
        return {
            "email_id": self.email.get("id"),
            "from": self.email.get("from"),
            "subject": self.email.get("subject"),
            "score": self.score,
            "classification": classification,
            "indicators": self.indicators,
        }


# ──────────────────────────────────────────────────────────
#  TERMINAL OUTPUT
# ──────────────────────────────────────────────────────────

CLASS_COLORS = {
    "PHISHING":   Fore.RED,
    "SUSPICIOUS": Fore.YELLOW,
    "SAFE":       Fore.GREEN,
}


def print_result(result: dict):
    color = CLASS_COLORS.get(result["classification"], Fore.WHITE)
    print(f"\n  {'─'*60}")
    print(f"  {Fore.CYAN}Email ID  :{Style.RESET_ALL} {result['email_id']}")
    print(f"  {Fore.CYAN}From      :{Style.RESET_ALL} {result['from']}")
    print(f"  {Fore.CYAN}Subject   :{Style.RESET_ALL} {result['subject']}")
    print(f"  {Fore.CYAN}Score     :{Style.RESET_ALL} {result['score']}")
    print(f"  {Fore.CYAN}Status    :{Style.RESET_ALL} {color}{result['classification']}{Style.RESET_ALL}")
    if result["indicators"]:
        print(f"  {Fore.CYAN}Indicators:{Style.RESET_ALL}")
        for cat, sev, desc in result["indicators"]:
            sev_color = Fore.RED if sev == "HIGH" else Fore.YELLOW if sev == "MEDIUM" else Fore.CYAN
            print(f"    [{sev_color}{sev}{Style.RESET_ALL}] {cat}: {desc}")


def run_analysis(emails: list) -> list:
    print(Fore.BLUE + BANNER + Style.RESET_ALL)
    print(f"  Analysing {len(emails)} email sample(s) …")
    results = []
    for email in emails:
        detector = PhishingDetector(email)
        result = detector.analyse()
        print_result(result)
        results.append(result)

    # Summary
    counts = {"PHISHING": 0, "SUSPICIOUS": 0, "SAFE": 0}
    for r in results:
        counts[r["classification"]] += 1

    print(f"\n  {'═'*60}")
    print(f"  {Fore.CYAN}SUMMARY{Style.RESET_ALL}")
    print(f"  Emails Analysed : {len(results)}")
    print(f"  {Fore.RED}PHISHING        : {counts['PHISHING']}{Style.RESET_ALL}")
    print(f"  {Fore.YELLOW}SUSPICIOUS      : {counts['SUSPICIOUS']}{Style.RESET_ALL}")
    print(f"  {Fore.GREEN}SAFE            : {counts['SAFE']}{Style.RESET_ALL}")
    print(f"  {'═'*60}\n")

    return results


if __name__ == "__main__":
    results = run_analysis(SAMPLE_EMAILS)

    os.makedirs("reports", exist_ok=True)
    with open("reports/phishing_results.json", "w") as f:
        json.dump({
            "analysis_date": datetime.now().isoformat(),
            "total_emails": len(results),
            "results": results,
        }, f, indent=2)
    print("  Results saved → reports/phishing_results.json")
    print("  Run: python report_generator.py")
