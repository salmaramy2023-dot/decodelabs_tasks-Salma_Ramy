# Phishing Awareness Analyzer — Project 3 | DecodeLabs Cybersecurity Internship
# Analyzes emails for phishing red flags and returns a triage verdict.
# Triage outcomes: Safe → Close | Suspicious → Warn User | Malicious → Block & Escalate

class PhishingAnalyzer:

    # Brands whose display names should match their actual domains
    BRAND_DOMAINS = {
        "microsoft": "microsoft.com",
        "google": "google.com",
        "paypal": "paypal.com",
        "amazon": "amazon.com",
        "apple": "apple.com",
        "netflix": "netflix.com",
        "linkedin": "linkedin.com",
        "chatgpt": "openai.com",
        "openai": "openai.com",
        "decodelabs": "decodelabs.tech",
    }

    # Words that create artificial urgency — trigger fight-or-flight, bypassing rational thought
    URGENCY_KEYWORDS = [
        "urgent", "immediately", "action required", "account suspended",
        "verify now", "limited time", "expires in", "24 hours", "locked",
        "access will be terminated", "respond asap", "critical", "warning",
    ]

    # Prompts no legitimate service ever sends over email
    SENSITIVE_KEYWORDS = [
        "enter your password", "confirm your password", "provide your mfa",
        "send your otp", "share your credentials", "update billing",
        "click to verify your account", "confirm payment details",
        "enter credit card", "wire transfer",
    ]

    # Secrecy / bypass language — hallmark of Business Email Compromise (BEC)
    BYPASS_KEYWORDS = [
        "do not tell anyone", "keep this confidential", "strictly confidential",
        "bypass", "skip the process", "don't discuss", "do not share",
        "between us", "avoid it", "don't contact",
    ]

    # File extensions that execute code, often disguised as routine documents
    DANGEROUS_EXTENSIONS = [".iso", ".js", ".scr", ".exe", ".vbs", ".hta", ".bat", ".ps1"]

    # URL shorteners hide the real destination — always expand before clicking
    URL_SHORTENERS = ["bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "rb.gy", "short.io"]

    # Words combosquatters add to a domain to make it look like a real login page
    COMBOSQUAT_WORDS = ["secure", "login", "update", "verify", "account", "support", "alert", "auth"]

    def __init__(self, display_name, sender_email, subject, body, links=None, attachments=None):
        self.display_name = display_name.strip()
        self.sender_email = sender_email.strip().lower()
        self.subject = subject.strip()
        self.body = body.strip()
        self.links = links or []
        self.attachments = attachments or []
        self.flags = []  # list of (red_flag_id, title, explanation)

    # --- Individual Red Flag Checks ---

    def check_sender_mismatch(self):
        # Red Flag 1: display name claims a brand but email comes from a different domain
        sender_domain = self.sender_email.split("@")[-1] if "@" in self.sender_email else ""
        for brand, expected_domain in self.BRAND_DOMAINS.items():
            if brand in self.display_name.lower() and expected_domain not in sender_domain:
                self.flags.append((
                    "RF-01",
                    "Sender-Domain Mismatch",
                    f'Display name says "{self.display_name}" but the email routes from @{sender_domain}, not @{expected_domain}. '
                    f'Mobile clients hide this — always expand the From field.'
                ))
                break

    def check_urgency(self):
        # Red Flag 5: urgency triggers reduce rational processing (fight-or-flight response)
        full_text = (self.subject + " " + self.body).lower()
        found = [kw for kw in self.URGENCY_KEYWORDS if kw in full_text]
        if found:
            self.flags.append((
                "RF-05",
                "Urgency / Pressure Language",
                f'Urgency keywords found: "{", ".join(found)}". '
                f'Artificial time pressure is designed to make you act before you think.'
            ))

    def check_sensitive_request(self):
        # Red Flag 6: no legitimate service asks for passwords or payment info over email
        full_text = self.body.lower()
        found = [kw for kw in self.SENSITIVE_KEYWORDS if kw in full_text]
        if found:
            self.flags.append((
                "RF-06",
                "Request for Sensitive Information",
                f'Sensitive prompts detected: "{", ".join(found)}". '
                f'Real companies never ask for credentials, MFA codes, or billing details via email.'
            ))

    def check_bypass_secrecy(self):
        # Red Flag 5 (BEC variant): "keep this secret" is the signature of a CEO fraud attempt
        full_text = self.body.lower()
        found = [kw for kw in self.BYPASS_KEYWORDS if kw in full_text]
        if found:
            self.flags.append((
                "RF-05b",
                "Secrecy / Bypass Request",
                f'Bypass language: "{", ".join(found)}". '
                f'Legitimate executives always follow normal channels. Secrecy demands isolate the target.'
            ))

    def check_dangerous_attachments(self):
        # Red Flag 4: script or executable files can run malware the instant they open
        for attachment in self.attachments:
            for ext in self.DANGEROUS_EXTENSIONS:
                if attachment.lower().endswith(ext):
                    self.flags.append((
                        "RF-04",
                        "Dangerous Attachment",
                        f'"{attachment}" uses the extension "{ext}". '
                        f'These file types execute code directly — opening them can immediately compromise the machine.'
                    ))
                    break

    def check_suspicious_links(self):
        for link in self.links:
            link_lower = link.lower()

            # URL shortener hides destination
            if any(shortener in link_lower for shortener in self.URL_SHORTENERS):
                self.flags.append((
                    "RF-01",
                    "URL Shortener Detected",
                    f'"{link}" uses a URL shortener. The real destination is hidden — expand the link at a safe URL-expander tool before judging it.'
                ))

            # Plain HTTP — no encryption, credentials sent in clear text
            if link_lower.startswith("http://"):
                self.flags.append((
                    "RF-01",
                    "Insecure HTTP Link",
                    f'"{link}" uses HTTP not HTTPS. Any credentials you enter travel unencrypted and can be intercepted.'
                ))

            # Combosquatting — security words bolted onto an unknown domain
            domain_part = link_lower.split("/")[2] if "//" in link_lower else link_lower
            for word in self.COMBOSQUAT_WORDS:
                if word in domain_part and not any(bd in domain_part for bd in self.BRAND_DOMAINS.values()):
                    self.flags.append((
                        "RF-01",
                        "Combosquatting / Lookalike Domain",
                        f'"{link}" contains "{word}" in the domain name. '
                        f'Attackers add security-sounding words to unknown domains to fake legitimacy.'
                    ))
                    break

            # Subdomain trap — real malicious domain buried on the right
            parts = domain_part.split(".")
            if len(parts) > 3:
                self.flags.append((
                    "RF-01",
                    "Nested Subdomain Trap",
                    f'"{link}" has a deeply nested subdomain. '
                    f'Read URLs right to left — the true root domain is the last two segments after the final dot.'
                ))

    # --- Core Analysis ---

    def analyze(self):
        self.check_sender_mismatch()
        self.check_urgency()
        self.check_sensitive_request()
        self.check_bypass_secrecy()
        self.check_dangerous_attachments()
        self.check_suspicious_links()

    def get_verdict(self):
        count = len(self.flags)
        if count == 0:
            return "SAFE", "CLOSE — No indicators found. Continue monitoring for follow-up contact."
        elif count <= 2:
            return "SUSPICIOUS", "WARN USER — Do not click links. Forward to IT/security for review."
        else:
            return "MALICIOUS", "BLOCK & ESCALATE — Stop all interaction. Report via the security portal immediately."

    def display_report(self):
        verdict, action = self.get_verdict()

        print("\n" + "=" * 58)
        print("   DecodeLabs Phishing Triage Report")
        print("=" * 58)
        print(f"  From:     {self.display_name} <{self.sender_email}>")
        print(f"  Subject:  {self.subject}")
        if self.links:
            print(f"  Links:    {len(self.links)} detected")
        if self.attachments:
            print(f"  Files:    {', '.join(self.attachments)}")
        print("-" * 58)

        if not self.flags:
            print("  No red flags detected.")
        else:
            print(f"  Red Flags Found: {len(self.flags)}\n")
            for i, (flag_id, title, explanation) in enumerate(self.flags, 1):
                print(f"  [{i}] {flag_id}: {title}")
                # Wrap explanation text at ~52 chars for readability
                words = explanation.split()
                line = "       "
                for word in words:
                    if len(line) + len(word) > 58:
                        print(line)
                        line = "       " + word + " "
                    else:
                        line += word + " "
                if line.strip():
                    print(line)
                print()

        print("-" * 58)
        if verdict == "SAFE":
            marker = "[  SAFE   ]"
        elif verdict == "SUSPICIOUS":
            marker = "[ WARNING ]"
        else:
            marker = "[MALICIOUS]"

        print(f"  Verdict:  {marker}")
        print(f"  Action:   {action}")
        print("=" * 58)


# --- Sample Emails (from the DecodeLabs simulation toolkit) ---

SAMPLE_EMAILS = [
    {
        "label": "Mass Phishing — Microsoft account alert",
        "display_name": "Microsoft Support",
        "sender_email": "support@logins-updates.com",
        "subject": "URGENT: Your Account Security Alert",
        "body": (
            "Your Microsoft account will be locked in 24 hours. Action required immediately — "
            "click below to verify your account and confirm your password. "
            "Failure to act will result in permanent suspension."
        ),
        "links": ["http://microsoft-secure-login.verify-now.com/auth"],
        "attachments": [],
    },
    {
        "label": "BEC — CEO wire transfer (Lost Wallet scenario)",
        "display_name": "CEO Name",
        "sender_email": "ceo.urgent@executive-update.com",
        "subject": "IMMEDIATE ACTION REQUIRED: Transfer Authorization",
        "body": (
            "I lost my wallet at the airport. I need you to wire transfer funds for my flight immediately. "
            "This is strictly confidential — do not tell anyone or contact IT about this. "
            "Bypass standard procedure just this once."
        ),
        "links": [],
        "attachments": [],
    },
    {
        "label": "Malware delivery — fake IT security update",
        "display_name": "IT Security",
        "sender_email": "it-alert@yourcompany-support.net",
        "subject": "Mandatory: Password expires in 24 hrs",
        "body": (
            "Your corporate password expires today. Run the attached security update to reset it. "
            "Please execute the file to complete the process. This is urgent and critical."
        ),
        "links": ["bit.ly/secupdate2026"],
        "attachments": ["Security_Update_2024.scr"],
    },
    {
        "label": "Legitimate email — non-urgent internal update",
        "display_name": "Project Manager",
        "sender_email": "sarah.lee@company.com",
        "subject": "Q3 Project Status Update - Non-Urgent",
        "body": (
            "Hi Team, please review the attached project status for Q3 at your earliest convenience. "
            "No immediate action is required. Thanks, Sarah."
        ),
        "links": [],
        "attachments": ["Q3_Status.pdf"],
    },
]


# --- Main Program ---

def pick_email():
    print("\n  Choose a sample email to triage, or enter your own:")
    for i, sample in enumerate(SAMPLE_EMAILS, 1):
        print(f"  [{i}] {sample['label']}")
    print(f"  [{len(SAMPLE_EMAILS) + 1}] Enter my own email details")

    while True:
        try:
            choice = int(input("\n  Your choice: "))
            if 1 <= choice <= len(SAMPLE_EMAILS) + 1:
                return choice
            print(f"  Please enter a number from 1 to {len(SAMPLE_EMAILS) + 1}.")
        except ValueError:
            print("  Invalid input — enter a number.")


def get_user_email():
    print("\n  Enter the email details for analysis:")
    display_name = input("  Display Name (e.g. Microsoft Support): ").strip()
    sender_email = input("  Sender Email Address: ").strip()
    subject = input("  Subject Line: ").strip()
    print("  Body text (press Enter twice when done):")
    lines = []
    while True:
        line = input()
        if line == "":
            break
        lines.append(line)
    body = " ".join(lines)
    links_raw = input("  Links found in email (comma-separated, or blank): ").strip()
    links = [l.strip() for l in links_raw.split(",") if l.strip()]
    attach_raw = input("  Attachment filenames (comma-separated, or blank): ").strip()
    attachments = [a.strip() for a in attach_raw.split(",") if a.strip()]
    return display_name, sender_email, subject, body, links, attachments


def main():
    print("=" * 58)
    print("   DecodeLabs Phishing Awareness Analyzer")
    print("   Project 3 | Phishing Triage Toolkit")
    print("=" * 58)
    print("  Remember: PAUSE → VERIFY → REPORT")
    print("  The human is the last line of defense.\n")

    while True:
        choice = pick_email()

        if choice <= len(SAMPLE_EMAILS):
            s = SAMPLE_EMAILS[choice - 1]
            analyzer = PhishingAnalyzer(
                s["display_name"], s["sender_email"], s["subject"],
                s["body"], s["links"], s["attachments"]
            )
        else:
            display_name, sender_email, subject, body, links, attachments = get_user_email()
            analyzer = PhishingAnalyzer(display_name, sender_email, subject, body, links, attachments)

        analyzer.analyze()
        analyzer.display_report()

        again = input("\n  Analyze another email? (yes/no): ").strip().lower()
        if again != "yes":
            print("\n  Stay alert. Every phish you catch protects the whole organization.\n")
            break


main()
