# AstroWeb

**A phishing and suspicious website scanner built with Python and Flask.**

AstroWeb checks a link and tells you, in plain language, whether it looks safe, suspicious or dangerous. It reads the address itself, compares the domain with real brands, safely downloads the page when it can, and looks inside the HTML for the tricks phishing kits use. Every check feeds into one risk score from 0 to 100, and every score comes with the reasons behind it.

I built AstroWeb as a hands-on cybersecurity project to understand how phishing pages work and how a scanner can catch them without becoming a security risk itself.

| | |
|---|---|
| Project type | Cybersecurity, web security, phishing detection |
| Language | Python 3.12 |
| Framework | Flask |
| Database | SQLite |
| Developed on | Windows 11 |

## Contents

1. [Why this project exists](#why-this-project-exists)
2. [What AstroWeb checks](#what-astroweb-checks)
3. [How a scan works](#how-a-scan-works)
4. [How the risk score is calculated](#how-the-risk-score-is-calculated)
5. [Tech stack](#tech-stack)
6. [Project structure](#project-structure)
7. [Getting started](#getting-started)
8. [Configuration](#configuration)
9. [Using AstroWeb](#using-astroweb)
10. [Running the tests](#running-the-tests)
11. [Example results](#example-results)
12. [Security design](#security-design)
13. [Challenges and what I learned](#challenges-and-what-i-learned)
14. [Use of AI tools](#use-of-ai-tools)
15. [Limitations](#limitations)
16. [Future work](#future-work)
17. [Disclaimer](#disclaimer)
18. [Author](#author)

## Why this project exists

Phishing works because fake websites look close enough to real ones. A few typical tricks:

- `paypa1.com` uses the number `1` in place of the letter `l` in `paypal`.
- `paypal.com.account-update.top` puts the real brand at the start, but the site actually belongs to `account-update.top`.
- `https://esewa.com.np@192.168.4.20/login` looks like eSewa, but everything before the `@` is ignored and the browser goes to `192.168.4.20`.
- A copied login page can look perfect while its form quietly sends your password to a completely different server.

None of these needs advanced malware. They rely on people not reading a link closely. AstroWeb reads the link closely for you and explains what it found, so the result teaches something instead of being a bare "safe" or "unsafe".

## What AstroWeb checks

### The link itself

The URL analyzer looks at the structure of the address without ever visiting it:

- Missing HTTPS
- Domain endings that are cheap and widely abused, such as `.xyz`, `.top` and `.tk`
- Suspicious words in the address (`login`, `verify`, `secure`, `account` and similar)
- Several hyphens in the domain name, as in `secure-login-bank`
- An IP address used in place of a domain name
- IP addresses disguised as plain numbers, for example `http://3232235521`, which is really `192.168.0.1`
- The `@` trick that hides the real destination
- Punycode and non-English look-alike letters in the domain
- Direct downloads of risky file types such as `.exe` or `.apk`
- Links that carry another URL inside them, and double URL-encoding

### The domain and brand

The domain checker compares the site against a built-in list of real brand domains (PayPal, Google, Microsoft, Facebook, eSewa, Khalti and others). It can tell the difference between the official site, a site that only mentions a brand, and a site that is pretending to be one.

### Look-alike names (typosquatting)

The similarity checker measures how close a domain is to a real brand name using edit distance. Together with the URL analyzer, AstroWeb also recognises common substitutions:

- Numbers for letters (`paypa1`, `g00gle`)
- Letters that look alike next to each other (`rn` for `m`, `vv` for `w`)
- Missing, added, swapped or doubled letters

When it finds a match, it reports which brand is being imitated, how similar the name is, and which trick was used.

### The page content

If the page can be downloaded safely, the HTML analyzer looks inside it. It never runs the page's JavaScript; it only reads the HTML as text. It looks for:

- Password fields, and requests for card numbers, CVV codes, OTPs or ID numbers
- Forms that send your data to a different website, by email (`mailto:`) or through a script
- Pages that look like a brand's login page but are hosted somewhere else
- Logos and icons loaded straight from the real brand's servers onto a fake site
- Pressure wording such as "your account has been suspended" or "verify within 24 hours"
- Hidden iframes and automatic redirects to other sites
- Obfuscated JavaScript (for example `eval` combined with `atob`)
- Code that blocks right-click or developer tools so you cannot inspect the page

### Scan history

Every scan is saved in a local SQLite database. The history page lists past scans with filters for safe, suspicious and dangerous results, and splits them into pages.

## How a scan works

When you submit a link, AstroWeb runs these steps in order:

1. **Validate the input.** The link is cleaned up and checked. Anything that is not an `http` or `https` address, such as `javascript:` or `file:`, is rejected here.
2. **Analyse the link.** The URL analyzer scores the structure of the address.
3. **Check the brand.** The domain checker and similarity checker look for impersonation.
4. **Fetch the page safely.** The page fetcher tries to download the HTML under strict rules (described in [Security design](#security-design)). If the site cannot be reached, the scan still continues.
5. **Analyse the content.** If the page was downloaded, the HTML analyzer inspects it.
6. **Calculate the verdict.** The risk calculator combines every result into one score and status.
7. **Save and display.** The result is stored in the database and shown on the dashboard, together with the reasons.

If the page could not be downloaded, the dashboard says so clearly and marks the content check as "Not checked", so a verdict based on the link alone is never presented as a full check.

## How the risk score is calculated

Adding the scores from each module together would exaggerate the risk, because several modules often spot the same problem. For example, `paypa1` is flagged by both the URL analyzer and the similarity checker. AstroWeb combines the results in three stages instead.

**1. Brand signals are counted once.** The domain check, the similarity check and the URL analyzer's own brand findings all measure the same thing, so only the strongest of them is used.

**2. Independent signals are combined with "noisy-OR".** The link, brand and content risks are joined with the formula:

```text
risk = 1 - (1 - link_risk) x (1 - brand_risk) x (1 - content_risk)
```

This means one strong signal is enough to make a site dangerous, several weak signals add up, and the total can never go above 100.

**3. Escalation rules catch combinations that are almost always phishing.** Some patterns set a minimum score no matter what the formula says:

| Pattern | Minimum score |
|---|---|
| Imitates a brand and asks for a password or payment details | 85 |
| Sends login or payment data to another site or by email | 75 |
| Hides its real destination (the `@` trick or a disguised IP address) | 60 |

The final score maps to a status:

| Score | Status |
|---|---|
| 0 to 19 | SAFE |
| 20 to 49 | SUSPICIOUS |
| 50 to 100 | DANGEROUS |

A brand look-alike on its own is deliberately kept in the suspicious range. Companies often register typo versions of their own name to protect customers, so a second warning sign, such as a login form or a hidden destination, is needed before AstroWeb calls a site dangerous.

## Tech stack

| Technology | What it is used for |
|---|---|
| Python 3.12 | Main language |
| Flask | Web application and routing |
| Jinja2 | HTML templates (escapes all output by default) |
| SQLite | Scan history database |
| BeautifulSoup4 and lxml | Reading and searching HTML |
| tldextract | Finding the real registered domain, for example `paypal.com` in `login.paypal.com` |
| urllib3 and certifi | Downloading pages with verified HTTPS certificates |
| HTML, CSS and JavaScript | Dashboard interface |
| unittest | Automated tests |
| Git and GitHub | Version control and hosting |

The exact Python packages and versions are listed in `requirements.txt`.

## Project structure

```text
AstroWeb/
├── app.py                     Flask app: routes, CSRF, security headers, error pages
├── requirements.txt
├── .gitignore
├── README.md
│
├── detection/
│   ├── url_detection.py       Checks the structure of the link
│   ├── domain_checker.py      Compares the domain with real brand domains
│   ├── similarity_checker.py  Finds look-alike (typosquatted) names
│   ├── page_fetcher.py        Downloads pages safely (SSRF protection)
│   ├── html_analyzer.py       Looks for phishing signs inside the HTML
│   └── risk_calculator.py     Combines everything into one score
│
├── database/
│   └── db_manager.py          Saves and reads scan history (SQLite)
│
├── templates/
│   ├── index.html             Dashboard
│   ├── history.html           Scan history
│   └── error.html             Error pages
│
├── static/
│   ├── css/style.css
│   └── js/script.js
│
├── machine_learning/          Reserved for planned work, not used yet
├── reports/                   Reserved for planned work, not used yet
│
└── tests/                     Automated tests for every module
```

The database file `database/astroweb.db` is created automatically the first time the app runs. It holds your own scan history, so it should stay out of the repository through `.gitignore`.

## Getting started

### Requirements

- Python 3.12 (other recent Python 3 versions should also work)
- Git
- A web browser

### 1. Clone the repository

```bash
git clone https://github.com/YOUR-USERNAME/AstroWeb.git
cd AstroWeb
```

Replace `YOUR-USERNAME` with your GitHub username.

### 2. Create and activate a virtual environment

A virtual environment keeps AstroWeb's packages separate from the rest of your system.

Windows (PowerShell):

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
```

Linux or macOS:

```bash
python3 -m venv .venv
source .venv/bin/activate
```

### 3. Install the dependencies

```bash
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

### 4. Set a secret key

Flask uses the secret key to sign session cookies, which is what makes the CSRF protection work. Generate a random one:

```bash
python -c "import secrets; print(secrets.token_hex(32))"
```

Then set it for the current terminal session.

Windows (PowerShell):

```powershell
$env:SECRET_KEY = "paste-the-generated-value-here"
```

Linux or macOS:

```bash
export SECRET_KEY="paste-the-generated-value-here"
```

If you skip this step in development, AstroWeb creates a temporary random key and prints a warning. Everything still works, but you will be logged out of your session each time the app restarts. In production mode the app refuses to start without a secret key. Never commit your key to GitHub.

### 5. Run the app

```bash
python app.py
```

Then open <http://127.0.0.1:5000> in your browser.

## Configuration

AstroWeb is configured with environment variables. All of them are optional during development.

| Variable | Default | What it does |
|---|---|---|
| `SECRET_KEY` | Random temporary key | Signs session cookies. Required when `APP_ENV=production`. |
| `APP_ENV` | `development` | Set to `production` to enable secure cookies and HSTS, and to force debug mode off. |
| `FLASK_DEBUG` | Off | Turns on Flask debug mode in development. It is always off in production. |
| `HOST` | `127.0.0.1` | Address the server listens on. The default keeps the app on your own computer. |
| `PORT` | `5000` | Port the server listens on. |
| `ASTROWEB_DB_PATH` | `database/astroweb.db` | Where the scan history database is stored. |
| `TRUSTED_HOSTS` | Not set | Comma-separated list of domain names the app will answer to. |
| `BEHIND_PROXY` | Off | Set when running behind a reverse proxy such as Nginx, so the app trusts its forwarded headers. |

## Using AstroWeb

| Page | Address | Purpose |
|---|---|---|
| Dashboard | `/` | Scan a link and see the result, statistics and recent scans |
| Scan | `/scan` | Receives the scan form (POST only) |
| History | `/history` | Full scan history with filters and pages |
| Health check | `/health` | Returns `{"status": "ok"}` so you can check the app is running |

To scan a site, paste a link into the box on the dashboard, or click one of the example buttons, and press **Scan website**. The result shows the overall verdict, a gauge with the risk score, how much risk came from the link, the brand check and the page content, and a list of findings. Each check also has a detailed card you can open.

Scanned links are always shown as plain text, never as clickable links, so a dangerous site cannot be opened from the dashboard by accident.

The built-in Flask server is meant for local development only. A public deployment should use a production server such as Waitress or Gunicorn behind HTTPS.

## Running the tests

Run the full test suite from the project folder:

```bash
python -m unittest discover -s tests -v
```

The tests never contact real websites or DNS servers, and they never touch your real database. Network calls are replaced with mocks, and each test uses its own temporary database.

| Test file | What it covers |
|---|---|
| `test_app.py` | Pages, CSRF protection, security headers, input validation, error pages, full scans with the network mocked |
| `test_url_detection.py` | Link structure checks, disguised IP addresses, invalid input |
| `test_domain_checker.py` | Official domains, impersonation, look-alikes |
| `test_similarity_checker.py` | Typosquatting techniques and similarity scores |
| `test_html_analyzer.py` | Phishing signs in HTML, false positives on normal pages, broken HTML and links |
| `test_page_fetcher.py` | SSRF protection, private IP blocking, redirects, size and time limits |
| `test_risk_calculator.py` | Score combination, brand de-duplication, escalation rules, malformed input |

On 11 December 2026 the full suite ran 197 tests, and all of them passed:

```text
Ran 197 tests

OK
```

This number will change as the project grows.

## Example results

These results come from scans run through the live application.

### A legitimate website

```text
Input:          https://github.com
Status:         SAFE
Risk score:     0/100
Domain:         github.com
Page content:   SAFE
Website fetch:  OK
```

### A PayPal look-alike

```text
Input:          http://paypa1-secure-login.xyz/verify
Status:         DANGEROUS
Risk score:     73/100
Imitates:       PayPal (100% similar)
Website fetch:  FAILED
```

What AstroWeb found:

- `paypa1` imitates `paypal` by replacing the letter `l` with the number `1`
- The site does not use HTTPS
- The `.xyz` domain ending is often abused
- The address contains suspicious words (`secure`, `login`, `verify`)
- The domain name contains several hyphens

The domain did not exist when this test was run, so the page could not be downloaded. The verdict was based on the link and brand checks alone, and the dashboard showed the page content check as "Not checked".

These are examples, not a promise that every website will be classified correctly.

## Security design

A tool that visits links supplied by users can itself become an attack tool. Much of the work on AstroWeb went into making sure it cannot be turned against the server it runs on, or against the people using it.

### Safe page fetching (SSRF protection)

Server-Side Request Forgery (SSRF) is when an attacker makes a server request something it should not, such as `http://127.0.0.1/admin` or a cloud metadata address like `169.254.169.254`. The page fetcher defends against this in several ways:

- Only `http` and `https` on the standard ports 80 and 443 are allowed. Addresses that contain a username or password are refused.
- The domain name is looked up once, and every address it points to must be public. Private networks, localhost, link-local and cloud metadata addresses are blocked, including IPv4 addresses hidden inside IPv6.
- The connection goes to the exact IP address that was checked, so the answer cannot be swapped for `127.0.0.1` between the check and the request (a DNS rebinding attack). HTTPS certificates are still verified against the real domain name.
- At most 3 redirects are followed, and every new address is checked again from the start.
- Each network step has its own timeout, and the whole download has a 15 second limit, which stops servers that send data very slowly on purpose.
- At most 1 MB is downloaded. Compressed responses are refused, so a small download cannot expand into gigabytes.
- Only HTML is accepted, and the UTF-7 text encoding, a known way to sneak in hidden HTML, is never used.

### The web application

- **CSRF protection.** Every scan form carries a secret token tied to your session, and requests without the right token are rejected.
- **Content Security Policy.** The browser may only load scripts and styles from AstroWeb itself, and inline scripts are blocked. This shuts down most cross-site scripting (XSS) attacks.
- **Security headers.** These include `X-Frame-Options: DENY` against clickjacking, `X-Content-Type-Options: nosniff`, a strict referrer policy and a permissions policy. In production, HSTS is added as well.
- **Secure cookies.** Session cookies cannot be read by JavaScript and are sent with `SameSite=Lax`. In production they are only sent over HTTPS.
- **Size limits.** Requests larger than 1 MB are refused, and links longer than 2,048 characters are rejected.
- **Escaped output.** Everything shown on a page, including scanned URLs and text taken from scanned pages, is escaped by Jinja2, so it is displayed as text and never run as code.
- **Safe errors.** Error pages never show stack traces or internal details. The full error is written to the server log instead.

### The database

- All queries use parameters, never string formatting, which prevents SQL injection.
- Secrets in URLs are masked before they are saved. For example, `?token=abc` is stored as `?token=***`, and a password in `user:password@host` is replaced.
- Every database connection is always closed, even when an error happens.

## Challenges and what I learned

**Catching look-alike brand names.** Simple text matching misses `paypa1` and `rnicrosoft`. I added edit-distance similarity together with a table of common substitutions, and the checker now reports which trick was used.

**Combining several warning signs fairly.** My first version added the scores together, which counted the same problem two or three times. Brand de-duplication, the noisy-OR formula and a small set of escalation rules gave much more sensible results.

**Building a scanner that cannot be abused.** Downloading any link a user types is dangerous. Learning about SSRF and DNS rebinding led to the IP pinning, redirect re-checking and strict limits described above.

**Messy real-world input.** Malformed URLs, broken HTML and unexpected data types caused crashes in early versions. A single broken link such as `http://[oops` could stop a whole scan, which an attacker could use to hide a phishing page. Every module now handles bad input safely and has tests that prove it.

**False positives.** Normal websites also use external images, JavaScript and `return false` in their code. I added context to several checks. For example, a brand's logo only counts as suspicious when the page also claims to be that brand, and ordinary form-validation code is no longer reported as blocking inspection.

**Testing the whole system.** Modules that passed their own tests sometimes failed once they were connected. Integration tests for the Flask app, together with mocked network calls, caught these problems. Some tests also turned out to pass for the wrong reason. Checking error messages, and breaking the code on purpose to confirm a test notices, fixed that.

## Use of AI tools

I used AI assistants during development, and I want to be open about how.

**ChatGPT (OpenAI)** helped me understand cybersecurity concepts, plan the architecture, explain Python and Flask code, debug errors, review detection logic, design tests, understand vulnerabilities and write documentation.

**Claude (Anthropic)** helped with technical explanations, comparing implementation approaches, reviewing code and logic, troubleshooting, and discussing improvements.

AI suggestions were not accepted automatically. I read, ran and tested the code, and many problems were only found by running the tests and the application myself. The design decisions and the final code are my own responsibility.

## Limitations

AstroWeb is an educational project, and it has real limits:

- Detection is rule-based. It recognises known warning signs, so new or unusual phishing techniques can be missed.
- The brand list is fixed and fairly small. Impersonation of brands that are not on the list will only be caught by the general checks.
- Legitimate sites are sometimes marked suspicious, for example when they use unusual domain names.
- Some sites block automated requests or cannot be reached. In that case the content check is skipped and the verdict depends on the link alone.
- Pages that build their content with JavaScript cannot be fully inspected, because AstroWeb deliberately never runs JavaScript.
- AstroWeb does not use reputation data or threat intelligence feeds.

A SAFE result means no common warning signs were found. It does not guarantee that a website is safe. When in doubt, type the official address yourself instead of following a link.

## Future work

Ideas I would like to explore next. None of these are implemented yet.

- A machine learning model trained on labelled phishing and safe URLs, to sit alongside the current rules
- A larger, regularly updated list of brands and official domains
- Checks against threat intelligence services
- Measuring accuracy (precision and recall) on a labelled test set, and using it to reduce false positives
- Exportable scan reports
- Docker support and a production deployment guide

## Disclaimer

AstroWeb is made for education, research and defensive security. It is meant to help people understand common phishing signs, and it should not be the only thing you rely on to decide whether a site is safe.

Only scan websites you are allowed to analyse. Do not use this software to access private systems, collect credentials or carry out unauthorised security testing. The author is not responsible for misuse.

## Author

AstroWeb is a hands-on cybersecurity and software development project, built to learn about phishing detection, website analysis, secure networking and application security.

GitHub: rohitshrestha0007


### Acknowledgements

- The Python and Flask communities, for their documentation and learning resources
- OpenAI ChatGPT and Anthropic Claude, for development and debugging help

If you find AstroWeb useful or interesting, a star on GitHub is always appreciated.

