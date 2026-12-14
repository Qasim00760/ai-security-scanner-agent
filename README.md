# AI Security Scanner Agent

A team of six AI agents that checks a website you are authorized to test for known security issues and writes a clear report on how to fix them. It never scans until ownership is proved with a DNS record or a file, and it only detects and reports; it never exploits anything.

## Live Demo

[ai-security-scanner-agent.vercel.app](https://ai-security-scanner-agent.vercel.app/)

Anyone can open the demo and read the sample reports. To run a new assessment you first prove that you control the site, so the demo cannot be pointed at someone else's website.

## How it works

1. **Authorization agent:** gives you a one-time code to publish as a DNS TXT record or as a file at `/.well-known/ai-security-scanner-verification.txt`, then looks it up itself. If the code is not found, nothing else runs. The code is checked again at the start of every assessment.
2. **Orchestrator agent:** plans the assessment, decides which agent runs next and reviews each result. Weak or incomplete work goes back to the agent responsible.
3. **Reconnaissance agent:** reads DNS and mail records, headers, cookies, the TLS certificate and the software in use, and passes on only what matters.
4. **Vulnerability scanning agent:** chooses which check groups fit the site and runs Nuclei with its community templates in a Vercel Sandbox whose firewall only allows the verified host.
5. **Analysis and triage agent:** removes false alarms, takes a closer look when unsure, and rates each confirmed issue with a CVSS 3.1 vector. The score is computed by code from the vector.
6. **Reporting agent:** writes a summary and explains each finding in plain language: what it is, why it matters, how to fix it. The report downloads as a PDF, with the raw results as JSON.

Tools and the reason for each are in [docs/tools.md](docs/tools.md).

## Safety limits

- Only host names are accepted. Private, internal and reserved addresses are refused, and every connection is checked again when it opens.
- Requests go to the verified host only, at 10 requests per second at most, and a scan stops after 20 minutes.
- Intrusive, denial of service, fuzzing, brute force, default login and injection templates are never loaded, and out-of-band callbacks are off.
- Reports are visible only to the browser that started the assessment, unless the owner publishes one as a sample.

## Tech Stack

- React, Vite, Tailwind CSS
- Node.js, Express (one Vercel function)
- Gemini, with Groq as fallback, or a local model through Ollama
- Nuclei in a Vercel Sandbox, simple-wappalyzer, PDFKit
- Supabase (Postgres)

## Getting Started

```bash
git clone https://github.com/Qasim00760/ai-security-scanner-agent.git
cd ai-security-scanner-agent
npm install
cp .env.example .env   # add GEMINI_API_KEY at least
npm run dev            # app on http://localhost:5173, API on http://localhost:8787
npm test               # full pipeline test with a local test site
```

To scan from your own computer, install [Nuclei](https://docs.projectdiscovery.io/tools/nuclei/install) and keep `SCAN_RUNNER=local`. Without Supabase, data is kept in `data/`.

## Environment Variables

| Name | Purpose |
| --- | --- |
| `GEMINI_API_KEY` | Language model for every agent |
| `GROQ_API_KEY` | Fallback model when Gemini is busy |
| `LLM_PROVIDER`, `OLLAMA_URL`, `OLLAMA_MODEL` | Run every agent on a local model instead |
| `SUPABASE_URL`, `SUPABASE_SECRET_KEY` | Database; run `supabase/migrations/001_schema.sql` once |
| `ADMIN_PASSWORD` | Owner sign-in: full list, sample reports, no daily limit |
| `SCAN_RUNNER` | `sandbox` (default on Vercel) or `local` |
| `SCAN_RATE_LIMIT`, `SCAN_MAX_MINUTES` | Requests per second and time limit for Nuclei |

## Screenshots

Home page with the six agents and the three steps.

![Home page](docs/screenshots/home.png)

Proving control of the site. Nothing else runs until the authorization agent finds this code on the site or in its DNS.

![Verification](docs/screenshots/verify.png)

Agent activity during an assessment, including the orchestrator's reviews.

![Agent activity](docs/screenshots/activity.png)

The finished report: summary, counts by severity and what to fix first.

![Report summary](docs/screenshots/report.png)

One finding with its CVSS rating, the evidence and how to fix it on the site's own host.

![Finding detail](docs/screenshots/finding.png)

## Tools Document

[docs/tools.md](docs/tools.md) lists the tools each agent uses and why they were chosen.

