# Tools used by each agent

| Agent | Tools | Why |
| --- | --- | --- |
| Authorization | Node DNS resolver pointed at 1.1.1.1 and 8.8.8.8, DNS over HTTPS as backup, an HTTPS request with a private address guard | The same proof Google Search Console asks for: a TXT record on the domain or a file at a fixed address. The agent looks the value up itself, so typing it in proves nothing. Public resolvers see a new record without waiting for a local cache. |
| Orchestrator | Gemini (strongest model in the chain), rule checks written in code | Plans the work, refuses to start any step that contacts the site until authorization is confirmed, and reviews each agent's output. Rules catch missing fields and fixed requirements; the model catches answers that are wrong or unclear. Weak work is sent back once with an instruction. |
| Reconnaissance | Node DNS lookups, HTTP and TLS requests, simple-wappalyzer (Wappalyzer rules, MIT), Gemini | Collects DNS, mail records, response headers, cookies, the TLS certificate and the software in use, then the model keeps only what changes which checks make sense. |
| Vulnerability scanning | Nuclei with the community templates, run in a Vercel Sandbox; built-in checks based on the OWASP Secure Headers Project and Mozilla Server Side TLS; Gemini | Nuclei is an established, widely used scanner with thousands of maintained templates, and it can be limited by tag and protocol. The model chooses check groups for the site; code enforces the deny list, the rate limit and the scope. The sandbox firewall allows only the verified host. |
| Analysis and triage | Gemini, a CVSS 3.1 calculator written from the FIRST specification, Nuclei re-runs for a closer look | The model decides genuine or false alarm from the evidence and asks for a closer look when unsure. It picks a CVSS vector; the score is computed by code, so it is consistent and checkable. |
| Reporting | Gemini, PDFKit | Writes a short summary and each finding in plain language (what, why, how to fix). PDFKit builds the downloadable report. Raw results are kept as JSON beside it. |

## Model choice

- Gemini is used for every agent because it has a free tier and long context for raw scan output. Each agent has its own list of models, strongest first, and moves down the list when a model is busy.
- Groq (gpt-oss-120b) is the fallback when every Gemini model is busy.
- With `LLM_PROVIDER=ollama`, all agents run on a local model, so scan results never leave the machine. This is the better choice for real client work.

## What is never run

Nuclei templates tagged intrusive, dos, fuzz, bruteforce, default-login, sqli, xss, rce, lfi, ssrf, ssti, injection, oast, traversal, xxe, file-upload, auth-bypass, deserialization, redirect, crlf, cmdi, race or csrf. Only HTTP and SSL templates are loaded; headless, code, network and DNS templates are not. Out-of-band callbacks (interactsh) are disabled.
