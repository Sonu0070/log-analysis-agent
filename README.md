# Log Analysis Agent

A browser-based security log triage project that reads raw log streams, highlights suspicious patterns, and converts noisy events into clearer incident clues.

## Why I built this

I wanted to explore how an agent-inspired workflow can help make security logs easier to review, especially for authentication issues, suspicious downloads, web probing, and execution activity that deserves faster triage.

## Features

- Paste raw logs directly into the app
- Load a built-in sample attack timeline
- Detect suspicious patterns like failed logins, web probing, temp-path execution, and outbound connections
- Summarize suspicious IPs and recommended actions
- Copy a plain-text investigation report
- Runs fully in the browser with no backend required

## Tech

- HTML
- CSS
- Vanilla JavaScript

## Live demo

- Live demo: https://sonu0070.github.io/log-analysis-agent/
- GitHub: https://github.com/Sonu0070/log-analysis-agent

## Local run

1. Open `index.html` in your browser
2. Or serve the folder with a simple local server

Example:

```powershell
python -m http.server 8000
```

Then open `http://127.0.0.1:8000`

## Sample use cases

- SSH brute-force review
- Suspicious web scanning detection
- Outbound connection triage
- Lightweight incident summary generation

## Roadmap

- Add file upload support
- Support JSON log formats
- Group events by host and user
- Add downloadable incident summaries

## Author

Mohammed Sohail
