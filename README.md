# ThreatInspector – Phishing & Spam Detection

## 📌 Description

**ThreatInspector** is a Flask-based web application designed to analyze and detect phishing and spam threats from multiple sources, including URLs, IP addresses, domains, and uploaded files.

The application combines local heuristic analysis with optional VirusTotal integration to classify inputs into categories such as `safe`, `spam`, or `phishing`. It also provides severity levels to help users understand the risk associated with each input.

This tool offers a simple browser-based interface, making it useful for testing suspicious data and for learning how phishing detection systems are implemented using Python and Flask.


## Features

- Analyze URLs ,domain and IP addresses
- Upload and scan `.txt`, `.pdf`, and `.eml` files
- Optional VirusTotal integration for URL/IP reputation checks
- Local fallback detection when VirusTotal is not configured
- Threat labels: `safe`, `spam`, `phishing`
- Severity levels: `low`, `medium`, `high`, `critical`
- Downloadable JSON result report
- Sample test files included in the `samples/` folder

## Tech Stack

- Python 3
- Flask
- python-dotenv
- pypdf
- HTML, CSS, JavaScript

## Project Structure

```text
phishing deteection ui/
|-- app.py
|-- dashboard.html
|-- result.html
|-- script.js
|-- style.css
|-- dataset.csv
|-- requirements.txt
|-- .env.example
|-- README.md
`-- samples/
```

## Requirements

Before running the project, make sure you have:

- Python 3.10 or higher
- `pip`
- Internet access if you want to use VirusTotal API lookups

## Installation

1. Clone the repository:

```bash
git clone https://github.com/your-username/your-repository-name.git
cd "your-repository-name"
```

2. Create a virtual environment:

Windows:

```bash
python -m venv venv
venv\Scripts\activate
```

macOS/Linux:

```bash
python3 -m venv venv
source venv/bin/activate
```

3. Install the required packages:

```bash
pip install -r requirements.txt
```

## Environment Setup

This project uses environment variables for configuration.

1. Create a `.env` file from `.env.example`.

Windows:

```bash
copy .env.example .env
```

macOS/Linux:

```bash
cp .env.example .env
```

2. Update the `.env` file if needed:

```env
VIRUSTOTAL_API_KEY=your_virustotal_api_key_here
PORT=3000
```

### Environment Variables

- `VIRUSTOTAL_API_KEY`
  Used to query VirusTotal for URL and IP reputation.
  If this is empty, the application will still work using local heuristics.

- `PORT`
  Defines the port where the Flask app will run.
  Default: `3000`

## How to Run the Project

Start the application with:

```bash
python app.py
```

After the server starts, open this in your browser:

```text
http://127.10.10.1:3000
```

If you changed the `PORT` value in `.env`, open that port instead.

## How to Use

### URL / IP Analysis

1. Open the app in the browser.
2. Go to the `URL / IP Analysis` tab.
3. Enter a URL or IP address.
4. Click `Scan URL or IP`.
5. Review the detection result, score, severity, and reasons.

### File Analysis

1. Go to the `File Analysis` tab.
2. Upload one of the supported file types:
   - `.txt`
   - `.pdf`
   - `.eml`
3. Click `Start Analysis`.
4. Review the result page and optionally download the JSON report.

## Sample Files

The `samples/` folder includes test inputs for quick checking:

- Safe text and email samples
- Spam text and email samples
- Phishing text, email, and PDF samples
- Safe and phishing-style URL samples
- Safe and public IP test samples

These files are useful for demonstrating the app during testing or when uploading the project to GitHub.

## API Endpoints

### `GET /api/health`

Returns application health information, dataset status, and whether VirusTotal is configured.

### `POST /api/analyze-url`

Analyze a URL or IP.

Request body:

```json
{
  "target": "https://example.com"
}
```

### `POST /api/analyze-file`

Analyze an uploaded file.

- Content type: `multipart/form-data`
- Form field name: `file`
- Allowed extensions:
  - `.txt`
  - `.pdf`
  - `.eml`

## Security Rules for File Uploads

- Maximum upload size: 5 MB
- Only `.txt`, `.pdf`, and `.eml` files are allowed
- MIME type and file signature checks are applied
- Suspicious double extensions are blocked

## Dependencies

Packages used in this project:

```text
Flask==3.1.0
python-dotenv==1.0.1
pypdf==5.4.0
```

Install them with:

```bash
pip install -r requirements.txt
```

## Troubleshooting

### App does not start

- Make sure Python is installed correctly
- Make sure dependencies are installed with `pip install -r requirements.txt`
- Check whether the selected port is already in use

### VirusTotal is not working

- Confirm your `VIRUSTOTAL_API_KEY` is correct in `.env`
- Check your internet connection
- If the API key is missing, the app will fall back to local detection logic

### PDF or email file is not accepted

- Make sure the file extension is `.pdf`, `.txt`, or `.eml`
- Make sure the file is smaller than 5 MB

## Notes

- `node_modules` is not required for running this project
- `dataset.csv` is used to support local matching and heuristic checks
- The frontend is handled through `dashboard.html`, `result.html`, `script.js`, and `style.css`

## smaple to check
-the directory name "sample_file_to_test.zip" is contains the sample file,ip and url to check
-Or else you have to check with your own artifacts

## License

## 📄 License

This project, **ThreatInspector-Phishing and Spam Detection**, is licensed under the MIT License.

Copyright (c) 2026 D4rkNu11-RE

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files...



