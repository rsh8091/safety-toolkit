# Safety Toolkit

This repository contains small Python tools to support Safety Engineering and SRE work.

## Virtual Environment Setup (Important)

This project **requires a virtual environment**, but the `venv/` folder **must NOT be committed** to Git.

### Why you should use a virtual environment

- Keeps dependencies isolated from system Python  
- Prevents version conflicts  
- Ensures reproducibility  
- Matches SRE and enterprise engineering standards  
- Allows safer experimentation without breaking your system  

### Creating and activating the venv

Windows:
```
python -m venv venv
venv\Scripts\activate
```

macOS / Linux:
```
python -m venv venv
source venv/bin/activate
```

Then install dependencies:

```
pip install -r requirements.txt
```

Your `venv/` folder will now appear inside the project, but will be ignored by Git because it is in `.gitignore`.

## Project Structure

```
safety-toolkit/
│
├── src/
├── config/
├── examples/
├── tests/
├── requirements.txt
├── README.md
└── .gitignore
```

## Running the Tools

Examples:

```
python -m src.log_scanner --file examples/sample_logs.log --severity ERROR --show-unsafe
python -m src.safety_linter --config config/sample_service_config.json
python -m src.telemetry_investigator --events examples/sample_incident_timeline.json
python -m src.cli log-scan --file examples/sample_logs.log --severity ERROR --show-unsafe
```
