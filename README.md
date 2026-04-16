# OCI IAM Governance

A Python-based Identity and Access Management (IAM) Governance platform for **Oracle Cloud Infrastructure (OCI)**, featuring an interactive Streamlit interface for managing, auditing, and reviewing access across OCI environments.

---

## 🚀 Overview

This project provides a governance layer on top of **OCI Identity and Access Management (IAM)** using Python SDKs and Streamlit.

It enables security and cloud teams to:
- Gain visibility into identities, groups, and policies
- Audit and review access configurations
- Enforce governance and compliance controls
- Interact with OCI IAM data through a user-friendly UI

---

## 🧩 Features

- 🔐 OCI IAM visibility (users, groups, policies, compartments)
- 👥 Role & policy analysis
- 📊 Interactive dashboards via Streamlit
- 🧾 Access review and audit capabilities
- 📜 Policy inspection and validation
- 🔌 Native integration using OCI Python SDK
- ⚙️ Governance and compliance support

---

## 🏗️ Tech Stack

- **Python** – Core application logic
- **Streamlit** – Interactive frontend/dashboard
- **OCI Python SDK** – Integration with Oracle Cloud Infrastructure

---

## 📁 Project Structure

```
.
├── app/            # Streamlit application (UI layer)
├── src/            # Core logic (OCI integrations, services)
├── config/         # Configuration files
├── temp/           # Temporary files (ignored)
├── secret/         # Sensitive data (ignored)
├── tests/          # Test cases
├── requirements.txt
└── README.md
```

---

## ⚙️ Setup

### 1. Clone the repository
```bash
git clone <repo-url>
cd iamgovernance
```

### 2. Create a virtual environment
```bash
python -m venv venv
source venv/bin/activate      # macOS/Linux
venv\Scripts\activate         # Windows
```

### 3. Install dependencies
```bash
pip install -r requirements.txt
```

### 4. Configure OCI Access

Ensure you have a valid OCI configuration file:

Default location:
```
~/.oci/config
```

Required fields:
- user
- fingerprint
- key_file
- tenancy
- region

Alternatively, configure via environment variables.

---

## ▶️ Running the Application

Start the Streamlit app:

```bash
streamlit run app/main.py
```

Open in browser:
```
http://localhost:8501
```

---

## 🧪 Testing

Run tests using:

```bash
pytest
```

---

## 🔐 Security Notes

- Never commit files from the `secret/` directory
- Do not commit OCI config files or private keys
- Use secure storage for credentials (Vault, environment variables)
- Apply least-privilege IAM policies
- Regularly rotate API keys

---

## 📊 OCI IAM Governance Scope

This project helps with:

- Policy auditing and validation
- Identity and group visibility
- Compartment-level access analysis
- Least privilege enforcement
- Compliance readiness (e.g., GDPR, SOC2)

---

## 🚀 Future Enhancements

- Automated policy linting
- Access anomaly detection
- Role mining and recommendations
- Multi-tenancy support
- Scheduled compliance reports

---

## 🤝 Contributing

Contributions are welcome!

1. Fork the repository  
2. Create a feature branch  
3. Commit your changes  
4. Submit a pull request  

---

## 📄 License

Specify your license (e.g., MIT, Apache 2.0)

---

## 👤 Maintainers

- Your Name / Team
