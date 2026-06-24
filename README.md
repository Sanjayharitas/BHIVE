# BHIVE 🐝🛡️

![License](https://img.shields.io/badge/License-BSD_3--Clause-blue.svg)
![Docker](https://img.shields.io/badge/docker-%230db7ed.svg?style=flat&logo=docker&logoColor=white)
![LLM Powered](https://img.shields.io/badge/LLM-Powered-blueviolet)

**BHIVE** is a multi-protocol, LLM-powered honeypot framework that orchestrates bio-inspired deception across seven different network protocols.

---

## 📖 Project Overview

Cyber-deception is a proactive approach that seeks to rebalance the asymmetry between attackers and defenders. Honeypots represent one of the primary deception mechanisms by providing controlled environments for observing and analyzing attacker behaviour. 

This project presents **BHIVE**, a framework that operationalizes five bio-inspired deception families across seven protocols: HTTP, FTP, SSH, SMTP, Telnet, SNMP, and IPP. The framework implements both engagement-oriented and disengagement-oriented deception strategies in the LLM honeypot. 

Additionally, the repository includes **OHRA**, which serves as a baseline LLM honeypot deployment *without* bio-deception capabilities. This allows for direct comparison and evaluation of the bio-inspired strategies against a standard LLM-driven honeypot.

---

## ✨ Key Features

* **Multi-Protocol Support:** Deploy honeypots across 7 key protocols (HTTP, FTP, SSH, SMTP, Telnet, SNMP, IPP).
* **LLM Orchestration:** Supports integration with any LLM model via OpenRouter or OpenAI APIs, enabling flexible, dynamic, and intelligent attacker interactions.
* **Bio-Inspired Deception:** Utilizes 5 distinct families of deception tactics based on biological models.
* **Containerized Deployments:** Each protocol features its own isolated Docker environment (`compose.yml`) for clean and rapid deployment.

---

## 🏗️ Architecture

![alt text](image.png)

---

## 🗂️ Repository Structure

The repository is organized by protocol. Each folder contains the specific source code, LLM handlers, Docker configuration, and documentation for that deployment.

```text
BHIVE/
├── honeypots/
│   ├── FTP-Honeypot/
│   ├── HTTP-Honeypot/
│   ├── IPP-Honeypot/
│   ├── OHRA-updated/      
│   ├── SMTP-Honeypot/
│   ├── SNMP-Honeypot/
│   ├── SSH-Honeypot/
│   └── Telnet-Honeypot/
└── README.md
```

## 🚀 Getting Started

Protocol-Specific Setup:
Because each protocol requires different configurations and dependencies, please navigate to the specific protocol folder you wish to deploy and follow the instructions in its dedicated README.md.

---

## License 📜

This project is licensed under the **BSD 3-Clause License**. See the `LICENSE` file for the complete license text.

