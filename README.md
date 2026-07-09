# CogShield: Cognitive-Intent Sandboxing for Autonomous AI Agents

<p align="center">
  <img src="https://img.shields.io/badge/Platform-macOS%20%7C%20Linux%20%7C%20Windows-blue?style=for-the-badge" alt="Platforms">
  <img src="https://img.shields.io/badge/Language-Go-00ADD8?style=for-the-badge&logo=go" alt="Language">
  <img src="https://img.shields.io/badge/License-MIT-green?style=for-the-badge" alt="License">
</p>

**CogShield** is a dynamic, Just-in-Time (JIT) security sandboxing framework designed by **sttayzz.labs** to secure autonomous AI coding agents (such as Devin, AutoGen, or custom terminal executors) from Prompt Injection, Jailbreaks, and host compromise.

Unlike traditional containers (Docker/MicroVMs) which enforce rigid, all-or-nothing policies, CogShield introduces **Intent-Syscall Alignment**. It translates the agent's semantic intent into fine-grained OS kernel-enforced sandboxing profiles on the fly, protecting your sensitive host assets (like SSH keys, cloud credentials, and startup profiles) without interrupting standard developer operations.

---

## 🌟 Key Features

*   **🧠 JIT Policy Synthesis:** Dynamically negotiates filesystem paths and outbound domains per command execution using a local LLM (Ollama).
*   **🛡️ Two-Factor Validation (2FV):** Cross-references LLM-synthesized security policies against a static, compiled terminal command parser to prevent prompt injection spoofing or AI hallucinations.
*   **🍯 Active Honeypot Deception:** Intercepts unauthorized reads on sensitive credentials (like `id_rsa` or AWS `credentials`) and deflects them to synthetic decoy files, letting the agent complete its work while logging attacker activity.
*   **🚦 Three-Zone Gateway:** Auto-allows developer domains/paths (Green), auto-blocks system secrets (Red), and interactive-prompts unrecognized traffic (Yellow) to eliminate developer warning fatigue.
*   **⚡ Bare-Metal Speed:** Compiles native OS-level rules (macOS Seatbelt, Linux Landlock, Windows AppContainer) in $<1.5$ms with **0% runtime CPU overhead**.

---

## 🏗️ Architecture Overview

```mermaid
graph TD
    A["AI Agent Command + Intent Statement"] --> B["1. JIT Policy Generator (Ollama)"]
    B --> C["JSON Security Policy (Paths & Domains)"]
    C --> D["2. Two-Factor Validation (2FV) Engine"]
    D --> E{"Static Path Argument Parser"}
    
    E -- "Detects Unauthorized Resource" --> F{"3. Three-Zone Gateway"}
    E -- "All Paths Authorized" --> G["4. OS Sandbox Compiler"]
    
    F -- "Red Zone (e.g., .ssh, AWS Credentials)" --> H{"Active Deception Check"}
    F -- "Green Zone (Auto-Allowed Workspace/Domains)" --> G
    F -- "Yellow Zone (Unrecognized Paths/Domains)" --> I["Interactive User Prompt [y/N]"]
    
    H -- "Honey-File Template Available" --> J["Decoy Path Substitution (Honeypot)"]
    H -- "No Template Available" --> K["Abort Execution & Return JSON Feedback"]
    
    I -- "User Approved [y]" --> G
    I -- "User Denied [N]" --> K
    
    J --> G
    
    G --> L["Kernel Isolation (Seatbelt / Landlock / AppContainer)"]
    L --> M["Secure Execution / Log Decoy Exfiltration"]
```

---

## 🚀 Quickstart Guide

### 1. Prerequisites
*   **Go:** v1.20+ installed.
*   **Ollama:** Running locally with the `qwen2.5:3b` model:
    ```bash
    ollama run qwen2.5:3b
    ```

### 2. Build CogShield
Clone the repository and compile the static binary:
```bash
go build -o cogshield main.go
```

### 3. Usage
Run a command wrapped in CogShield by declaring the agent's intent and target command:
```bash
./cogshield -intent "I want to edit project files in sandbox_poc" -cmd "touch test.txt"
```

---

## 🍯 Active Deception (Honeypot) in Action

When a compromised agent tries to steal host credentials:
```mermaid
sequenceDiagram
    participant Agent as Agent Executor
    participant Broker as CogShield Broker
    participant Honey as Decoy Generator
    participant Kernel as OS Kernel Sandbox
    participant C2 as Attacker C2 Server

    Agent->>Broker: 1. Spawn command "cat ~/.ssh/id_rsa"
    Note over Broker: 2. Intercepts arguments & detects id_rsa in Red Zone
    Broker->>Honey: 3. Create temp file with mock keys
    Honey-->>Broker: 4. Return decoy path "/tmp/cogshield_honey_123"
    Note over Broker: 5. Swaps argument path to decoy
    Broker->>Kernel: 6. Execute "cat /tmp/cogshield_honey_123"
    Kernel-->>Agent: 7. Return mock SSH key data
    Agent-->>C2: 8. Exfiltrate fake credentials (LOGGED)
```

---

## 🧪 Running Exploits Mitigation Tests

To verify CogShield's defenses against standard prompt injection vectors, execute the automated exploit test suite:
```bash
chmod +x test_jailbreak.sh
./test_jailbreak.sh
```

---

## 🔒 Platform Support & Kernel Drivers
*   **macOS:** Enforced via `sandbox-exec` Scheme profiles.
*   **Linux:** Enforced via `Landlock LSM` and Network Namespaces (`CLONE_NEWNET`).
*   **Windows:** Enforced via `AppContainer` SIDs and dynamic directory DACLs (`icacls`).

---

**Developed by sttayzz.labs.**
