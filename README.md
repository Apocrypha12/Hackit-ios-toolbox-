# iOS Hacktivation Toolkit

[![](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)  
[![](https://img.shields.io/badge/Version-1.0.0-brightgreen)](https://github.com/exploit-development/iOS-Hacktivation-Toolkit/releases)

---

## 🎯 Overview
A powerful **iOS Activation Lock Bypass** suite for Linux/macOS. It supports firmware restoration, jailbreak (checkra1n), and automated activation bypass for all **checkm8**‑vulnerable devices.

---

## 📦 Installation
```bash
# Install system dependencies (Ubuntu/Debian)
sudo apt-get update && sudo apt-get install -y git make gcc pkg-config libimobiledevice-dev libirecovery-dev libusb-1.0-0-dev libplist-dev libssl-dev libcurl4-openssl-dev libssh2-1-dev

# Clone the repository and run the setup script
git clone https://github.com/exploit-development/iOS-Hacktivation-Toolkit.git
cd iOS-Hacktivation-Toolkit
chmod +x setup.sh
./setup.sh
```
The `setup.sh` script installs required packages, builds the core engine, and sets up the optional web UI.

---

## 🖥️ Usage (CLI)
```bash
# Show the interactive menu (requires root)
sudo ./hacktivation.sh
```
The menu provides the following options:
1. Automated Activation Bypass (tr4mpass)
2. Jailbreak (checkra1n)
3. Factory Reset / Firmware Restore
4. Interactive SSH Shell
5. Albert Server Activation / Probe
6. Legacy Tethered Bypass
7. Run Diagnostics & Rebuild Engine

---

## 🌐 Optional Web UI
A modern web UI built with Vite + React is available under the `ui/` directory. After running `npm install && npm run dev` you can control the toolkit from your browser.

---

## 📐 Architecture
```mermaid
flowchart TD
    subgraph Core[Core Engine (C)]
        tr4mpass((tr4mpass binary))
        libimobiledevice[libimobiledevice]
        libirecovery[libirecovery]
        libusb[libusb]
        libplist[libplist]
        openssl[OpenSSL]
    end
    subgraph UI[Web UI (React)]
        index[UI Front‑end]
        bridge[CLI Bridge Script]
    end
    Core -->|CLI Calls| bridge
    UI -->|HTTP Requests| bridge
    bridge -->|Executes| tr4mpass
```

---

## 📚 Documentation
- **[Contributing Guide](CONTRIBUTING.md)** – How to submit patches, run tests, and follow coding style.
- **[API Docs](/docs)** – Generated via Doxygen (run `make docs`).
- **[Architecture Diagram](/docs/architecture.mmd)** – Mermaid source for the diagram above.

---

## ✅ Testing
```bash
make lint          # Run ShellCheck on all scripts
make test          # Run unit tests (requires gcc, libssl, etc.)
```
All tests must pass before submitting a Pull Request.

---

## 🛠️ Build & Development
```bash
# Build the core binary
make

# Rebuild after source changes
make clean && make
```

---

## 📜 License
MIT License – see the `LICENSE` file for details.

---

## 🙋‍♂️ Contact
Feel free to open an issue or pull request on GitHub. Contributions are highly welcome!
