# Contributing to iOS‑Hacktivation‑Toolkit

Thank you for considering a contribution! This project follows a simple workflow:

## 📋 How to Contribute
1. **Fork** the repository on GitHub.
2. **Clone** your fork locally and create a new branch:
   ```bash
   git checkout -b my‑feature‑branch
   ```
3. **Run the setup script** to install dependencies:
   ```bash
   ./setup.sh
   ```
4. **Make changes** – add features, fix bugs, improve docs, etc.
5. **Run the lint and test suite**:
   ```bash
   make lint   # runs ShellCheck on all Bash scripts
   make test   # runs unit‑test suite (requires GCC, libssl, etc.)
   ```
6. **Commit** with a clear message and **push** to your fork:
   ```bash
   git push origin my‑feature‑branch
   ```
7. Open a **Pull Request** on the upstream repo.

## 🛠 Coding Style
- Bash scripts should start with `#!/usr/bin/env bash`.
- Use `set -euo pipefail` and enable `SC` warnings via the included `.shellcheckrc`.
- Follow the existing directory layout (`src/`, `scripts/`, `ui/`).
- Keep lines < 120 characters and use 2‑space indentation.

## 📄 Documentation
- Update the `README.md` or add files under `docs/` for new functionality.
- Include a **Mermaid diagram** for architectural changes.

## ✅ Checklist before PR
- [ ] Code passes `make lint` with **zero warnings**.
- [ ] All existing tests pass (`make test`).
- [ ] New tests added for any new functionality.
- [ ] Documentation updated and rendered correctly.

Happy hacking! 🎉
