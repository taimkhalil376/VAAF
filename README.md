# VAAF
A deterministic action firewall for AI agents, exploring stateful policy enforcement and automated security verification.

# Overview
VAAF is an independent security engineering project exploring how deterministic authorization and stateful policy enforcement can improve the security of autonomous AI agents.

This project aims to seperate probabilistic AI reasoning from deterministic security decisions, ensuring that agents operate within explicitly authorized boundaries.

# Problem statment
AI agents are increasingly interacting with external systems, excuting functions and accessing sensitive information. Traditional prompt based guardrails cannot guarantee that these actions comply with the security policies in place.

VAAF explores an independent enforcement layer between AI agents and external tools.

# Architecture
AI agent -> action request -> policy engine -> enforcement -> external tool
The AI propses actions. the firewall determines whether excution is authorized.

# Documentation

- [System Architecture](docs/architecture.md)
- [Threat Model](docs/threat_model.md)

# Research Objective

*  investigate deterministic authorization for AI agents.
*  Explore security properties across sequences of actions.
*  Identify policy weaknesses through automated reachability analysis.
*  Evaluate security effectiveness and performance overhead.
  
