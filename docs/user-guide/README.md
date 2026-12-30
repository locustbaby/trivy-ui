# Trivy UI User Guide

This guide covers the normal production setup for Trivy UI:

1. Install the chart and provide credentials for the clusters that Trivy UI
   should collect.
2. Grant the backend ServiceAccount read-only Kubernetes permissions.
3. Enable local authentication when different Dashboard users need different
   views.
4. Configure user and group scopes in `auth.yaml`.

## Permission model

Trivy UI has two separate permission layers:

| Layer | Principal | Controls |
|---|---|---|
| Kubernetes RBAC | Backend ServiceAccount | Which CRDs and reports the collector can read |
| Dashboard authorization | Authenticated Dashboard user | Which initialized clusters, Namespaces, and report scopes the user can view |

The backend collects all discovered Namespaced and Cluster-scoped Trivy reports
from each initialized cluster. A user's request is allowed only when both the
Kubernetes data source and the user's Dashboard scope allow it.

There is no Namespace-only installation mode. Namespace restrictions for users
belong in `auth.yaml` scopes.

## User guide chapters

| Chapter | Focus |
|---|---|
| 📖 [**01. Installation & Configuration**](01-installation.md) | Helm chart deployment, standalone Docker, ingress setup, and resource requirements |
| 🔐 [**02. Authentication & Access Control**](02-authentication-and-access-control.md) | Sign-in modes, groups, and who may see which clusters, namespaces and report types |
| 🌐 [**03. Multi-Cluster Collection**](03-multi-cluster-collection.md) | Multi-cluster kubeconfig secrets, the overview of all clusters, and cluster switching |
| 🛠️ [**04. Operations & Troubleshooting**](04-operations-and-troubleshooting.md) | 401 Unauthorized troubleshooting, network connectivity, proxy routing, and access logs |
| 📊 [**05. Dashboard Features & Navigation**](05-dashboard-features-and-navigation.md) | Overview, reports by namespace, filters, report types and report details |
| 🔌 [**06. API Reference & Error Codes**](06-api-reference.md) | REST API endpoints, query filters, JSON error schema, and cURL examples |
| 🤖 [**07. Connect an AI Agent (MCP)**](07-mcp.md) | Read-only MCP endpoint, single sign-on or static tokens, access policy and tools |

## Recommended reading order

1. Start with [Installation and configuration](01-installation.md) to deploy the application.
2. Add users and permissions with [Authentication and access control](02-authentication-and-access-control.md).
3. Connect multiple clusters and compare them with [Multi-cluster collection](03-multi-cluster-collection.md).
4. Learn the UI workflows in [Dashboard features and navigation](05-dashboard-features-and-navigation.md).
5. Refer to [Operations and troubleshooting](04-operations-and-troubleshooting.md) when maintaining the deployment or diagnosing issues.
6. Integrate external automation with [API Reference & Error Codes](06-api-reference.md).



