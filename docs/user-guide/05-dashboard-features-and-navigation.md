# Dashboard features and navigation

The dashboard is organized by place: choose a cluster, then a namespace, and see every kind of report for it on one
page. Every view has its own URL, so any page can be bookmarked or shared.

## Sidebar

- The menu at the top switches between clusters and shows the state of their data. It is hidden when there is only one.
- **Overview** shows the totals of the cluster.
- **Vulnerabilities** looks across all reports. Without a cluster selected, it covers all clusters.
- **All namespaces** shows the reports of every namespace together.
- **Cluster level** holds the reports that belong to no namespace: nodes, cluster roles and compliance.
- **Namespaces** lists the namespaces that have reports, with the count of their worst severity. A filter
  appears when there are more than eight.

The button beside the page title, or `Ctrl`/`Cmd` + `B`, reduces the sidebar to icons. The menu at
the top right sets a light or dark theme, or that of the system, and its colour. The browser remembers both.

## Cluster overview

![Cluster Overview](../images/user-guide/cluster-overview.png)

- Findings of all report types by severity, and their 30-day trend. The large number counts a finding for every
  container that has it. The link below it counts every vulnerability once, says how many of them a newer version of a
  package fixes, and opens the list. The trend appears after two hourly records.
- **Top workloads** and **Top namespaces**: where to start. Select a row to open it.
- **Report types**: the critical and high findings of each type, and how many of its reports are clean. Types without
  severities, such as an SBOM, only show how many reports there are.

## Vulnerabilities

![Vulnerabilities](../images/user-guide/vulnerabilities.png)

The findings of all reports, each vulnerability counted once however many containers have it. The switch above the list
shows them in three ways:

- **Packages**: what to upgrade. One package can bring many vulnerabilities into many images. Packages of different
  kinds, such as npm and deb, are listed apart when they share a name.
- **CVEs**: what a vulnerability affects and whether a newer version fixes it.
- **Images**: what to rebuild, and the workloads that run it.

Select an entry to see what the other two lists hold for it, with the installed versions and those that fix it. Each
entry there opens in the same way, so you can go from a package to a CVE to an image, and from an image to its newest
report.

Filter by severity or **Fixable**; the filters choose entries and do not change their counts. The search covers IDs,
titles, packages, images, workloads and namespaces. **CSV** downloads everything that matches: for vulnerabilities a row
for each affected package of each container, otherwise a row for each entry.

Everybody sees only what the [access policy](02-authentication-and-access-control.md) lets them read, also in the counts
and the download.

## Reports

![Reports](../images/user-guide/reports-dashboard.png)

A namespace opens with its reports: which workload has a problem. Switch to **Packages** or **CVEs** for the same lists as
on the page of [vulnerabilities](#vulnerabilities), limited to this namespace: what to upgrade. An entry opened there
also stays within the namespace, and the list stays when you select another namespace.

The buttons above the list are the report types found in this place, with their critical and high findings. Select one
or more to narrow the list; with none selected, all types are shown together. **Issues only** hides reports without
findings, and the search covers names, namespaces and images. Select the head of a column to sort by it, once more to turn
the order around.

Report types are discovered from the custom resource definitions of the cluster. A type appears once it has reports, so
a scan that is turned off in Trivy Operator does not leave an empty button. The last column is the setting in the Helm
chart of the operator.

| Type | Level | Setting |
|---|---|---|
| Vulnerabilities | namespace, cluster | `operator.vulnerabilityScannerEnabled` |
| Config Audit | namespace, cluster | `operator.configAuditScannerEnabled` |
| Exposed Secrets | namespace | `operator.exposedSecretScannerEnabled` |
| RBAC Assessment | namespace, cluster | `operator.rbacAssessmentScannerEnabled` |
| Infra Assessment | cluster (one per node), namespace | `operator.infraAssessmentScannerEnabled` |
| SBOM | namespace, cluster | `operator.sbomGenerationEnabled` |
| Compliance | cluster | `operator.clusterComplianceEnabled` |

## Report details

![Report Details](../images/user-guide/report-details.png)

Every report opens as one list. Select a row for its details, such as the fixed version of a package or how to repair a
failed check. **Fixable** keeps the vulnerabilities that a newer version of the package repairs. Filter by severity or search in everything the report contains. `Esc` or the back button closes it and
returns to the same place in the list.

**Compliance** reports list the controls of a benchmark. *Manual* controls cannot be checked by the operator. The
operator lists the resources that fail a control only with `compliance.reportType: all`. A new report says "Not assessed
yet" until its first run (`compliance.cron`, every six hours by default).

## Refresh

Open pages refresh every 15 seconds and when you return to the tab; hidden tabs do not send requests. If a refresh
fails, the last data stay on screen with a notice.
