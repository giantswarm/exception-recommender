[![CircleCI](https://dl.circleci.com/status-badge/img/gh/giantswarm/exception-recommender/tree/main.svg?style=svg)](https://dl.circleci.com/status-badge/redirect/gh/giantswarm/exception-recommender/tree/main)

# exception-recommender chart

exception-recommender bridges legacy `kyverno.io/v2` PolicyExceptions to Giant Swarm PolicyExceptions while clusters move to Kyverno CEL policies; see [Migration bridges](#migration-bridges).

## Migration bridges

Kyverno 1.20 removes the legacy `kyverno.io` PolicyException. While clusters move to CEL policies,
exception-recommender bridges existing legacy exceptions by default. Turn it off with
`--enable-migration-bridges=false` (Helm `migrationBridges.enabled`, default `true`) where ER runs
for another reason and bridging is not wanted. security-bundle and the app collections keep ER itself
off (`enabled: false`), so turning ER on for a cluster is what starts bridging its legacy exceptions.

Bridges need three CRDs: `kyverno.io/v2` PolicyException, `kyverno.io/v1` ClusterPolicy and
`policy.giantswarm.io/v1alpha1` PolicyException. ER checks for them at startup. If any is missing, it
logs the missing ones at Info and runs without bridges: no bridge controller, resync or migration
metrics, and existing bridges are left in place. ER stays healthy and checks again every minute
(logged at debug level). Once every CRD is served, it logs "migration bridge CRDs are now available,
restarting to enable bridges" and exits, so the pod restarts with bridges on.

Each bridge is a Giant Swarm PolicyException `<name>-migrated` in `--bridge-namespace` (Helm
`migrationBridges.namespace`, default `policy-exceptions-migrated`, created by the chart). Bridges
have no effect until kyverno-policy-operator lists that namespace in `destinationNamespace` and
`celOnlyNamespaces`; it then writes only a CEL exception for each bridge, and ClusterPolicies keep
using the legacy source. A bridge follows its source. What a Giant Swarm PolicyException cannot
express is dropped, so a bridge can exempt more than its source for CEL policies; it is then labelled
`policy.giantswarm.io/migration: lossy` and its `Migrated` condition lists what was dropped. [docs/migration-bridges.md](docs/migration-bridges.md)
describes how to turn bridges on, the translation, the migration states and metrics, and how to
move to your own PolicyException.

## Installing

There are several ways to install this app onto a workload cluster.

- [Using a Flux HelmRelease](https://docs.giantswarm.io/tutorials/fleet-management/app-platform/deploy-app-helmrelease/) (recommended), for example with `kubectl gs deploy chart`.
- By creating an [App resource](https://docs.giantswarm.io/reference/platform-api/crd/apps.application.giantswarm.io/) in the management cluster, [directly](https://docs.giantswarm.io/tutorials/fleet-management/app-platform/deploy-app/) or [via GitOps](https://docs.giantswarm.io/tutorials/continuous-deployment/apps/add-appcr/). App Platform is [being deprecated](https://docs.giantswarm.io/overview/fleet-management/app-management/app-platform-deprecation/).

## Configuring

### values.yaml

**This is an example of a values file for this app.**

```yaml
migrationBridges:
  # Write the bridges to another namespace.
  namespace: "policy-exceptions-migrated"
```

See our [full reference on how to configure apps](https://docs.giantswarm.io/tutorials/fleet-management/app-platform/app-configuration/) for more details.
