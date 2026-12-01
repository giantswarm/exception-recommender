# Migration bridges

exception-recommender bridges legacy `kyverno.io/v2` PolicyExceptions to Giant Swarm
PolicyExceptions while clusters move to CEL policies. See the [README](../README.md#migration-bridges)
for how to turn bridges on or off and which CRDs they need.

## Bridges

For every `kyverno.io/v2` PolicyException that kyverno-policy-operator did not generate,
exception-recommender writes a Giant Swarm PolicyException, the bridge:

- name `<name>-migrated`, in `--bridge-namespace` (Helm `migrationBridges.namespace`, default
  `policy-exceptions`). This namespace must already exist and must be kyverno-policy-operator's
  destination namespace;
- label `app.kubernetes.io/managed-by: exception-recommender`;
- annotation `policy.giantswarm.io/migrated-from: <namespace>/<name>`;
- label `policy.giantswarm.io/migration`: `exact`, `lossy` or `drifted` (see below);
- `policies` from `exceptions[].policyName`, one target per kind in `match`. Each kind is kept as
  written, group, version and wildcards included (`apps/v1/Deployment`, `v1/Pod`, `Deploy*`, `*`).
  Every target sets `nameMatch: Exact`, so kyverno-policy-operator matches the names as written and
  only for that kind, without adding ReplicaSets, Jobs or Pods.

exception-recommender never writes Kyverno resources and never changes the source. A gspolex counts
as a bridge only when it has all three: the managed-by label, the migrated-from annotation, and the
name `<source name>-migrated` that matches that annotation. Only such objects are updated or deleted;
a copy under another name, or a gspolex that only carries the label, is left alone.

Sources labelled `application.giantswarm.io/team` (any value) belong to Giant Swarm, for example
those shipped with the kyverno-app chart, which come with their own CEL equivalents. They are never
bridged and report the state `skipped`; a bridge written before the label was added is deleted.

## Rule: a bridge never exempts more than its source

A bridge is only written when it exempts at most what its source exempts at admission. Each bridge
gets a `Migrated` status condition, set with server-side apply under the field manager
`exception-recommender-status`, so the conditions kyverno-policy-operator sets are kept:

| Condition | Label | When |
|---|---|---|
| `True`, reason `Exact` | `exact` | The bridge exempts exactly what the source exempts. |
| `False`, reason `BackgroundScan` | `lossy` | The source sets `spec.background: false`. Admission is the same; the bridge also applies in background scans, so policy reports may show fewer violations. |
| `False`, reason `Drifted` | `drifted` | The source changed after it was bridged and no longer translates exactly. The message says what was removed, if anything. |

The migration state of each source, as reported in the metrics:

| State | Meaning |
|---|---|
| `migrated` | The bridge exists and matches the source. The reason is empty, or `background_scan` for `spec.background: false`. |
| `pending` | The bridge is about to be written (`bridge_missing`), or neither a ClusterPolicy nor a ValidatingPolicy, MutatingPolicy or ImageValidatingPolicy of that name exists (`policy_not_found`). |
| `lossy` | `ruleNames` do not cover every rule of the ClusterPolicy, autogen rules included, or name only some rules of a policy that exists only as a CEL policy (`rule_names`); a CEL exception would exempt the whole policy. No bridge. |
| `unsupported` | The source uses something a Giant Swarm PolicyException cannot express: `conditions`, `pod_security`, `subjects`, `roles`, `cluster_roles`, `selector`, `namespace_selector`, `annotations`, `operations`, `match_all` (several `match.all` filters, or `match.all` together with `match.any`), `name_and_names` (a filter with both `name` and `names`), `no_match`, `no_kinds`, `kind_format` (an empty kind, or a subresource such as `Pod/exec` or `apps/Deployment`), `no_policies`, `namespaced_policy` or `name_too_long`. No bridge. |
| `drifted` | The source was bridged, then changed so that it no longer translates exactly. The reason is the one the source would have as `lossy`, `unsupported` or `pending`. |
| `collision` | The bridge's name is taken (`name_taken`), either by another object, which is never changed, or by a same-name source in another namespace. While no bridge exists, the source whose `namespace/name` sorts lowest gets it. An existing bridge never changes owner. |
| `skipped` | The source is labelled `application.giantswarm.io/team` (`giantswarm_owned`). |
| `error` | The source could not be evaluated, for example because a policy lookup failed (`lookup_failed`). Only the metrics report it. |

ClusterPolicy rules, autogen rules included, are computed the way Kyverno's engine does, so a new
ClusterPolicy is checked without waiting for Kyverno to fill in its status. `ruleNames` are the union
over every exception entry that names the policy, as Kyverno matches them. Generated
`autogen-cronjob-` rules only need to be covered when a target can be a CronJob; a rule of that name
written in the policy is always checked. When no ClusterPolicy of the source's policy name exists but
a CEL policy of that name does, its rules are unknown: only `ruleNames: ["*"]` gets a new bridge, any
other `ruleNames` are `lossy`. A bridge written while the ClusterPolicy existed is kept unchanged
when a CEL policy of the same name replaces it, or when the policy is deleted, as long as the source
does not change; its label and condition still follow the source. A source waiting for its policy is
checked again as soon as the policy is created or changed.

## Drift

When a bridged source, or a ClusterPolicy it names, changes so that the source no longer translates
exactly, exception-recommender compares the existing bridge with the source as it is now. Every
bridged policy and every target entry (kind, namespace, name) must still be covered by the source:

- the source still lists the policy, and its `ruleNames` cover every rule. A listed policy that
  does not exist right now counts as covered, since it exempts nothing; the source is checked again
  when the policy appears. A listed policy that exists only as a CEL policy also counts as covered,
  because the bridge was checked against its ClusterPolicy when it was written. Narrowing only ever
  removes entries from the bridge; it never widens it to the source's translation;
- a filter of the source still has the kind, and its `namespaces` and `names` still match the
  namespace and name. An empty list in the source matches everything;
- the filter has nothing a bridge cannot express: `subjects`, `roles`, `clusterRoles`, `selector`,
  `namespaceSelector`, `annotations` or `operations`, and the source has no `conditions` or
  `podSecurity`. Such a restriction makes the filter cover nothing, since the bridge would exempt
  requests the source does not.

The check is conservative. An entry it cannot prove covered counts as not covered, for example a
bridge name `cilium-*` against a source name `cil*-agent`, or an empty namespace list in the bridge
against `*` in the source.

- Everything still covered: the bridge is kept unchanged, with condition `Drifted` and label
  `drifted`.
- Some entries no longer covered: the bridge is rewritten to the entries that are still covered,
  with condition `Drifted`, whose message lists what was removed, and label `drifted`.
- Nothing covered: the bridge is deleted, and the source reports its translation state (`lossy`,
  `unsupported` or `pending`) without a bridge.

A source whose policy no longer exists, or exists only as a CEL policy, and that did not change keeps
its bridge spec unchanged; the label and condition still follow the source, so a source that now sets
`spec.background: false` is marked `BackgroundScan`. A source that changes and still translates exactly gets its bridge rewritten, with
condition `Exact`.

When the source is deleted, the bridge is deleted and garbage collection removes the CEL exception.
When a same-name source in another namespace is waiting for the name, it takes it at the next resync.
A bridge is kept while the legacy CRD is missing, being deleted or not serving `v2`, or while the
API server cannot confirm the source is gone. Uninstalling exception-recommender, or setting
`migrationBridges.enabled: false`, leaves the bridges in place; find them by label
(`-n policy-exceptions` must match `--bridge-namespace` / `migrationBridges.namespace`):

```sh
kubectl get policyexceptions.policy.giantswarm.io -n policy-exceptions \
  -l app.kubernetes.io/managed-by=exception-recommender \
  -o custom-columns='NAME:.metadata.name,FROM:.metadata.annotations.policy\.giantswarm\.io/migrated-from,MIGRATION:.metadata.labels.policy\.giantswarm\.io/migration'
```

Rows with `FROM` set to `<namespace>/<NAME without -migrated>` are bridges; the labels alone are not
enough, since a manually created PolicyException can carry them too.

Metrics, exported only while bridges run (the chart adds a PodMonitor when the cluster serves
`monitoring.coreos.com/v1` PodMonitor, Helm `monitoring.podMonitor.enabled`):

- `exception_recommender_legacy_policyexceptions{state}`
- `exception_recommender_policyexception_migration_info{source_namespace,source_name,migrated_name,state,reason}`
  (`migrated_name` is empty unless the source's own bridge exists)
- `exception_recommender_bridges_removed_total`: bridges deleted because their source was deleted,
  no longer covers anything they exempt, or got the skip label
- `exception_recommender_translation_errors_total{reason}` (`lookup_failed`, `apply_failed`,
  `delete_failed`, `status_failed`)
- `exception_recommender_last_resync_timestamp_seconds`

## Upgrading to Kyverno 1.20

Kyverno 1.20 removes every `kyverno.io/v2` PolicyException. Bridges are Giant Swarm
PolicyExceptions, so they stay, and so do the CEL exceptions kyverno-policy-operator writes for them.
A cluster is ready for 1.20 when every source is either:

- `migrated`: it has a bridge that exempts exactly what it does (or, with reason `background_scan`,
  the same at admission), or
- `skipped`: it is Giant Swarm-owned and ships its own CEL exception.

Every other state needs a person: `lossy`, `unsupported`, `pending` and `collision` sources have no
bridge, `drifted` ones have a bridge that no longer matches, and `error` ones could not be checked. Replace each of them with a Giant
Swarm PolicyException of your own.

The gate, as a PromQL query that must return `0`:

```promql
sum(exception_recommender_legacy_policyexceptions{state!~"migrated|skipped"})
```

ER reports every state, including zeros, so an empty result is not a pass: it means ER is not
running, bridges are off, or listing the sources failed. A source that fails to evaluate is counted
as `error`, so it fails the gate.

`migrated` means the bridge exists. Whether the CEL exception kyverno-policy-operator wrote for it
already covers a CEL policy shows on the bridge in `status.unresolvedPolicies` and the
`PoliciesResolved` condition.
