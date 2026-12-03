# Migration bridges

exception-recommender bridges legacy `kyverno.io/v2` PolicyExceptions to Giant Swarm
PolicyExceptions while clusters move to CEL policies. See the [README](../README.md#migration-bridges)
for how to turn bridges on or off and which CRDs they need.

## Bridges

For every `kyverno.io/v2` PolicyException that kyverno-policy-operator did not generate,
exception-recommender writes a Giant Swarm PolicyException, the bridge:

- name `<name>-migrated`, in `--bridge-namespace` (Helm `migrationBridges.namespace`, default
  `policy-exceptions-migrated`, created by the chart);
- label `app.kubernetes.io/managed-by: exception-recommender`;
- annotation `policy.giantswarm.io/migrated-from: <namespace>/<name>`;
- label `policy.giantswarm.io/migration`: `exact` or `lossy` (see below);
- `policies` from `exceptions[].policyName`, one target per kind in `match`. Each kind is kept as
  written, group, version and wildcards included (`apps/v1/Deployment`, `v1/Pod`, `Deploy*`, `*`).
  Every target sets `match: Exact`, so kyverno-policy-operator matches the names as written and
  only for that kind, without adding ReplicaSets, Jobs or Pods.

exception-recommender never writes Kyverno resources and never changes the source. A gspolex counts
as a bridge only when it has all three: the managed-by label, the migrated-from annotation, and the
name `<source name>-migrated` that matches that annotation. Only such objects are updated or deleted;
a copy under another name, or a gspolex that only carries the label, is left alone.

Sources labelled `application.giantswarm.io/team` (any value) belong to Giant Swarm, for example
those shipped with the kyverno-app chart, which come with their own CEL equivalents. They are never
bridged and report the state `skipped`; a bridge written before the label was added is deleted.

## Turning bridges on

Bridges only take effect once kyverno-policy-operator reads their namespace. Add it to both of its
lists (Helm values of kyverno-policy-operator):

```yaml
policyOperator:
  destinationNamespace: policy-exceptions,policy-exceptions-migrated
  celOnlyNamespaces: [policy-exceptions-migrated]
```

`celOnlyNamespaces` makes kyverno-policy-operator write only the CEL exception for a bridge. The
legacy source keeps covering ClusterPolicies exactly as before, so a bridge only changes what CEL
policies see.

Until then, exception-recommender still writes the bridges, their states and metrics, so they can be
reviewed first. In that phase the state `migrated` means the bridge is written, not that it is in
effect.

## Translation

A Giant Swarm PolicyException can only say which policies, kinds, names and namespaces are exempt.
Whatever else the source restricts is dropped, so the bridge can exempt **more** than its source.
Such a bridge is `lossy`, and its condition message lists what was dropped. The wider exemption
only applies to CEL policies: kyverno-policy-operator writes only a CEL exception for a bridge, and
ClusterPolicies keep using the legacy source.

Dropped, bridge written and marked `lossy`:

| Source field | What the bridge does instead |
|---|---|
| `subjects`, `roles`, `clusterRoles` | exempts requests from everyone |
| `selector`, `namespaceSelector`, `annotations` | exempts every object of the kind in the listed names and namespaces |
| `operations` | exempts every operation |
| `conditions`, `podSecurity` | exempts without them |
| `ruleNames` that leave out a rule | exempts the whole policy |
| several `match.all` filters | exempts their union instead of their intersection |
| a filter with both `name` and `names` | matches either one |

When the source sets `match.any`, `match.all` is ignored, as Kyverno does.

No bridge, because nothing usable is left (state `unsupported`): an empty kind or a subresource kind
such as `Pod/exec` (`kind_format`), no `match` (`no_match`), no `kinds` (`no_kinds`), no
`exceptions` (`no_policies`), a namespaced Policy (`policyName: <namespace>/<name>`,
`namespaced_policy`), or a bridge name longer than 253 characters (`name_too_long`).

No bridge either when a dropped restriction was the only limit of a target: a filter whose `names`
and `namespaces` are empty or include a wildcard-only pattern such as `*`, and that was limited by, for example, a `selector` or `subjects`. Its bridge
would exempt every object of that kind in the cluster. Those sources are `lossy` with reason
`too_wide`. A source that itself exempts a kind cluster-wide, with no other restriction, still gets
its exact bridge.

ClusterPolicy rules, autogen rules included, are computed the way Kyverno's engine does, so a new
ClusterPolicy is checked without waiting for Kyverno to fill in its status. `ruleNames` are the union
over every exception entry that names the policy, as Kyverno matches them. Generated
`autogen-cronjob-` rules only need to be covered when a target can be a CronJob; a rule of that name
written in the policy is always checked. When the policy exists only as a CEL policy, or does not
exist yet, its rules are unknown: a source that does not list `"*"` gets a `lossy` bridge for the
whole policy. It is checked again as soon as a ClusterPolicy of that name is created or changed.

Each bridge gets a `Migrated` status condition, set with server-side apply under the field manager
`exception-recommender-status`, so the conditions kyverno-policy-operator sets are kept:

| Condition | Label | When |
|---|---|---|
| `True`, reason `Exact` | `exact` | The bridge exempts exactly what the source exempts. |
| `False`, reason `BackgroundScan` | `lossy` | The source sets `spec.background: false`. Admission is the same; the bridge also applies in background scans, so policy reports may show fewer violations. |
| `False`, reason `Lossy` | `lossy` | The bridge exempts more than the source. The message lists what was dropped. |

The migration state of each source, as reported in the metrics:

| State | Meaning |
|---|---|
| `migrated` | The bridge exists and is exact. The reason is empty, or `background_scan` for `spec.background: false`. |
| `lossy` | The bridge exempts more than the source; the reason is the first dropped restriction. With reason `too_wide` there is no bridge. |
| `pending` | The exact bridge is about to be written (`bridge_missing`), or a policy the source names does not exist yet (`policy_not_found`); the bridge is written for the whole policy and marked `lossy` until the policy exists. |
| `unsupported` | Nothing usable is left; see above. No bridge. |
| `collision` | The bridge's name is taken (`name_taken`), either by another object, which is never changed, or by a same-name source in another namespace. While no bridge exists, the source whose `namespace/name` sorts lowest gets it. An existing bridge never changes owner. |
| `skipped` | The source is labelled `application.giantswarm.io/team` (`giantswarm_owned`). |
| `error` | The source could not be evaluated, for example because a policy lookup failed (`lookup_failed`). Only the metrics report it. |

## When a source changes

A bridge follows its source: when the source, or a ClusterPolicy it names, changes, the bridge is
rewritten from the source as it is now, wider or narrower. When the source no longer gets a bridge
(`unsupported`, or `too_wide`), the bridge is deleted.

One exception: an exact bridge whose ClusterPolicy is replaced by a CEL policy of the same name, or
deleted, stays exact as long as the source does not change, since it was checked against the
ClusterPolicy when it was written.

## Moving to your own PolicyException

A bridge belongs to exception-recommender, which overwrites any edit to it. To take over:

1. Write your own Giant Swarm PolicyException in `policy-exceptions`, under a name of your choice,
   for example from the bridge's spec (narrowed where you can) and deployed the way you deploy the
   rest of your resources. It gets both a legacy and a CEL exception. The bridge's targets set
   `match: Exact`; keep it to exempt only the listed names and kinds, or remove it to get the
   default `match: Workload`, which also covers the ReplicaSets, Jobs and Pods of a workload.
2. Delete the legacy source. exception-recommender then deletes the bridge.

In that order, the workload stays exempt throughout. Find the bridges that exempt more than their
source with:

```sh
kubectl get policyexceptions.policy.giantswarm.io -n policy-exceptions-migrated \
  -l app.kubernetes.io/managed-by=exception-recommender,policy.giantswarm.io/migration=lossy
```

When the source is deleted, the bridge is deleted and garbage collection removes the CEL exception.
When a same-name source in another namespace is waiting for the name, it takes it at the next resync.
A bridge is kept while the legacy CRD is missing, being deleted or not serving `v2`, or while the
API server cannot confirm the source is gone. Uninstalling exception-recommender, or setting
`migrationBridges.enabled: false`, leaves the bridges in place; find them by label
(`-n policy-exceptions-migrated` must match `--bridge-namespace` / `migrationBridges.namespace`):

```sh
kubectl get policyexceptions.policy.giantswarm.io -n policy-exceptions-migrated \
  -l app.kubernetes.io/managed-by=exception-recommender \
  -o custom-columns='NAME:.metadata.name,FROM:.metadata.annotations.policy\.giantswarm\.io/migrated-from,MIGRATION:.metadata.labels.policy\.giantswarm\.io/migration'
```

Rows with `FROM` set to `<namespace>/<NAME without -migrated>` are bridges; the labels alone are not
enough, since a manually created PolicyException can carry them too.

Metrics, exported only while bridges run (the chart adds a PodMonitor when the cluster serves
`monitoring.coreos.com/v1` PodMonitor, Helm `monitoring.podMonitor.enabled`):

- `exception_recommender_legacy_policyexceptions{state}`
- `exception_recommender_policyexception_migration_info{source_namespace,source_name,migrated_name,state,reason}`
  (`migrated_name` is empty unless the source's own bridge exists, so
  `exception_recommender_policyexception_migration_info{migrated_name=""}` lists the sources without
  a bridge)
- `exception_recommender_bridges_removed_total`: bridges deleted because their source was deleted,
  no longer gets a bridge, or got the skip label
- `exception_recommender_translation_errors_total{reason}` (`lookup_failed`, `apply_failed`,
  `delete_failed`, `status_failed`)
- `exception_recommender_last_resync_timestamp_seconds`

Once kyverno-policy-operator reads the bridge namespace, whether the CEL exception it wrote for a
bridge already covers a CEL policy shows on the bridge in `status.unresolvedPolicies` and the
`PoliciesResolved` condition.
