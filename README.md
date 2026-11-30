# fortigate-operator

A Kubernetes controller that manages FortiGate firewall policies, address objects and custom services from manifests. It writes them through the FortiOS REST API, so they can be kept in Git next to the applications that need them and applied with Argo CD or `kubectl`.

TechnoTUT uses it with the cluster defined in [TechnoTUT/Infra](https://github.com/TechnoTUT/Infra), against a FortiGate-100D running FortiOS 6.2.

## Resources

All kinds are namespaced and belong to `fortigate.technotut.net/v1alpha1`. Field names and values follow the FortiOS CLI (`set srcintf ...`, `set nat enable`).

| Kind | FortiGate table | Short name |
|---|---|---|
| `FirewallPolicy` | `config firewall policy` | `fgpol` |
| `FirewallAddress` | `config firewall address` (ipmask, iprange, fqdn, or the address of a Service) | `fgaddr` |
| `FirewallService` | `config firewall service custom` (TCP, UDP, SCTP) | `fgsvc` |

```yaml
apiVersion: fortigate.technotut.net/v1alpha1
kind: FirewallAddress
metadata:
  name: cam1-rtmp
  namespace: cam1
spec:
  subnet: 10.12.1.10/32
---
apiVersion: fortigate.technotut.net/v1alpha1
kind: FirewallPolicy
metadata:
  name: al-cam1-rtmp
  namespace: cam1
spec:
  srcintf: [VLAN44]
  dstintf: [dmz]
  srcaddr: [VLAN44 address]
  dstaddr: [cam1-rtmp]
  service: [RTMP]
  action: accept      # default accept
  nat: disable        # default disable
  status: enable      # default enable
  logtraffic: utm     # default utm (disable on a deny policy)
  schedule: always    # default always
  comments: cam1 to its RTMP server
  position:
    before: deny-cam1 # optional
```

### Addresses from a Service

`spec.serviceRef` takes the address from a Service of type `LoadBalancer` in the same namespace, instead of `spec.subnet`. The address object holds the Service's IPv4 load balancer address (`status.loadBalancer.ingress`) as a `/32`, so a policy opens the firewall to that application only, not to every Service in the cluster.

```yaml
apiVersion: fortigate.technotut.net/v1alpha1
kind: FirewallAddress
metadata:
  name: cam1-nginx
  namespace: cam1
spec:
  serviceRef:
    name: cam1-nginx-service
```

- The controller watches the Service. When its load balancer address changes, the FortiGate address is updated in place. Policies refer to the address by name and are not rewritten.
- Until the Service has an IPv4 load balancer address, or when it is not of type `LoadBalancer`, the resource reports `ReferenceNotFound` and nothing is created.
- When the Service is deleted, the FortiGate address keeps the last address and the resource reports `ReferenceNotFound`. Delete the `FirewallAddress` together with the Service, so that the address is not reused by another Service while a policy still allows it.
- A Service with more than one IPv4 load balancer address is reported as `InvalidSpec`. IPv6 addresses are ignored.
- `status.address` (the `Address` column of `kubectl get fgaddr`) shows the address that was written.

A policy refers to interfaces, addresses and services by their FortiGate names. Objects created by this controller and objects created by hand can be mixed. More examples are in [config/samples](config/samples).

```console
$ kubectl get fortigate -A
NAMESPACE   NAME           FORTIGATE NAME   ID   ACTION   READY   REASON   AGE
cam1        al-cam1-rtmp   al-cam1-rtmp     28   accept   True    Synced   3m
```

### Common fields

- `spec.name`: name on the FortiGate. Defaults to `metadata.name`. It cannot be changed later. Policy names are limited to 35 characters and address and service names to 79.
- `spec.deletionPolicy`: `Delete` (default) removes the FortiGate object when the resource is deleted. `Orphan` leaves it.
- `status.conditions[type=Ready]`: `True` with reason `Synced` when the FortiGate matches the spec. Other reasons are `Conflict`, `FortiGateError`, `InvalidSpec`, `ReferenceNotFound`, `ReferenceNotReady`, `NotConverged`, `DeleteFailed` and `DryRun`. The message gives the details, including the FortiGate error for a rejected write (for example a duplicate name). A policy that refers to a missing object reports `ReferenceNotReady` when that object is a FirewallAddress or FirewallService that is not ready yet, and is reconciled as soon as it is. Otherwise it reports `ReferenceNotFound` and is tried again every minute.

## How it works

- Each resource is compared with the FortiGate object field by field. Only the fields that differ are written, and nothing is written when they match, so the FortiGate does not save its configuration (and add a config revision) on every check.
- Every resource is checked again every `RESYNC_INTERVAL` (5 minutes by default). Changes made on the FortiGate by hand to a managed object are reverted.
- Reference lists (`srcaddr`, `service` and so on) are compared as sets. Their order does not matter.
- After a write the object is read back. If the FortiGate stored something different from what was written, the resource gets `NotConverged` with the field names instead of being rewritten silently forever.
- A finalizer removes the FortiGate object before the resource goes away. When a deletion is refused (for example an address still used by a policy that is not managed here), the resource stays with `DeleteFailed` and is retried.
- Policies are reconciled one at a time. The full policy list is read on each reconcile to find the policy by name and to see the evaluation order.

### Ownership

The controller marks every object it creates by putting `[k8s:<namespace>/<name>]` at the start of the comment field (`comments` for policies, `comment` for addresses and services). Your own comment follows the marker. The marker is on the FortiGate itself, so it survives a rebuild of the cluster: the same manifests take their objects back.

- An existing object with the same name and no marker is never changed or deleted. The resource reports `Conflict`.
- A policy renamed on the FortiGate is found by its marker and renamed back. Other policies with the same marker, such as a copy made in the GUI, are reported as `Conflict` and deleted together with the resource.
- An address or service renamed on the FortiGate is not found again: a new object is created and the renamed one stays.
- To bring an existing object under management, add the annotation `fortigate.technotut.net/adopt: "true"`. The controller then overwrites it with the spec and adds the marker.
- An object marked by another resource is never taken over, even with the annotation. This catches two namespaces that pick the same FortiGate name.

### Policy order

FortiGate evaluates policies from the top. A new policy is added at the end of the list (above the implicit deny). To keep it above or below another policy, set `spec.position.before` or `spec.position.after` to the other policy's FortiGate name. The policy is moved only when it is on the wrong side of that policy, so the rest of the order is left alone. When the other policy does not exist, the resource reports `ReferenceNotFound`.

### Who can open the firewall

Anyone who can create a `FirewallPolicy` in any namespace can open the firewall. Grant create, update and delete on `fortigate.technotut.net` resources only to cluster administrators and to Argo CD. The default Kubernetes `admin` and `edit` cluster roles do not include them, because the CRDs carry no aggregation labels.

## FortiGate setup

1. Create an admin profile that can change policies, addresses and services.

   ```
   config system accprofile
       edit "fortigate-operator"
           set fwgrp custom
           config fwgrp-permission
               set policy read-write
               set address read-write
               set service read-write
               set schedule read
           end
       next
   end
   ```

2. Create the REST API administrator and generate an API key. Restrict the trusted hosts to the addresses that pod traffic has after NAT, which are the node addresses.

   ```
   config system api-user
       edit "fortigate-operator"
           set accprofile "fortigate-operator"
           set vdom "root"
           config trusthost
               edit 1
                   set ipv4-trusthost 192.168.99.128 255.255.255.128
               next
           end
       next
   end
   execute api-user generate-key fortigate-operator
   ```

3. Allow HTTPS administrative access on the interface the pods reach the FortiGate through (for example `https` in `allowaccess` on `dmz`).

## Install

```sh
kubectl create namespace fortigate-operator
kubectl -n fortigate-operator create secret generic fortigate-operator --from-literal=token=<API key>
kubectl apply -k 'https://github.com/TechnoTUT/fortigate-operator//config/default?ref=main'
```

The Deployment in [config/manager](config/manager/manager.yaml) starts with `DRY_RUN=true`. Check in the logs and the resource status what would be written, then set it to `false` with a kustomize patch (see [config/default/kustomization.yaml](config/default/kustomization.yaml)).

### Configuration (environment variables)

| Variable | Default | Description |
|---|---|---|
| `FORTIGATE_URL` | (required) | For example `https://192.168.99.129` |
| `FORTIGATE_TOKEN` | | API key of the REST API administrator |
| `FORTIGATE_TOKEN_FILE` | | Read the API key from a file. Takes precedence over `FORTIGATE_TOKEN` |
| `FORTIGATE_TOKEN_IN_QUERY` | `false` | Send the key as the `access_token` query parameter instead of an `Authorization: Bearer` header |
| `FORTIGATE_VDOM` | `root` | |
| `FORTIGATE_CA_FILE` | | CA bundle (PEM) used to verify the FortiGate certificate |
| `FORTIGATE_INSECURE_SKIP_VERIFY` | `false` | Skip certificate verification, for a self-signed certificate |
| `DRY_RUN` | `false` | Log the changes and report them in the status instead of writing them |
| `RESYNC_INTERVAL` | `5m` | How often every resource is checked against the FortiGate |
| `METRICS_ADDR` | `:8080` | Prometheus metrics. `0` turns it off |
| `HEALTH_ADDR` | `:8081` | `/healthz` and `/readyz` |
| `LEADER_ELECT` | `false` | Enable leader election (needs `POD_NAMESPACE` and RBAC for leases) |
| `LOG_LEVEL` | `info` | `debug`, `info`, `warn` or `error` |

## Verification status

Checked on the production FortiGate-100D (FortiOS 6.2.16) with a disabled test policy, a test address and a test service:

- Authentication with the `Authorization: Bearer` header is accepted.
- `POST firewall/policy` creates the policy at the end of the list, and `PUT ...?action=move&before=<id>` moves it above the given policy.
- A change to the spec writes only the changed field (`tcp-portrange`), and a change made on the FortiGate by hand (`subnet`) is reverted.
- When a policy, its address and its service are deleted together, deleting the address and the service fails with error -23 (still referenced) until the policy is gone, then succeeds on retry. All three were gone within 10 seconds.
- A policy renamed in the CLI is renamed back with the same policy ID (`PUT` with `name`), and the rest of its configuration is unchanged (v0.2.0, checked on 2026-11-30).
- A second policy with the same marker, created in the CLI, makes the resource report `Conflict` and is not changed while the resource exists. When the resource was deleted right after the policy had been renamed, the renamed policy and the copy were both deleted (v0.2.0, checked on 2026-11-30).
- A policy that refers to a missing address or service is rejected with error -3 on `POST` and on `PUT`, and reports `ReferenceNotFound` or `ReferenceNotReady`. It was written within about a second after the FirewallAddress or FirewallService became ready, including a resource in another namespace, and an address taken from a Service that got its load balancer address later (v0.2.0, checked on 2026-11-30 (UTC)).
- A policy that refers to an address created by hand on the FortiGate was written at the next retry, one minute after the first attempt (v0.2.0, checked on 2026-11-30 (UTC)).
- A renamed policy was also renamed back by the periodic resync alone, and a policy made with the CLI `clone` command keeps the comment with the marker and has no name (v0.2.0, checked on 2026-11-30 (UTC)).
- On a `deny` policy FortiOS stores `logtraffic disable` when `utm` is written. The controller therefore writes `disable` for `utm`, which is the default; `all` and `disable` are stored as written. All four cases (including `logtraffic` not set) were `Synced` and were not written again at the periodic resync (v0.2.1, checked on 2026-11-30 (UTC)).
- Field names and value formats match those in the API responses (`subnet` as `address mask`, reference lists as `[{"name": ...}]`).

Also covered by unit tests against an in-memory FortiGate: set comparison of reference lists, ownership and adoption, orphaning and dry run.

Not yet checked:

- Whether a copy made in the GUI keeps the comment, and with it the marker.
- FortiOS 7.x.

## Development

```sh
make generate   # deepcopy code, CRDs and ClusterRole from the kubebuilder markers
make test
make image
```

Pushing to `main` or a `v*` tag makes GitHub Actions push the image to `ghcr.io/technotut/fortigate-operator`.
